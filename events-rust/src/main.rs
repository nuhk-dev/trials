use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use axum::Router;
use serde_json::{json, Map, Value};
use sqlx::postgres::{PgPool, PgPoolOptions, PgRow};
use sqlx::Row;

const MAX_BODY: usize = 64 * 1024;
const REQUEST_BUDGET: Duration = Duration::from_millis(1900);
const ACQUIRE_TIMEOUT: Duration = Duration::from_millis(1500);
const USERS_LOCK: i64 = 0x4e75686b01;
const SCHEMA_LOCK: i64 = 0x4e75686b02;

const M_PUT_DELETE: &[&str] = &["PUT", "DELETE"];
const M_GET: &[&str] = &["GET"];
const M_GET_POST: &[&str] = &["GET", "POST"];
const M_GET_PATCH_DELETE: &[&str] = &["GET", "PATCH", "DELETE"];

const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS users (
        id text PRIMARY KEY,
        role text NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS grants (
        user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        camera text NOT NULL,
        level text NOT NULL,
        PRIMARY KEY (user_id, camera)
    )",
    "CREATE TABLE IF NOT EXISTS events (
        id bigserial PRIMARY KEY,
        camera text NOT NULL,
        ts bigint NOT NULL,
        kind text NOT NULL,
        labels text[] NOT NULL,
        note text NOT NULL DEFAULT '',
        version bigint NOT NULL DEFAULT 1
    )",
    "CREATE INDEX IF NOT EXISTS events_ts_id ON events (ts DESC, id DESC)",
    "CREATE INDEX IF NOT EXISTS events_camera_ts_id ON events (camera, ts DESC, id DESC)",
    "CREATE TABLE IF NOT EXISTS idem (
        user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        ikey text NOT NULL,
        request text NOT NULL,
        event_id bigint,
        response text,
        created_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (user_id, ikey)
    )",
];

struct Inner {
    pool: PgPool,
    ready: AtomicBool,
    init_lock: tokio::sync::Mutex<()>,
    admin: Option<String>,
}

type St = Arc<Inner>;

#[derive(Debug)]
struct ApiErr(StatusCode, String);

impl From<sqlx::Error> for ApiErr {
    fn from(e: sqlx::Error) -> Self {
        eprintln!("database error: {e}");
        ApiErr(StatusCode::SERVICE_UNAVAILABLE, "database unavailable".to_string())
    }
}

fn err(code: u16, msg: &str) -> ApiErr {
    ApiErr(
        StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        msg.to_string(),
    )
}

type R = Result<(StatusCode, Value), ApiErr>;

enum Route {
    User(String),
    Grants,
    Me,
    Events,
    Event(String),
}

#[tokio::main]
async fn main() {
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.trim().parse().ok())
        .unwrap_or(8080);
    let url = std::env::var("DATABASE_URL").unwrap_or_default();
    let admin = std::env::var("ADMIN").ok().filter(|a| valid_name(a));

    let pool = PgPoolOptions::new()
        .max_connections(10)
        .min_connections(0)
        .acquire_timeout(ACQUIRE_TIMEOUT)
        .idle_timeout(Some(Duration::from_secs(60)))
        .test_before_acquire(true)
        .connect_lazy(&url)
        .expect("invalid DATABASE_URL");

    let st: St = Arc::new(Inner {
        pool,
        ready: AtomicBool::new(false),
        init_lock: tokio::sync::Mutex::new(()),
        admin,
    });

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .expect("cannot bind");

    let bg = st.clone();
    tokio::spawn(async move {
        loop {
            if ensure_ready(&bg).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    });

    let app = Router::new().fallback(handle).with_state(st);
    axum::serve(listener, app).await.expect("server failed");
}

// ---------------------------------------------------------------- setup

async fn ensure_ready(st: &Inner) -> Result<(), sqlx::Error> {
    if st.ready.load(Ordering::Acquire) {
        return Ok(());
    }
    let _guard = st.init_lock.lock().await;
    if st.ready.load(Ordering::Acquire) {
        return Ok(());
    }
    let mut tx = st.pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(SCHEMA_LOCK)
        .execute(&mut *tx)
        .await?;
    for stmt in SCHEMA {
        let sql: &'static str = stmt;
        sqlx::query(sql).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    bootstrap_admin(st).await?;
    st.ready.store(true, Ordering::Release);
    Ok(())
}

async fn bootstrap_admin(st: &Inner) -> Result<(), sqlx::Error> {
    if let Some(a) = &st.admin {
        sqlx::query(
            "INSERT INTO users (id, role) SELECT $1, 'admin' \
             WHERE NOT EXISTS (SELECT 1 FROM users) ON CONFLICT (id) DO NOTHING",
        )
        .bind(a)
        .execute(&st.pool)
        .await?;
    }
    Ok(())
}

// ---------------------------------------------------------------- http

fn json_resp(code: StatusCode, v: &Value) -> Response {
    let body = serde_json::to_vec(v).unwrap_or_else(|_| b"{}".to_vec());
    axum::http::Response::builder()
        .status(code)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .unwrap()
}

fn error_resp(code: StatusCode, msg: &str) -> Response {
    json_resp(code, &json!({ "error": msg }))
}

async fn handle(State(st): State<St>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let path = parts.uri.path().to_string();
    let trimmed: &str = path.strip_prefix('/').unwrap_or(path.as_str());
    let segs: Vec<&str> = trimmed.split('/').collect();

    let (route, allowed): (Route, &'static [&'static str]) = match segs.as_slice() {
        ["users", id] if !id.is_empty() => (Route::User(id.to_string()), M_PUT_DELETE),
        ["grants"] => (Route::Grants, M_PUT_DELETE),
        ["me"] => (Route::Me, M_GET),
        ["events"] => (Route::Events, M_GET_POST),
        ["events", id] if !id.is_empty() => (Route::Event(id.to_string()), M_GET_PATCH_DELETE),
        _ => return error_resp(StatusCode::NOT_FOUND, "not found"),
    };

    let method = parts.method.as_str().to_string();
    if !allowed.contains(&method.as_str()) {
        let mut r = error_resp(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        if let Ok(v) = HeaderValue::from_str(&allowed.join(", ")) {
            r.headers_mut().insert(header::ALLOW, v);
        }
        return r;
    }

    if let Some(len) = parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
    {
        if len > MAX_BODY as u64 {
            return error_resp(StatusCode::PAYLOAD_TOO_LARGE, "body too large");
        }
    }
    let bytes = match axum::body::to_bytes(body, MAX_BODY).await {
        Ok(b) => b,
        Err(_) => return error_resp(StatusCode::PAYLOAD_TOO_LARGE, "body too large"),
    };

    let query = parts.uri.query().map(|s| s.to_string());
    let fut = dispatch(&st, route, &method, &parts.headers, query.as_deref(), &bytes);
    match tokio::time::timeout(REQUEST_BUDGET, fut).await {
        Ok(Ok((code, v))) => json_resp(code, &v),
        Ok(Err(ApiErr(code, msg))) => error_resp(code, &msg),
        Err(_) => error_resp(StatusCode::SERVICE_UNAVAILABLE, "database unavailable"),
    }
}

async fn dispatch(
    st: &Inner,
    route: Route,
    method: &str,
    headers: &HeaderMap,
    query: Option<&str>,
    body: &[u8],
) -> R {
    ensure_ready(st).await?;
    let (user, role) = auth(st, headers).await?;
    match route {
        Route::User(id) => {
            if method == "PUT" {
                put_user(st, &role, &id, body).await
            } else {
                delete_user(st, &role, &id).await
            }
        }
        Route::Grants => {
            if method == "PUT" {
                put_grant(st, &role, body).await
            } else {
                delete_grant(st, &role, body).await
            }
        }
        Route::Me => get_me(st, &user, &role).await,
        Route::Events => {
            if method == "POST" {
                create_event(st, &user, &role, headers, body).await
            } else {
                list_events(st, &user, &role, query).await
            }
        }
        Route::Event(id) => match method {
            "GET" => get_event(st, &user, &role, &id).await,
            "PATCH" => patch_event(st, &user, &role, &id, headers, body).await,
            _ => delete_event(st, &user, &role, &id).await,
        },
    }
}

// ---------------------------------------------------------------- helpers

fn valid_name(s: &str) -> bool {
    let n = s.len();
    n >= 1
        && n <= 40
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn valid_kind(s: &str) -> bool {
    matches!(s, "person" | "vehicle" | "animal" | "motion")
}

fn parse_nonneg(s: &str) -> Option<i64> {
    if s.is_empty() || s.len() > 19 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<i64>().ok()
}

fn parse_id(s: &str) -> Option<i64> {
    parse_nonneg(s).filter(|v| *v > 0)
}

fn parse_obj(body: &[u8]) -> Result<Map<String, Value>, ApiErr> {
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(m)) => Ok(m),
        _ => Err(err(400, "body must be a JSON object")),
    }
}

fn get_str<'a>(m: &'a Map<String, Value>, k: &str) -> Result<&'a str, ApiErr> {
    m.get(k)
        .and_then(|v| v.as_str())
        .ok_or_else(|| err(400, &format!("{k} must be a string")))
}

fn require_admin(role: &str) -> Result<(), ApiErr> {
    if role == "admin" {
        Ok(())
    } else {
        Err(err(403, "admin only"))
    }
}

async fn auth(st: &Inner, headers: &HeaderMap) -> Result<(String, String), ApiErr> {
    let user = headers
        .get("x-user")
        .and_then(|v| v.to_str().ok())
        .filter(|u| valid_name(u))
        .ok_or_else(|| err(401, "missing or invalid X-User"))?
        .to_string();
    let mut role = sqlx::query_scalar::<_, String>("SELECT role FROM users WHERE id = $1")
        .bind(&user)
        .fetch_optional(&st.pool)
        .await?;
    if role.is_none() {
        bootstrap_admin(st).await?;
        role = sqlx::query_scalar::<_, String>("SELECT role FROM users WHERE id = $1")
            .bind(&user)
            .fetch_optional(&st.pool)
            .await?;
    }
    match role {
        Some(r) => Ok((user, r)),
        None => Err(err(401, "unknown user")),
    }
}

/// 0 = none, 1 = view, 2 = manage.
async fn level_for(st: &Inner, user: &str, role: &str, camera: &str) -> Result<u8, ApiErr> {
    if role == "admin" {
        return Ok(2);
    }
    let levels = sqlx::query_scalar::<_, String>(
        "SELECT level FROM grants WHERE user_id = $1 AND (camera = $2 OR camera = '*')",
    )
    .bind(user)
    .bind(camera)
    .fetch_all(&st.pool)
    .await?;
    let mut lvl = levels
        .iter()
        .map(|l| if l == "manage" { 2u8 } else { 1u8 })
        .max()
        .unwrap_or(0);
    if role == "device" && lvl > 1 {
        lvl = 1;
    }
    Ok(lvl)
}

fn ev_json(r: &PgRow) -> Result<Value, sqlx::Error> {
    let id: i64 = r.try_get("id")?;
    let camera: String = r.try_get("camera")?;
    let at: i64 = r.try_get("ts")?;
    let kind: String = r.try_get("kind")?;
    let labels: Vec<String> = r.try_get("labels")?;
    let note: String = r.try_get("note")?;
    let version: i64 = r.try_get("version")?;
    Ok(json!({
        "id": id.to_string(),
        "camera": camera,
        "at": at,
        "kind": kind,
        "labels": labels,
        "note": note,
        "version": version,
    }))
}

async fn fetch_event(st: &Inner, id: i64) -> Result<Option<PgRow>, ApiErr> {
    let row = sqlx::query(
        "SELECT id, camera, ts, kind, labels, note, version FROM events WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&st.pool)
    .await?;
    Ok(row)
}

// ---------------------------------------------------------------- users & grants

async fn put_user(st: &Inner, role: &str, id: &str, body: &[u8]) -> R {
    require_admin(role)?;
    if !valid_name(id) {
        return Err(err(400, "invalid user id"));
    }
    let m = parse_obj(body)?;
    let new_role = get_str(&m, "role")?;
    if !matches!(new_role, "admin" | "member" | "device") {
        return Err(err(400, "invalid role"));
    }

    let mut tx = st.pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(USERS_LOCK)
        .execute(&mut *tx)
        .await?;
    let cur = sqlx::query_scalar::<_, String>("SELECT role FROM users WHERE id = $1 FOR UPDATE")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
    if cur.as_deref() == Some("admin") && new_role != "admin" {
        let n = sqlx::query_scalar::<_, i64>("SELECT count(*) FROM users WHERE role = 'admin'")
            .fetch_one(&mut *tx)
            .await?;
        if n <= 1 {
            return Err(err(409, "cannot change the role of the last admin"));
        }
    }
    if new_role == "device" {
        let has = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM grants WHERE user_id = $1 AND level = 'manage')",
        )
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
        if has {
            return Err(err(409, "user has a manage grant"));
        }
    }
    sqlx::query(
        "INSERT INTO users (id, role) VALUES ($1, $2) \
         ON CONFLICT (id) DO UPDATE SET role = EXCLUDED.role",
    )
    .bind(id)
    .bind(new_role)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok((StatusCode::OK, json!({})))
}

async fn delete_user(st: &Inner, role: &str, id: &str) -> R {
    require_admin(role)?;
    if !valid_name(id) {
        return Err(err(404, "no such user"));
    }
    let mut tx = st.pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(USERS_LOCK)
        .execute(&mut *tx)
        .await?;
    let cur = sqlx::query_scalar::<_, String>("SELECT role FROM users WHERE id = $1 FOR UPDATE")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
    let cur = match cur {
        Some(c) => c,
        None => return Err(err(404, "no such user")),
    };
    if cur == "admin" {
        let n = sqlx::query_scalar::<_, i64>("SELECT count(*) FROM users WHERE role = 'admin'")
            .fetch_one(&mut *tx)
            .await?;
        if n <= 1 {
            return Err(err(409, "cannot delete the last admin"));
        }
    }
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok((StatusCode::OK, json!({})))
}

fn grant_target(m: &Map<String, Value>) -> Result<(String, String), ApiErr> {
    let user = get_str(m, "user")?;
    if !valid_name(user) {
        return Err(err(400, "invalid user"));
    }
    let camera = get_str(m, "camera")?;
    if camera != "*" && !valid_name(camera) {
        return Err(err(400, "invalid camera"));
    }
    Ok((user.to_string(), camera.to_string()))
}

async fn put_grant(st: &Inner, role: &str, body: &[u8]) -> R {
    require_admin(role)?;
    let m = parse_obj(body)?;
    let (user, camera) = grant_target(&m)?;
    let level = get_str(&m, "level")?;
    if level != "view" && level != "manage" {
        return Err(err(400, "invalid level"));
    }

    let mut tx = st.pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(USERS_LOCK)
        .execute(&mut *tx)
        .await?;
    let target = sqlx::query_scalar::<_, String>("SELECT role FROM users WHERE id = $1 FOR UPDATE")
        .bind(&user)
        .fetch_optional(&mut *tx)
        .await?;
    let target = match target {
        Some(t) => t,
        None => return Err(err(404, "no such user")),
    };
    if target == "device" && level == "manage" {
        return Err(err(422, "a device cannot be given manage"));
    }
    sqlx::query(
        "INSERT INTO grants (user_id, camera, level) VALUES ($1, $2, $3) \
         ON CONFLICT (user_id, camera) DO UPDATE SET level = EXCLUDED.level",
    )
    .bind(&user)
    .bind(&camera)
    .bind(level)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok((StatusCode::OK, json!({})))
}

async fn delete_grant(st: &Inner, role: &str, body: &[u8]) -> R {
    require_admin(role)?;
    let m = parse_obj(body)?;
    let (user, camera) = grant_target(&m)?;
    let mut tx = st.pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(USERS_LOCK)
        .execute(&mut *tx)
        .await?;
    let res = sqlx::query("DELETE FROM grants WHERE user_id = $1 AND camera = $2")
        .bind(&user)
        .bind(&camera)
        .execute(&mut *tx)
        .await?;
    if res.rows_affected() == 0 {
        return Err(err(404, "no such grant"));
    }
    tx.commit().await?;
    Ok((StatusCode::OK, json!({})))
}

async fn get_me(st: &Inner, user: &str, role: &str) -> R {
    let rows = sqlx::query(
        "SELECT camera, level FROM grants WHERE user_id = $1 ORDER BY camera COLLATE \"C\"",
    )
    .bind(user)
    .fetch_all(&st.pool)
    .await?;
    let mut grants = Vec::with_capacity(rows.len());
    for r in &rows {
        let camera: String = r.try_get("camera")?;
        let level: String = r.try_get("level")?;
        grants.push(json!({ "camera": camera, "level": level }));
    }
    Ok((
        StatusCode::OK,
        json!({ "user": user, "role": role, "grants": grants }),
    ))
}

// ---------------------------------------------------------------- events

struct NewEvent {
    camera: String,
    at: i64,
    kind: String,
    labels: Vec<String>,
}

fn parse_new_event(m: &Map<String, Value>) -> Result<NewEvent, ApiErr> {
    let camera = get_str(m, "camera")?;
    if !valid_name(camera) {
        return Err(err(400, "invalid camera"));
    }
    let at = m
        .get("at")
        .and_then(|v| v.as_i64())
        .filter(|v| *v >= 0)
        .ok_or_else(|| err(400, "at must be a non-negative integer"))?;
    let kind = get_str(m, "kind")?;
    if !valid_kind(kind) {
        return Err(err(400, "invalid kind"));
    }
    let mut labels: Vec<String> = Vec::new();
    match m.get("labels") {
        None => {}
        Some(Value::Array(arr)) => {
            if arr.len() > 16 {
                return Err(err(400, "too many labels"));
            }
            for l in arr {
                let s = l
                    .as_str()
                    .ok_or_else(|| err(400, "labels must be strings"))?;
                let n = s.chars().count();
                if n < 1 || n > 40 {
                    return Err(err(400, "label length must be 1 to 40"));
                }
                if labels.iter().any(|x| x == s) {
                    return Err(err(400, "labels must be distinct"));
                }
                labels.push(s.to_string());
            }
        }
        Some(_) => return Err(err(400, "labels must be an array")),
    }
    Ok(NewEvent {
        camera: camera.to_string(),
        at,
        kind: kind.to_string(),
        labels,
    })
}

async fn create_event(st: &Inner, user: &str, role: &str, headers: &HeaderMap, body: &[u8]) -> R {
    let m = parse_obj(body)?;
    let ne = parse_new_event(&m)?;
    let idem: Option<String> = match headers.get("idempotency-key") {
        None => None,
        Some(v) => {
            let s = v
                .to_str()
                .map_err(|_| err(400, "invalid Idempotency-Key"))?;
            let n = s.chars().count();
            if n < 1 || n > 100 {
                return Err(err(400, "invalid Idempotency-Key"));
            }
            Some(s.to_string())
        }
    };
    if level_for(st, user, role, &ne.camera).await? < 2 {
        return Err(err(403, "manage required on this camera"));
    }
    let canon = serde_json::to_string(&json!({
        "camera": ne.camera,
        "at": ne.at,
        "kind": ne.kind,
        "labels": ne.labels,
    }))
    .unwrap_or_default();

    let mut tx = st.pool.begin().await?;
    if let Some(key) = &idem {
        sqlx::query(
            "DELETE FROM idem WHERE user_id = $1 AND ikey = $2 \
             AND created_at < now() - interval '24 hours'",
        )
        .bind(user)
        .bind(key)
        .execute(&mut *tx)
        .await?;
        // Blocks behind a concurrent uncommitted insert of the same key.
        let ins = sqlx::query(
            "INSERT INTO idem (user_id, ikey, request) VALUES ($1, $2, $3) \
             ON CONFLICT (user_id, ikey) DO NOTHING",
        )
        .bind(user)
        .bind(key)
        .bind(&canon)
        .execute(&mut *tx)
        .await?;
        if ins.rows_affected() == 0 {
            let row = sqlx::query(
                "SELECT request, event_id, response FROM idem WHERE user_id = $1 AND ikey = $2",
            )
            .bind(user)
            .bind(key)
            .fetch_optional(&mut *tx)
            .await?;
            tx.commit().await?;
            let row = match row {
                Some(r) => r,
                None => return Err(err(503, "please retry")),
            };
            let stored: String = row.try_get("request")?;
            if stored != canon {
                return Err(err(409, "Idempotency-Key reused with a different body"));
            }
            let event_id: Option<i64> = row.try_get("event_id")?;
            let response: Option<String> = row.try_get("response")?;
            if let Some(eid) = event_id {
                if let Some(r) = fetch_event(st, eid).await? {
                    return Ok((StatusCode::CREATED, ev_json(&r)?));
                }
            }
            if let Some(resp) = response {
                if let Ok(v) = serde_json::from_str::<Value>(&resp) {
                    return Ok((StatusCode::CREATED, v));
                }
            }
            return Err(err(503, "please retry"));
        }
    }

    let row = sqlx::query(
        "INSERT INTO events (camera, ts, kind, labels) VALUES ($1, $2, $3, $4) \
         RETURNING id, camera, ts, kind, labels, note, version",
    )
    .bind(ne.camera.clone())
    .bind(ne.at)
    .bind(ne.kind.clone())
    .bind(ne.labels.clone())
    .fetch_one(&mut *tx)
    .await?;
    let ev = ev_json(&row)?;
    if let Some(key) = &idem {
        let eid: i64 = row.try_get("id")?;
        sqlx::query("UPDATE idem SET event_id = $3, response = $4 WHERE user_id = $1 AND ikey = $2")
            .bind(user)
            .bind(key)
            .bind(eid)
            .bind(ev.to_string())
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok((StatusCode::CREATED, ev))
}

async fn get_event(st: &Inner, user: &str, role: &str, id: &str) -> R {
    let id = parse_id(id).ok_or_else(|| err(404, "not found"))?;
    let row = fetch_event(st, id)
        .await?
        .ok_or_else(|| err(404, "not found"))?;
    let camera: String = row.try_get("camera")?;
    if level_for(st, user, role, &camera).await? < 1 {
        return Err(err(404, "not found"));
    }
    Ok((StatusCode::OK, ev_json(&row)?))
}

fn parse_if_match(v: &str) -> Option<i64> {
    let s = v.trim();
    let s = s.strip_prefix("W/").unwrap_or(s);
    let s = s.trim_matches('"').trim();
    parse_nonneg(s)
}

async fn patch_event(
    st: &Inner,
    user: &str,
    role: &str,
    id: &str,
    headers: &HeaderMap,
    body: &[u8],
) -> R {
    let id = parse_id(id).ok_or_else(|| err(404, "not found"))?;
    let row = fetch_event(st, id)
        .await?
        .ok_or_else(|| err(404, "not found"))?;
    let camera: String = row.try_get("camera")?;
    let lvl = level_for(st, user, role, &camera).await?;
    if lvl < 1 {
        return Err(err(404, "not found"));
    }
    if lvl < 2 {
        return Err(err(403, "manage required on this camera"));
    }
    let if_match = match headers.get(header::IF_MATCH) {
        None => return Err(err(428, "If-Match required")),
        Some(v) => v.to_str().ok().and_then(parse_if_match),
    };
    let m = parse_obj(body)?;
    let note = get_str(&m, "note")?;
    if note.chars().count() > 2000 {
        return Err(err(400, "note too long"));
    }
    let version = match if_match {
        Some(v) => v,
        None => return Err(err(412, "version is not current")),
    };
    let updated = sqlx::query(
        "UPDATE events SET note = $1, version = version + 1 WHERE id = $2 AND version = $3 \
         RETURNING id, camera, ts, kind, labels, note, version",
    )
    .bind(note)
    .bind(id)
    .bind(version)
    .fetch_optional(&st.pool)
    .await?;
    match updated {
        Some(r) => Ok((StatusCode::OK, ev_json(&r)?)),
        None => {
            if fetch_event(st, id).await?.is_some() {
                Err(err(412, "version is not current"))
            } else {
                Err(err(404, "not found"))
            }
        }
    }
}

async fn delete_event(st: &Inner, user: &str, role: &str, id: &str) -> R {
    let id = parse_id(id).ok_or_else(|| err(404, "not found"))?;
    let row = fetch_event(st, id)
        .await?
        .ok_or_else(|| err(404, "not found"))?;
    let camera: String = row.try_get("camera")?;
    let lvl = level_for(st, user, role, &camera).await?;
    if lvl < 1 {
        return Err(err(404, "not found"));
    }
    if lvl < 2 {
        return Err(err(403, "manage required on this camera"));
    }
    let res = sqlx::query("DELETE FROM events WHERE id = $1")
        .bind(id)
        .execute(&st.pool)
        .await?;
    if res.rows_affected() == 0 {
        return Err(err(404, "not found"));
    }
    Ok((StatusCode::OK, json!({})))
}

fn parse_cursor(s: &str) -> Option<(i64, i64)> {
    let (a, b) = s.split_once('.')?;
    let at = parse_nonneg(a)?;
    let id = parse_id(b)?;
    if format!("{at}.{id}") != s {
        return None;
    }
    Some((at, id))
}

async fn list_events(st: &Inner, user: &str, role: &str, query: Option<&str>) -> R {
    let params: Vec<(String, String)> = serde_urlencoded::from_str(query.unwrap_or(""))
        .map_err(|_| err(400, "invalid query string"))?;
    let mut camera: Option<String> = None;
    let mut kind: Option<String> = None;
    let mut from: Option<i64> = None;
    let mut to: Option<i64> = None;
    let mut limit: i64 = 50;
    let mut after: Option<(i64, i64)> = None;
    for (k, v) in &params {
        match k.as_str() {
            "camera" => {
                if !valid_name(v) {
                    return Err(err(400, "invalid camera"));
                }
                camera = Some(v.clone());
            }
            "kind" => {
                if !valid_kind(v) {
                    return Err(err(400, "invalid kind"));
                }
                kind = Some(v.clone());
            }
            "from" => from = Some(parse_nonneg(v).ok_or_else(|| err(400, "invalid from"))?),
            "to" => to = Some(parse_nonneg(v).ok_or_else(|| err(400, "invalid to"))?),
            "limit" => {
                let l = parse_nonneg(v).ok_or_else(|| err(400, "invalid limit"))?;
                if !(1..=500).contains(&l) {
                    return Err(err(400, "invalid limit"));
                }
                limit = l;
            }
            "after" => after = Some(parse_cursor(v).ok_or_else(|| err(400, "invalid after"))?),
            _ => {}
        }
    }
    let is_admin = role == "admin";
    let rows = sqlx::query(
        "SELECT e.id, e.camera, e.ts, e.kind, e.labels, e.note, e.version FROM events e \
         WHERE ($1::text IS NULL OR e.camera = $1::text) \
           AND ($2::text IS NULL OR e.kind = $2::text) \
           AND ($3::bigint IS NULL OR e.ts >= $3::bigint) \
           AND ($4::bigint IS NULL OR e.ts < $4::bigint) \
           AND ($5::bigint IS NULL OR (e.ts, e.id) < ($5::bigint, $6::bigint)) \
           AND ($7::boolean OR EXISTS (SELECT 1 FROM grants g WHERE g.user_id = $8::text \
                AND (g.camera = e.camera OR g.camera = '*'))) \
         ORDER BY e.ts DESC, e.id DESC \
         LIMIT $9::bigint",
    )
    .bind(camera)
    .bind(kind)
    .bind(from)
    .bind(to)
    .bind(after.map(|a| a.0))
    .bind(after.map(|a| a.1))
    .bind(is_admin)
    .bind(user)
    .bind(limit + 1)
    .fetch_all(&st.pool)
    .await?;

    let more = (rows.len() as i64) > limit;
    let mut events = Vec::new();
    let mut last: Option<(i64, i64)> = None;
    for r in rows.iter().take(limit as usize) {
        let id: i64 = r.try_get("id")?;
        let at: i64 = r.try_get("ts")?;
        last = Some((at, id));
        events.push(ev_json(r)?);
    }
    let next = match (more, last) {
        (true, Some((at, id))) => Value::String(format!("{at}.{id}")),
        _ => Value::Null,
    };
    Ok((StatusCode::OK, json!({ "events": events, "next": next })))
}
