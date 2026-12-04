use axum::{
    body::Bytes,
    extract::{Request, State},
    http::{header, HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    Router,
};
use serde_json::{json, Map, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use sqlx::PgPool;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

const BODY_LIMIT: usize = 64 * 1024;
const REQUEST_DEADLINE: Duration = Duration::from_millis(1900);

struct AppState {
    pool: PgPool,
    admin: String,
    schema_ok: AtomicBool,
    schema_lock: tokio::sync::Mutex<()>,
}

type St = Arc<AppState>;

struct ApiErr(StatusCode);

impl From<sqlx::Error> for ApiErr {
    fn from(e: sqlx::Error) -> Self {
        eprintln!("database error: {e}");
        ApiErr(StatusCode::SERVICE_UNAVAILABLE)
    }
}

impl IntoResponse for ApiErr {
    fn into_response(self) -> Response {
        let msg = self.0.canonical_reason().unwrap_or("error");
        jresp(self.0, json!({ "error": msg }))
    }
}

fn jresp(status: StatusCode, v: Value) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "application/json")],
        v.to_string(),
    )
        .into_response()
}

fn ok_empty() -> Response {
    jresp(StatusCode::OK, json!({}))
}

const BAD: ApiErr = ApiErr(StatusCode::BAD_REQUEST);
const UNAUTH: ApiErr = ApiErr(StatusCode::UNAUTHORIZED);
const FORBIDDEN: ApiErr = ApiErr(StatusCode::FORBIDDEN);
const NOT_FOUND: ApiErr = ApiErr(StatusCode::NOT_FOUND);
const CONFLICT: ApiErr = ApiErr(StatusCode::CONFLICT);

fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 40
        && s
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

const KINDS: [&str; 4] = ["person", "vehicle", "animal", "motion"];

// ---------------------------------------------------------------- schema

const SCHEMA: [&str; 7] = [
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
        seq bigserial PRIMARY KEY,
        camera text NOT NULL,
        at bigint NOT NULL,
        kind text NOT NULL,
        labels text[] NOT NULL,
        note text NOT NULL DEFAULT '',
        version bigint NOT NULL DEFAULT 1
    )",
    "CREATE INDEX IF NOT EXISTS events_at_seq ON events (at DESC, seq DESC)",
    "CREATE INDEX IF NOT EXISTS events_cam_at_seq ON events (camera, at DESC, seq DESC)",
    "CREATE TABLE IF NOT EXISTS idem (
        user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        key text NOT NULL,
        body text NOT NULL,
        event_seq bigint NOT NULL,
        response text NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (user_id, key)
    )",
    "CREATE INDEX IF NOT EXISTS grants_user ON grants (user_id)",
];

async fn init_schema(st: &AppState) -> Result<(), ApiErr> {
    let mut tx = st.pool.begin().await?;
    sqlx::query("SELECT 1 FROM pg_advisory_xact_lock(7001)")
        .execute(&mut *tx)
        .await?;
    for stmt in SCHEMA.iter() {
        sqlx::query(stmt).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    bootstrap_admin(st).await?;
    Ok(())
}

async fn ensure_ready(st: &AppState) -> Result<(), ApiErr> {
    if st.schema_ok.load(Ordering::Acquire) {
        return Ok(());
    }
    let _g = st.schema_lock.lock().await;
    if st.schema_ok.load(Ordering::Acquire) {
        return Ok(());
    }
    init_schema(st).await?;
    st.schema_ok.store(true, Ordering::Release);
    Ok(())
}

async fn bootstrap_admin(st: &AppState) -> Result<(), ApiErr> {
    if !valid_name(&st.admin) {
        return Ok(());
    }
    sqlx::query(
        "INSERT INTO users (id, role) SELECT $1, 'admin' \
         WHERE NOT EXISTS (SELECT 1 FROM users) ON CONFLICT (id) DO NOTHING",
    )
    .bind(&st.admin)
    .execute(&st.pool)
    .await?;
    Ok(())
}

// ---------------------------------------------------------------- auth

struct Caller {
    id: String,
    role: String,
}

impl Caller {
    fn is_admin(&self) -> bool {
        self.role == "admin"
    }
}

async fn fetch_role(pool: &PgPool, id: &str) -> Result<Option<String>, ApiErr> {
    Ok(
        sqlx::query_scalar::<_, String>("SELECT role FROM users WHERE id = $1")
            .bind(id)
            .fetch_optional(pool)
            .await?,
    )
}

async fn auth(st: &AppState, headers: &HeaderMap) -> Result<Caller, ApiErr> {
    let id = headers
        .get("x-user")
        .and_then(|v| v.to_str().ok())
        .filter(|s| valid_name(s))
        .ok_or(UNAUTH)?
        .to_string();
    let role = match fetch_role(&st.pool, &id).await? {
        Some(r) => r,
        None => {
            bootstrap_admin(st).await?;
            fetch_role(&st.pool, &id).await?.ok_or(UNAUTH)?
        }
    };
    Ok(Caller { id, role })
}

/// 0 = none, 1 = view, 2 = manage
async fn access(st: &AppState, c: &Caller, camera: &str) -> Result<u8, ApiErr> {
    if c.is_admin() {
        return Ok(2);
    }
    let levels = sqlx::query_scalar::<_, String>(
        "SELECT level FROM grants WHERE user_id = $1 AND (camera = $2 OR camera = '*')",
    )
    .bind(&c.id)
    .bind(camera)
    .fetch_all(&st.pool)
    .await?;
    let mut l = 0u8;
    for x in levels {
        let v = if x == "manage" { 2 } else { 1 };
        if v > l {
            l = v;
        }
    }
    if c.role == "device" && l > 1 {
        l = 1;
    }
    Ok(l)
}

// ---------------------------------------------------------------- routing

enum Route {
    User(String),
    Grants,
    Me,
    Events,
    Event(String),
}

async fn handler(State(st): State<St>, req: Request) -> Response {
    match tokio::time::timeout(REQUEST_DEADLINE, route(st, req)).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => e.into_response(),
        Err(_) => ApiErr(StatusCode::SERVICE_UNAVAILABLE).into_response(),
    }
}

async fn route(st: St, req: Request) -> Result<Response, ApiErr> {
    let (parts, body) = req.into_parts();
    let path = parts.uri.path().to_string();
    let query = parts.uri.query().unwrap_or("").to_string();
    let segs: Vec<&str> = path.split('/').collect();
    let r = match segs.as_slice() {
        ["", "users", id] if !id.is_empty() => Route::User(id.to_string()),
        ["", "grants"] => Route::Grants,
        ["", "me"] => Route::Me,
        ["", "events"] => Route::Events,
        ["", "events", id] if !id.is_empty() => Route::Event(id.to_string()),
        _ => return Err(NOT_FOUND),
    };
    let m = &parts.method;
    let allowed = match r {
        Route::User(_) => *m == Method::PUT || *m == Method::DELETE,
        Route::Grants => *m == Method::PUT || *m == Method::DELETE,
        Route::Me => *m == Method::GET,
        Route::Events => *m == Method::GET || *m == Method::POST,
        Route::Event(_) => *m == Method::GET || *m == Method::PATCH || *m == Method::DELETE,
    };
    if !allowed {
        return Err(ApiErr(StatusCode::METHOD_NOT_ALLOWED));
    }

    let too_large = ApiErr(StatusCode::PAYLOAD_TOO_LARGE);
    if let Some(len) = parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
    {
        if len > BODY_LIMIT as u64 {
            return Err(too_large);
        }
    }
    let bytes = axum::body::to_bytes(body, BODY_LIMIT)
        .await
        .map_err(|_| ApiErr(StatusCode::PAYLOAD_TOO_LARGE))?;

    ensure_ready(&st).await?;
    let c = auth(&st, &parts.headers).await?;
    let h = &parts.headers;

    match r {
        Route::User(id) => {
            if *m == Method::PUT {
                put_user(&st, &c, &id, &bytes).await
            } else {
                delete_user(&st, &c, &id).await
            }
        }
        Route::Grants => {
            if *m == Method::PUT {
                put_grant(&st, &c, &bytes).await
            } else {
                delete_grant(&st, &c, &bytes).await
            }
        }
        Route::Me => get_me(&st, &c).await,
        Route::Events => {
            if *m == Method::GET {
                list_events(&st, &c, &query).await
            } else {
                create_event(&st, &c, h, &bytes).await
            }
        }
        Route::Event(id) => {
            if *m == Method::GET {
                get_event(&st, &c, &id).await
            } else if *m == Method::PATCH {
                patch_event(&st, &c, h, &id, &bytes).await
            } else {
                delete_event(&st, &c, &id).await
            }
        }
    }
}

fn parse_obj(b: &Bytes) -> Result<Map<String, Value>, ApiErr> {
    match serde_json::from_slice::<Value>(b) {
        Ok(Value::Object(m)) => Ok(m),
        _ => Err(BAD),
    }
}

fn get_str<'a>(m: &'a Map<String, Value>, k: &str) -> Option<&'a str> {
    m.get(k).and_then(|v| v.as_str())
}

// ---------------------------------------------------------------- users and grants

async fn lock_users(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>) -> Result<(), ApiErr> {
    sqlx::query("SELECT 1 FROM pg_advisory_xact_lock(7002)")
        .execute(&mut **tx)
        .await?;
    Ok(())
}

async fn put_user(st: &AppState, c: &Caller, id: &str, b: &Bytes) -> Result<Response, ApiErr> {
    if !c.is_admin() {
        return Err(FORBIDDEN);
    }
    if !valid_name(id) {
        return Err(BAD);
    }
    let m = parse_obj(b)?;
    let role = get_str(&m, "role").ok_or(BAD)?;
    if role != "admin" && role != "member" && role != "device" {
        return Err(BAD);
    }
    let mut tx = st.pool.begin().await?;
    lock_users(&mut tx).await?;
    let cur = sqlx::query_scalar::<_, String>("SELECT role FROM users WHERE id = $1")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
    if cur.as_deref() == Some("admin") && role != "admin" {
        let n = sqlx::query_scalar::<_, i64>("SELECT count(*) FROM users WHERE role = 'admin'")
            .fetch_one(&mut *tx)
            .await?;
        if n <= 1 {
            return Err(CONFLICT);
        }
    }
    if role == "device" {
        let n = sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM grants WHERE user_id = $1 AND level = 'manage'",
        )
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
        if n > 0 {
            return Err(CONFLICT);
        }
    }
    sqlx::query(
        "INSERT INTO users (id, role) VALUES ($1, $2) \
         ON CONFLICT (id) DO UPDATE SET role = EXCLUDED.role",
    )
    .bind(id)
    .bind(role)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(ok_empty())
}

async fn delete_user(st: &AppState, c: &Caller, id: &str) -> Result<Response, ApiErr> {
    if !c.is_admin() {
        return Err(FORBIDDEN);
    }
    if !valid_name(id) {
        return Err(NOT_FOUND);
    }
    let mut tx = st.pool.begin().await?;
    lock_users(&mut tx).await?;
    let cur = sqlx::query_scalar::<_, String>("SELECT role FROM users WHERE id = $1")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
    let cur = cur.ok_or(NOT_FOUND)?;
    if cur == "admin" {
        let n = sqlx::query_scalar::<_, i64>("SELECT count(*) FROM users WHERE role = 'admin'")
            .fetch_one(&mut *tx)
            .await?;
        if n <= 1 {
            return Err(CONFLICT);
        }
    }
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(ok_empty())
}

fn valid_grant_camera(s: &str) -> bool {
    s == "*" || valid_name(s)
}

async fn put_grant(st: &AppState, c: &Caller, b: &Bytes) -> Result<Response, ApiErr> {
    if !c.is_admin() {
        return Err(FORBIDDEN);
    }
    let m = parse_obj(b)?;
    let user = get_str(&m, "user").filter(|s| valid_name(s)).ok_or(BAD)?;
    let camera = get_str(&m, "camera")
        .filter(|s| valid_grant_camera(s))
        .ok_or(BAD)?;
    let level = get_str(&m, "level").ok_or(BAD)?;
    if level != "view" && level != "manage" {
        return Err(BAD);
    }
    let mut tx = st.pool.begin().await?;
    lock_users(&mut tx).await?;
    let role = sqlx::query_scalar::<_, String>("SELECT role FROM users WHERE id = $1")
        .bind(user)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(NOT_FOUND)?;
    if role == "device" && level == "manage" {
        return Err(ApiErr(StatusCode::UNPROCESSABLE_ENTITY));
    }
    sqlx::query(
        "INSERT INTO grants (user_id, camera, level) VALUES ($1, $2, $3) \
         ON CONFLICT (user_id, camera) DO UPDATE SET level = EXCLUDED.level",
    )
    .bind(user)
    .bind(camera)
    .bind(level)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(ok_empty())
}

async fn delete_grant(st: &AppState, c: &Caller, b: &Bytes) -> Result<Response, ApiErr> {
    if !c.is_admin() {
        return Err(FORBIDDEN);
    }
    let m = parse_obj(b)?;
    let user = get_str(&m, "user").filter(|s| valid_name(s)).ok_or(BAD)?;
    let camera = get_str(&m, "camera")
        .filter(|s| valid_grant_camera(s))
        .ok_or(BAD)?;
    let mut tx = st.pool.begin().await?;
    lock_users(&mut tx).await?;
    let res = sqlx::query("DELETE FROM grants WHERE user_id = $1 AND camera = $2")
        .bind(user)
        .bind(camera)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    if res.rows_affected() == 0 {
        return Err(NOT_FOUND);
    }
    Ok(ok_empty())
}

async fn get_me(st: &AppState, c: &Caller) -> Result<Response, ApiErr> {
    let rows = sqlx::query_as::<_, (String, String)>(
        "SELECT camera, level FROM grants WHERE user_id = $1 ORDER BY camera COLLATE \"C\"",
    )
    .bind(&c.id)
    .fetch_all(&st.pool)
    .await?;
    let grants: Vec<Value> = rows
        .into_iter()
        .map(|(camera, level)| json!({ "camera": camera, "level": level }))
        .collect();
    Ok(jresp(
        StatusCode::OK,
        json!({ "user": c.id, "role": c.role, "grants": grants }),
    ))
}

// ---------------------------------------------------------------- events

type EvRow = (i64, String, i64, String, Vec<String>, String, i64);

fn ev_json(r: &EvRow) -> Value {
    json!({
        "id": r.0.to_string(),
        "camera": r.1,
        "at": r.2,
        "kind": r.3,
        "labels": r.4,
        "note": r.5,
        "version": r.6,
    })
}

fn parse_event_id(s: &str) -> Option<i64> {
    if s.is_empty() || s.len() > 18 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<i64>().ok().filter(|v| *v > 0)
}

async fn fetch_event(pool: &PgPool, seq: i64) -> Result<Option<EvRow>, ApiErr> {
    Ok(sqlx::query_as::<_, EvRow>(
        "SELECT seq, camera, at, kind, labels, note, version FROM events WHERE seq = $1",
    )
    .bind(seq)
    .fetch_optional(pool)
    .await?)
}

struct NewEvent {
    camera: String,
    at: i64,
    kind: String,
    labels: Vec<String>,
}

fn parse_new_event(b: &Bytes) -> Result<NewEvent, ApiErr> {
    let m = parse_obj(b)?;
    let camera = get_str(&m, "camera")
        .filter(|s| valid_name(s))
        .ok_or(BAD)?
        .to_string();
    let at = m
        .get("at")
        .and_then(|v| v.as_i64())
        .filter(|v| *v >= 0)
        .ok_or(BAD)?;
    let kind = get_str(&m, "kind")
        .filter(|s| KINDS.contains(s))
        .ok_or(BAD)?
        .to_string();
    let arr = m.get("labels").and_then(|v| v.as_array()).ok_or(BAD)?;
    if arr.len() > 16 {
        return Err(BAD);
    }
    let mut seen = HashSet::new();
    let mut labels = Vec::with_capacity(arr.len());
    for v in arr {
        let s = v.as_str().ok_or(BAD)?;
        let n = s.chars().count();
        if n < 1 || n > 40 {
            return Err(BAD);
        }
        if !seen.insert(s.to_string()) {
            return Err(BAD);
        }
        labels.push(s.to_string());
    }
    Ok(NewEvent {
        camera,
        at,
        kind,
        labels,
    })
}

async fn create_event(
    st: &AppState,
    c: &Caller,
    h: &HeaderMap,
    b: &Bytes,
) -> Result<Response, ApiErr> {
    let ev = parse_new_event(b)?;
    let key = match h.get("idempotency-key") {
        None => None,
        Some(v) => {
            let s = v.to_str().map_err(|_| BAD)?;
            let n = s.chars().count();
            if n < 1 || n > 100 {
                return Err(BAD);
            }
            Some(s.to_string())
        }
    };
    if access(st, c, &ev.camera).await? < 2 {
        return Err(FORBIDDEN);
    }

    const INSERT: &str = "INSERT INTO events (camera, at, kind, labels) VALUES ($1, $2, $3, $4) \
         RETURNING seq, camera, at, kind, labels, note, version";

    let key = match key {
        None => {
            let row = sqlx::query_as::<_, EvRow>(INSERT)
                .bind(&ev.camera)
                .bind(ev.at)
                .bind(&ev.kind)
                .bind(&ev.labels)
                .fetch_one(&st.pool)
                .await?;
            return Ok(jresp(StatusCode::CREATED, ev_json(&row)));
        }
        Some(k) => k,
    };

    let canonical = json!({
        "camera": ev.camera,
        "at": ev.at,
        "kind": ev.kind,
        "labels": ev.labels,
    })
    .to_string();

    let mut tx = st.pool.begin().await?;
    sqlx::query("SELECT 1 FROM pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("idem\n{}\n{}", c.id, key))
        .execute(&mut *tx)
        .await?;
    let prior = sqlx::query_as::<_, (String, i64, String)>(
        "SELECT body, event_seq, response FROM idem \
         WHERE user_id = $1 AND key = $2 AND created_at > now() - interval '24 hours'",
    )
    .bind(&c.id)
    .bind(&key)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some((body, seq, response)) = prior {
        tx.commit().await?;
        if body != canonical {
            return Err(CONFLICT);
        }
        if let Some(row) = fetch_event(&st.pool, seq).await? {
            return Ok(jresp(StatusCode::CREATED, ev_json(&row)));
        }
        let v: Value = serde_json::from_str(&response).unwrap_or(Value::Null);
        return Ok(jresp(StatusCode::CREATED, v));
    }
    let row = sqlx::query_as::<_, EvRow>(INSERT)
        .bind(&ev.camera)
        .bind(ev.at)
        .bind(&ev.kind)
        .bind(&ev.labels)
        .fetch_one(&mut *tx)
        .await?;
    let out = ev_json(&row);
    sqlx::query(
        "INSERT INTO idem (user_id, key, body, event_seq, response, created_at) \
         VALUES ($1, $2, $3, $4, $5, now()) \
         ON CONFLICT (user_id, key) DO UPDATE SET body = EXCLUDED.body, \
         event_seq = EXCLUDED.event_seq, response = EXCLUDED.response, created_at = now()",
    )
    .bind(&c.id)
    .bind(&key)
    .bind(&canonical)
    .bind(row.0)
    .bind(out.to_string())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(jresp(StatusCode::CREATED, out))
}

async fn get_event(st: &AppState, c: &Caller, id: &str) -> Result<Response, ApiErr> {
    let seq = parse_event_id(id).ok_or(NOT_FOUND)?;
    let row = fetch_event(&st.pool, seq).await?.ok_or(NOT_FOUND)?;
    if access(st, c, &row.1).await? < 1 {
        return Err(NOT_FOUND);
    }
    Ok(jresp(StatusCode::OK, ev_json(&row)))
}

fn parse_if_match(h: &HeaderMap) -> Result<i64, ApiErr> {
    let raw = h
        .get(header::IF_MATCH)
        .ok_or(ApiErr(StatusCode::PRECONDITION_REQUIRED))?;
    let mut s = raw.to_str().map_err(|_| BAD)?.trim();
    if let Some(r) = s.strip_prefix("W/") {
        s = r;
    }
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        s = &s[1..s.len() - 1];
    }
    s.trim().parse::<i64>().map_err(|_| BAD)
}

async fn patch_event(
    st: &AppState,
    c: &Caller,
    h: &HeaderMap,
    id: &str,
    b: &Bytes,
) -> Result<Response, ApiErr> {
    let seq = parse_event_id(id).ok_or(NOT_FOUND)?;
    let row = fetch_event(&st.pool, seq).await?.ok_or(NOT_FOUND)?;
    let lvl = access(st, c, &row.1).await?;
    if lvl < 1 {
        return Err(NOT_FOUND);
    }
    if lvl < 2 {
        return Err(FORBIDDEN);
    }
    let version = parse_if_match(h)?;
    let m = parse_obj(b)?;
    let note = get_str(&m, "note").ok_or(BAD)?;
    if note.chars().count() > 2000 {
        return Err(BAD);
    }
    let updated = sqlx::query_as::<_, EvRow>(
        "UPDATE events SET note = $1, version = version + 1 WHERE seq = $2 AND version = $3 \
         RETURNING seq, camera, at, kind, labels, note, version",
    )
    .bind(note)
    .bind(seq)
    .bind(version)
    .fetch_optional(&st.pool)
    .await?;
    match updated {
        Some(r) => Ok(jresp(StatusCode::OK, ev_json(&r))),
        None => {
            if fetch_event(&st.pool, seq).await?.is_some() {
                Err(ApiErr(StatusCode::PRECONDITION_FAILED))
            } else {
                Err(NOT_FOUND)
            }
        }
    }
}

async fn delete_event(st: &AppState, c: &Caller, id: &str) -> Result<Response, ApiErr> {
    let seq = parse_event_id(id).ok_or(NOT_FOUND)?;
    let row = fetch_event(&st.pool, seq).await?.ok_or(NOT_FOUND)?;
    let lvl = access(st, c, &row.1).await?;
    if lvl < 1 {
        return Err(NOT_FOUND);
    }
    if lvl < 2 {
        return Err(FORBIDDEN);
    }
    let res = sqlx::query("DELETE FROM events WHERE seq = $1")
        .bind(seq)
        .execute(&st.pool)
        .await?;
    if res.rows_affected() == 0 {
        return Err(NOT_FOUND);
    }
    Ok(ok_empty())
}

fn parse_nonneg(s: &str) -> Result<i64, ApiErr> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(BAD);
    }
    s.parse::<i64>().map_err(|_| BAD)
}

fn parse_cursor(s: &str) -> Result<(i64, i64), ApiErr> {
    let (a, b) = s.split_once('_').ok_or(BAD)?;
    let at = parse_nonneg(a)?;
    let seq = parse_nonneg(b)?;
    if seq < 1 {
        return Err(BAD);
    }
    Ok((at, seq))
}

async fn list_events(st: &AppState, c: &Caller, query: &str) -> Result<Response, ApiErr> {
    let mut camera: Option<String> = None;
    let mut kind: Option<String> = None;
    let mut from: Option<i64> = None;
    let mut to: Option<i64> = None;
    let mut limit: i64 = 50;
    let mut after: Option<(i64, i64)> = None;
    for (k, v) in form_urlencoded::parse(query.as_bytes()) {
        match &*k {
            "camera" => {
                if !valid_name(&v) {
                    return Err(BAD);
                }
                camera = Some(v.into_owned());
            }
            "kind" => {
                let vs: &str = &v;
                if !KINDS.contains(&vs) {
                    return Err(BAD);
                }
                kind = Some(v.into_owned());
            }
            "from" => from = Some(parse_nonneg(&v)?),
            "to" => to = Some(parse_nonneg(&v)?),
            "limit" => {
                let l = parse_nonneg(&v)?;
                if !(1..=500).contains(&l) {
                    return Err(BAD);
                }
                limit = l;
            }
            "after" => after = Some(parse_cursor(&v)?),
            _ => {}
        }
    }
    let rows = sqlx::query_as::<_, EvRow>(
        "SELECT e.seq, e.camera, e.at, e.kind, e.labels, e.note, e.version FROM events e \
         WHERE ($1::text IS NULL OR e.camera = $1::text) \
           AND ($2::text IS NULL OR e.kind = $2::text) \
           AND ($3::bigint IS NULL OR e.at >= $3::bigint) \
           AND ($4::bigint IS NULL OR e.at < $4::bigint) \
           AND ($5::bigint IS NULL OR (e.at, e.seq) < ($5::bigint, $6::bigint)) \
           AND ($7::boolean OR EXISTS (SELECT 1 FROM grants g WHERE g.user_id = $8::text \
                AND (g.camera = '*' OR g.camera = e.camera))) \
         ORDER BY e.at DESC, e.seq DESC \
         LIMIT $9::bigint",
    )
    .bind(camera)
    .bind(kind)
    .bind(from)
    .bind(to)
    .bind(after.map(|a| a.0))
    .bind(after.map(|a| a.1))
    .bind(c.is_admin())
    .bind(&c.id)
    .bind(limit + 1)
    .fetch_all(&st.pool)
    .await?;
    let mut rows = rows;
    let mut next = Value::Null;
    if rows.len() as i64 > limit {
        rows.truncate(limit as usize);
        if let Some(last) = rows.last() {
            next = Value::String(format!("{}_{}", last.2, last.0));
        }
    }
    let events: Vec<Value> = rows.iter().map(ev_json).collect();
    Ok(jresp(StatusCode::OK, json!({ "events": events, "next": next })))
}

// ---------------------------------------------------------------- main

#[tokio::main]
async fn main() {
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.trim().parse().ok())
        .unwrap_or(8080);
    let url = std::env::var("DATABASE_URL").unwrap_or_default();
    let admin = std::env::var("ADMIN").unwrap_or_default();

    let mut opts: PgConnectOptions = url.parse().expect("invalid DATABASE_URL");
    if !url.contains("sslmode") {
        opts = opts.ssl_mode(PgSslMode::Disable);
    }
    let pool = PgPoolOptions::new()
        .max_connections(10)
        .min_connections(0)
        .acquire_timeout(Duration::from_millis(1500))
        .test_before_acquire(true)
        .idle_timeout(Some(Duration::from_secs(60)))
        .connect_lazy_with(opts);

    let st: St = Arc::new(AppState {
        pool,
        admin,
        schema_ok: AtomicBool::new(false),
        schema_lock: tokio::sync::Mutex::new(()),
    });

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .expect("bind");

    let st2 = st.clone();
    tokio::spawn(async move {
        loop {
            if ensure_ready(&st2).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });

    let app = Router::new().fallback(handler).with_state(st);
    axum::serve(listener, app).await.expect("serve");
}
