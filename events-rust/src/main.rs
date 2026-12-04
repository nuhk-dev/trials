use std::collections::HashSet;
use std::env;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use axum::Router;
use deadpool_postgres::{Manager, ManagerConfig, Pool, RecyclingMethod, Runtime};
use serde_json::{json, Map, Value};
use tokio_postgres::{NoTls, Row};

type Tx<'a> = deadpool_postgres::Transaction<'a>;

const BODY_LIMIT: usize = 64 * 1024;
const REQUEST_BUDGET: Duration = Duration::from_millis(1800);
// The schema lock (7316402001) is written inline in SCHEMA_SQL.
const ACL_LOCK: i64 = 7_316_402_002;

const VIEW: u8 = 1;
const MANAGE: u8 = 2;

const SCHEMA_SQL: &str = r#"
SELECT pg_advisory_xact_lock(7316402001);
CREATE TABLE IF NOT EXISTS users (
    id text COLLATE "C" PRIMARY KEY,
    role text NOT NULL
);
CREATE TABLE IF NOT EXISTS grants (
    user_id text COLLATE "C" NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    camera text COLLATE "C" NOT NULL,
    level text NOT NULL,
    PRIMARY KEY (user_id, camera)
);
CREATE TABLE IF NOT EXISTS events (
    id text COLLATE "C" PRIMARY KEY,
    camera text COLLATE "C" NOT NULL,
    at bigint NOT NULL,
    kind text NOT NULL,
    labels text[] NOT NULL,
    note text NOT NULL DEFAULT '',
    version integer NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS events_at_id ON events (at DESC, id DESC);
CREATE INDEX IF NOT EXISTS events_camera_at_id ON events (camera, at DESC, id DESC);
CREATE TABLE IF NOT EXISTS idem (
    user_id text COLLATE "C" NOT NULL,
    key text COLLATE "C" NOT NULL,
    req text NOT NULL,
    event_id text NOT NULL,
    response text,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, key)
);
"#;

const BOOTSTRAP_SQL: &str = "INSERT INTO users (id, role) SELECT $1::text, 'admin' \
     WHERE NOT EXISTS (SELECT 1 FROM users) ON CONFLICT (id) DO NOTHING";

const LIST_SQL: &str = "SELECT id, camera, at, kind, labels, note, version FROM events \
     WHERE ($1::text IS NULL OR camera = $1::text) \
       AND ($2::text IS NULL OR kind = $2::text) \
       AND ($3::int8 IS NULL OR at >= $3::int8) \
       AND ($4::int8 IS NULL OR at < $4::int8) \
       AND ($5::bool OR camera = ANY($6::text[])) \
       AND ($7::int8 IS NULL OR (at, id) < ($7::int8, $8::text)) \
     ORDER BY at DESC, id DESC \
     LIMIT $9::int8";

// ---------------------------------------------------------------------------
// Errors and replies

enum ApiErr {
    Code(StatusCode, &'static str),
    Db(String),
}

type R<T> = Result<T, ApiErr>;

impl From<tokio_postgres::Error> for ApiErr {
    fn from(e: tokio_postgres::Error) -> Self {
        ApiErr::Db(e.to_string())
    }
}

impl From<deadpool_postgres::PoolError> for ApiErr {
    fn from(e: deadpool_postgres::PoolError) -> Self {
        ApiErr::Db(e.to_string())
    }
}

impl ApiErr {
    fn into_reply(self) -> Response {
        match self {
            ApiErr::Code(code, msg) => error_reply(code, msg),
            ApiErr::Db(msg) => {
                eprintln!("database error: {msg}");
                error_reply(StatusCode::SERVICE_UNAVAILABLE, "database unavailable")
            }
        }
    }
}

fn bad(msg: &'static str) -> ApiErr {
    ApiErr::Code(StatusCode::BAD_REQUEST, msg)
}

fn code(c: StatusCode, msg: &'static str) -> ApiErr {
    ApiErr::Code(c, msg)
}

fn reply(code: StatusCode, v: &Value) -> Response {
    let mut r = Response::new(Body::from(v.to_string()));
    *r.status_mut() = code;
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    r
}

fn error_reply(code: StatusCode, msg: &str) -> Response {
    reply(code, &json!({ "error": msg }))
}

fn ok_empty() -> Response {
    reply(StatusCode::OK, &json!({}))
}

// ---------------------------------------------------------------------------
// Validation helpers

fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 40
        && s
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn valid_kind(s: &str) -> bool {
    matches!(s, "person" | "vehicle" | "animal" | "motion")
}

fn valid_role(s: &str) -> bool {
    matches!(s, "admin" | "member" | "device")
}

fn valid_level(s: &str) -> bool {
    matches!(s, "view" | "manage")
}

fn parse_nonneg(s: &str) -> Option<i64> {
    if s.is_empty() || s.len() > 19 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<i64>().ok()
}

fn parse_obj(body: &[u8]) -> R<Map<String, Value>> {
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(m)) => Ok(m),
        _ => Err(bad("body must be a JSON object")),
    }
}

fn field_str<'a>(m: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    m.get(key).and_then(|v| v.as_str())
}

fn parse_cursor(s: &str) -> Option<(i64, String)> {
    let (a, i) = s.split_once('.')?;
    let at = parse_nonneg(a)?;
    if i.len() != 32 || !i.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    Some((at, i.to_string()))
}

fn make_cursor(at: i64, id: &str) -> String {
    format!("{at}.{id}")
}

fn parse_if_match(s: &str) -> Option<i64> {
    let t = s.trim();
    let t = t.strip_prefix("W/").unwrap_or(t);
    let t = t
        .strip_prefix('"')
        .and_then(|x| x.strip_suffix('"'))
        .unwrap_or(t);
    parse_nonneg(t.trim())
}

fn event_json(row: &Row) -> Value {
    let id: String = row.get("id");
    let camera: String = row.get("camera");
    let at: i64 = row.get("at");
    let kind: String = row.get("kind");
    let labels: Vec<String> = row.get("labels");
    let note: String = row.get("note");
    let version: i32 = row.get("version");
    json!({
        "id": id,
        "camera": camera,
        "at": at,
        "kind": kind,
        "labels": labels,
        "note": note,
        "version": version,
    })
}

// ---------------------------------------------------------------------------
// Application state

struct App {
    pool: Pool,
    admin: Option<String>,
    ready: AtomicBool,
    init_lock: tokio::sync::Mutex<()>,
}

impl App {
    async fn ensure_schema(&self) -> R<()> {
        if self.ready.load(Ordering::Acquire) {
            return Ok(());
        }
        let _guard = self.init_lock.lock().await;
        if self.ready.load(Ordering::Acquire) {
            return Ok(());
        }
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        tx.batch_execute(SCHEMA_SQL).await?;
        if let Some(admin) = self.admin.as_deref() {
            tx.execute(BOOTSTRAP_SQL, &[&admin]).await?;
        }
        tx.commit().await?;
        self.ready.store(true, Ordering::Release);
        Ok(())
    }
}

struct Caller {
    name: String,
    role: String,
    grants: Vec<(String, String)>,
}

impl Caller {
    fn is_admin(&self) -> bool {
        self.role == "admin"
    }

    fn level(&self, camera: &str) -> u8 {
        if self.is_admin() {
            return MANAGE;
        }
        let lvl = self
            .grants
            .iter()
            .filter(|(c, _)| c == camera || c == "*")
            .map(|(_, l)| if l == "manage" { MANAGE } else { VIEW })
            .max()
            .unwrap_or(0);
        if self.role == "device" {
            lvl.min(VIEW)
        } else {
            lvl
        }
    }

    /// (sees every camera, explicit camera list)
    fn visibility(&self) -> (bool, Vec<String>) {
        if self.is_admin() || self.grants.iter().any(|(c, _)| c == "*") {
            return (true, Vec::new());
        }
        (false, self.grants.iter().map(|(c, _)| c.clone()).collect())
    }

    fn require_admin(&self) -> R<()> {
        if self.is_admin() {
            Ok(())
        } else {
            Err(code(StatusCode::FORBIDDEN, "admin only"))
        }
    }
}

async fn load_caller(tx: &Tx<'_>, name: &str, admin: Option<&str>) -> R<Option<Caller>> {
    let mut row = tx
        .query_opt("SELECT role FROM users WHERE id = $1", &[&name])
        .await?;
    if row.is_none() {
        if let Some(admin) = admin {
            let n = tx.execute(BOOTSTRAP_SQL, &[&admin]).await?;
            if n > 0 {
                row = tx
                    .query_opt("SELECT role FROM users WHERE id = $1", &[&name])
                    .await?;
            }
        }
    }
    let Some(row) = row else {
        return Ok(None);
    };
    let role: String = row.get(0);
    let rows = tx
        .query(
            "SELECT camera, level FROM grants WHERE user_id = $1",
            &[&name],
        )
        .await?;
    let mut grants: Vec<(String, String)> = rows
        .iter()
        .map(|r| (r.get::<_, String>(0), r.get::<_, String>(1)))
        .collect();
    grants.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    Ok(Some(Caller {
        name: name.to_string(),
        role,
        grants,
    }))
}

async fn acl_lock(tx: &Tx<'_>) -> R<()> {
    tx.execute("SELECT pg_advisory_xact_lock($1::int8)", &[&ACL_LOCK])
        .await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Routing

enum Route {
    Me,
    PutUser(String),
    DeleteUser(String),
    PutGrant,
    DeleteGrant,
    ListEvents,
    PostEvent,
    GetEvent(String),
    PatchEvent(String),
    DeleteEvent(String),
}

/// Err(None) = 404, Err(Some(allow)) = 405.
fn route_of(method: &str, path: &str) -> Result<Route, Option<&'static str>> {
    let Some(rest) = path.strip_prefix('/') else {
        return Err(None);
    };
    let segs: Vec<&str> = rest.split('/').collect();
    match segs.as_slice() {
        ["me"] => match method {
            "GET" => Ok(Route::Me),
            _ => Err(Some("GET")),
        },
        ["users", id] if !id.is_empty() => match method {
            "PUT" => Ok(Route::PutUser(id.to_string())),
            "DELETE" => Ok(Route::DeleteUser(id.to_string())),
            _ => Err(Some("PUT, DELETE")),
        },
        ["grants"] => match method {
            "PUT" => Ok(Route::PutGrant),
            "DELETE" => Ok(Route::DeleteGrant),
            _ => Err(Some("PUT, DELETE")),
        },
        ["events"] => match method {
            "GET" => Ok(Route::ListEvents),
            "POST" => Ok(Route::PostEvent),
            _ => Err(Some("GET, POST")),
        },
        ["events", id] if !id.is_empty() => match method {
            "GET" => Ok(Route::GetEvent(id.to_string())),
            "PATCH" => Ok(Route::PatchEvent(id.to_string())),
            "DELETE" => Ok(Route::DeleteEvent(id.to_string())),
            _ => Err(Some("GET, PATCH, DELETE")),
        },
        _ => Err(None),
    }
}

async fn handle(State(app): State<Arc<App>>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let route = match route_of(parts.method.as_str(), parts.uri.path()) {
        Ok(r) => r,
        Err(None) => return error_reply(StatusCode::NOT_FOUND, "not found"),
        Err(Some(allow)) => {
            let mut r = error_reply(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
            r.headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static(allow));
            return r;
        }
    };

    if let Some(len) = parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
    {
        if len > BODY_LIMIT as u64 {
            return error_reply(StatusCode::PAYLOAD_TOO_LARGE, "body too large");
        }
    }
    let body = match axum::body::to_bytes(body, BODY_LIMIT).await {
        Ok(b) => b,
        Err(_) => return error_reply(StatusCode::PAYLOAD_TOO_LARGE, "body too large"),
    };

    let user = match parts.headers.get("x-user").and_then(|v| v.to_str().ok()) {
        Some(u) if valid_name(u) => u.to_string(),
        _ => return error_reply(StatusCode::UNAUTHORIZED, "missing or invalid X-User"),
    };
    let query = parts.uri.query().map(|s| s.to_string());

    let fut = process(&app, route, &user, &parts.headers, query.as_deref(), &body);
    match tokio::time::timeout(REQUEST_BUDGET, fut).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => e.into_reply(),
        Err(_) => error_reply(StatusCode::SERVICE_UNAVAILABLE, "database unavailable"),
    }
}

async fn process(
    app: &App,
    route: Route,
    user: &str,
    headers: &HeaderMap,
    query: Option<&str>,
    body: &[u8],
) -> R<Response> {
    app.ensure_schema().await?;
    let mut client = app.pool.get().await?;
    let tx = client.transaction().await?;

    let caller = match load_caller(&tx, user, app.admin.as_deref()).await? {
        Some(c) => c,
        None => {
            // Keep a bootstrap admin insert, if one happened.
            tx.commit().await?;
            return Err(code(StatusCode::UNAUTHORIZED, "unknown user"));
        }
    };

    let result = match route {
        Route::Me => Ok(me(&caller)),
        Route::PutUser(id) => put_user(&tx, &caller, &id, body).await,
        Route::DeleteUser(id) => delete_user(&tx, &caller, &id).await,
        Route::PutGrant => put_grant(&tx, &caller, body).await,
        Route::DeleteGrant => delete_grant(&tx, &caller, body).await,
        Route::ListEvents => list_events(&tx, &caller, query).await,
        Route::PostEvent => post_event(&tx, &caller, headers, body).await,
        Route::GetEvent(id) => get_event(&tx, &caller, &id).await,
        Route::PatchEvent(id) => patch_event(&tx, &caller, &id, headers, body).await,
        Route::DeleteEvent(id) => delete_event(&tx, &caller, &id).await,
    };

    match result {
        Ok(resp) => {
            tx.commit().await?;
            Ok(resp)
        }
        // Dropping the transaction rolls it back.
        Err(e) => Err(e),
    }
}

// ---------------------------------------------------------------------------
// Users and grants

fn me(caller: &Caller) -> Response {
    let grants: Vec<Value> = caller
        .grants
        .iter()
        .map(|(c, l)| json!({ "camera": c, "level": l }))
        .collect();
    reply(
        StatusCode::OK,
        &json!({ "user": caller.name, "role": caller.role, "grants": grants }),
    )
}

async fn put_user(tx: &Tx<'_>, caller: &Caller, id: &str, body: &[u8]) -> R<Response> {
    caller.require_admin()?;
    if !valid_name(id) {
        return Err(bad("invalid user id"));
    }
    let m = parse_obj(body)?;
    let role = match field_str(&m, "role") {
        Some(r) if valid_role(r) => r.to_string(),
        _ => return Err(bad("invalid role")),
    };

    acl_lock(tx).await?;
    let current: Option<String> = tx
        .query_opt("SELECT role FROM users WHERE id = $1", &[&id])
        .await?
        .map(|r| r.get(0));

    if current.as_deref() == Some("admin") && role != "admin" {
        let n: i64 = tx
            .query_one("SELECT count(*) FROM users WHERE role = 'admin'", &[])
            .await?
            .get(0);
        if n <= 1 {
            return Err(code(StatusCode::CONFLICT, "cannot demote the last admin"));
        }
    }
    if role == "device" {
        let has_manage = tx
            .query_opt(
                "SELECT 1 FROM grants WHERE user_id = $1 AND level = 'manage' LIMIT 1",
                &[&id],
            )
            .await?
            .is_some();
        if has_manage {
            return Err(code(StatusCode::CONFLICT, "user has a manage grant"));
        }
    }
    tx.execute(
        "INSERT INTO users (id, role) VALUES ($1, $2) \
         ON CONFLICT (id) DO UPDATE SET role = EXCLUDED.role",
        &[&id, &role],
    )
    .await?;
    Ok(ok_empty())
}

async fn delete_user(tx: &Tx<'_>, caller: &Caller, id: &str) -> R<Response> {
    caller.require_admin()?;
    if !valid_name(id) {
        return Err(bad("invalid user id"));
    }
    acl_lock(tx).await?;
    let current: Option<String> = tx
        .query_opt("SELECT role FROM users WHERE id = $1", &[&id])
        .await?
        .map(|r| r.get(0));
    let Some(current) = current else {
        return Err(code(StatusCode::NOT_FOUND, "no such user"));
    };
    if current == "admin" {
        let n: i64 = tx
            .query_one("SELECT count(*) FROM users WHERE role = 'admin'", &[])
            .await?
            .get(0);
        if n <= 1 {
            return Err(code(StatusCode::CONFLICT, "cannot delete the last admin"));
        }
    }
    tx.execute("DELETE FROM grants WHERE user_id = $1", &[&id])
        .await?;
    tx.execute("DELETE FROM idem WHERE user_id = $1", &[&id])
        .await?;
    tx.execute("DELETE FROM users WHERE id = $1", &[&id]).await?;
    Ok(ok_empty())
}

fn grant_target(m: &Map<String, Value>) -> R<(String, String)> {
    let user = match field_str(m, "user") {
        Some(u) if valid_name(u) => u.to_string(),
        _ => return Err(bad("invalid user")),
    };
    let camera = match field_str(m, "camera") {
        Some(c) if c == "*" || valid_name(c) => c.to_string(),
        _ => return Err(bad("invalid camera")),
    };
    Ok((user, camera))
}

async fn put_grant(tx: &Tx<'_>, caller: &Caller, body: &[u8]) -> R<Response> {
    caller.require_admin()?;
    let m = parse_obj(body)?;
    let (user, camera) = grant_target(&m)?;
    let level = match field_str(&m, "level") {
        Some(l) if valid_level(l) => l.to_string(),
        _ => return Err(bad("invalid level")),
    };

    acl_lock(tx).await?;
    let role: Option<String> = tx
        .query_opt("SELECT role FROM users WHERE id = $1", &[&user])
        .await?
        .map(|r| r.get(0));
    let Some(role) = role else {
        return Err(code(StatusCode::NOT_FOUND, "no such user"));
    };
    if role == "device" && level == "manage" {
        return Err(code(
            StatusCode::UNPROCESSABLE_ENTITY,
            "a device cannot be given manage",
        ));
    }
    tx.execute(
        "INSERT INTO grants (user_id, camera, level) VALUES ($1, $2, $3) \
         ON CONFLICT (user_id, camera) DO UPDATE SET level = EXCLUDED.level",
        &[&user, &camera, &level],
    )
    .await?;
    Ok(ok_empty())
}

async fn delete_grant(tx: &Tx<'_>, caller: &Caller, body: &[u8]) -> R<Response> {
    caller.require_admin()?;
    let m = parse_obj(body)?;
    let (user, camera) = grant_target(&m)?;
    acl_lock(tx).await?;
    let n = tx
        .execute(
            "DELETE FROM grants WHERE user_id = $1 AND camera = $2",
            &[&user, &camera],
        )
        .await?;
    if n == 0 {
        return Err(code(StatusCode::NOT_FOUND, "no such grant"));
    }
    Ok(ok_empty())
}

// ---------------------------------------------------------------------------
// Events

async fn post_event(
    tx: &Tx<'_>,
    caller: &Caller,
    headers: &HeaderMap,
    body: &[u8],
) -> R<Response> {
    let m = parse_obj(body)?;
    let camera = match field_str(&m, "camera") {
        Some(c) if valid_name(c) => c.to_string(),
        _ => return Err(bad("invalid camera")),
    };
    let at = match m.get("at").and_then(|v| v.as_i64()) {
        Some(n) if n >= 0 => n,
        _ => return Err(bad("invalid at")),
    };
    let kind = match field_str(&m, "kind") {
        Some(k) if valid_kind(k) => k.to_string(),
        _ => return Err(bad("invalid kind")),
    };
    let labels: Vec<String> = match m.get("labels") {
        None => Vec::new(),
        Some(Value::Array(items)) => {
            if items.len() > 16 {
                return Err(bad("too many labels"));
            }
            let mut out: Vec<String> = Vec::with_capacity(items.len());
            for it in items {
                let Some(s) = it.as_str() else {
                    return Err(bad("labels must be strings"));
                };
                let n = s.chars().count();
                if n == 0 || n > 40 || s.contains('\0') {
                    return Err(bad("invalid label"));
                }
                if out.iter().any(|x| x == s) {
                    return Err(bad("duplicate label"));
                }
                out.push(s.to_string());
            }
            out
        }
        Some(_) => return Err(bad("labels must be an array")),
    };
    let key: Option<String> = match headers.get("idempotency-key") {
        None => None,
        Some(h) => {
            let s = std::str::from_utf8(h.as_bytes())
                .map_err(|_| bad("invalid Idempotency-Key"))?;
            let n = s.chars().count();
            if n == 0 || n > 100 || s.contains('\0') {
                return Err(bad("invalid Idempotency-Key"));
            }
            Some(s.to_string())
        }
    };

    if caller.level(&camera) < MANAGE {
        return Err(code(StatusCode::FORBIDDEN, "manage needed on camera"));
    }

    let id = uuid::Uuid::new_v4().simple().to_string();

    if let Some(key) = key.as_deref() {
        let canon =
            json!({ "camera": camera, "at": at, "kind": kind, "labels": labels }).to_string();
        // Claim the key; concurrent claimers wait on the row lock and then see it.
        let won = tx
            .query_opt(
                "INSERT INTO idem (user_id, key, req, event_id, response, created_at) \
                 VALUES ($1, $2, $3, $4, NULL, now()) \
                 ON CONFLICT (user_id, key) DO UPDATE \
                   SET req = EXCLUDED.req, event_id = EXCLUDED.event_id, \
                       response = NULL, created_at = EXCLUDED.created_at \
                   WHERE idem.created_at < now() - interval '24 hours' \
                 RETURNING event_id",
                &[&caller.name, &key, &canon, &id],
            )
            .await?;
        if won.is_none() {
            let row = tx
                .query_opt(
                    "SELECT req, event_id, response FROM idem WHERE user_id = $1 AND key = $2",
                    &[&caller.name, &key],
                )
                .await?;
            let Some(row) = row else {
                return Err(ApiErr::Db("idempotency row vanished".into()));
            };
            let req: String = row.get(0);
            let event_id: String = row.get(1);
            let response: Option<String> = row.get(2);
            if req != canon {
                return Err(code(
                    StatusCode::CONFLICT,
                    "Idempotency-Key reused with a different body",
                ));
            }
            let ev = tx
                .query_opt(
                    "SELECT id, camera, at, kind, labels, note, version FROM events WHERE id = $1",
                    &[&event_id],
                )
                .await?;
            if let Some(ev) = ev {
                return Ok(reply(StatusCode::CREATED, &event_json(&ev)));
            }
            let snapshot = response
                .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                .ok_or_else(|| ApiErr::Db("idempotency response missing".into()))?;
            return Ok(reply(StatusCode::CREATED, &snapshot));
        }
    }

    let row = tx
        .query_one(
            "INSERT INTO events (id, camera, at, kind, labels, note, version) \
             VALUES ($1, $2, $3, $4, $5, '', 1) \
             RETURNING id, camera, at, kind, labels, note, version",
            &[&id, &camera, &at, &kind, &labels],
        )
        .await?;
    let ev = event_json(&row);

    if let Some(key) = key.as_deref() {
        let snapshot = ev.to_string();
        tx.execute(
            "UPDATE idem SET response = $3 WHERE user_id = $1 AND key = $2",
            &[&caller.name, &key, &snapshot],
        )
        .await?;
    }

    Ok(reply(StatusCode::CREATED, &ev))
}

async fn get_event(tx: &Tx<'_>, caller: &Caller, id: &str) -> R<Response> {
    let row = tx
        .query_opt(
            "SELECT id, camera, at, kind, labels, note, version FROM events WHERE id = $1",
            &[&id],
        )
        .await?;
    match row {
        Some(r) => {
            let camera: String = r.get("camera");
            if caller.level(&camera) >= VIEW {
                Ok(reply(StatusCode::OK, &event_json(&r)))
            } else {
                Err(code(StatusCode::NOT_FOUND, "no such event"))
            }
        }
        None => Err(code(StatusCode::NOT_FOUND, "no such event")),
    }
}

async fn patch_event(
    tx: &Tx<'_>,
    caller: &Caller,
    id: &str,
    headers: &HeaderMap,
    body: &[u8],
) -> R<Response> {
    let m = parse_obj(body)?;
    let note = match m.get("note") {
        Some(Value::String(s)) if s.chars().count() <= 2000 && !s.contains('\0') => s.clone(),
        _ => return Err(bad("invalid note")),
    };

    let row = tx
        .query_opt(
            "SELECT camera, version FROM events WHERE id = $1 FOR UPDATE",
            &[&id],
        )
        .await?;
    let Some(row) = row else {
        return Err(code(StatusCode::NOT_FOUND, "no such event"));
    };
    let camera: String = row.get(0);
    let version: i32 = row.get(1);
    let lvl = caller.level(&camera);
    if lvl < VIEW {
        return Err(code(StatusCode::NOT_FOUND, "no such event"));
    }
    if lvl < MANAGE {
        return Err(code(StatusCode::FORBIDDEN, "manage needed on camera"));
    }

    let Some(h) = headers.get(header::IF_MATCH) else {
        return Err(code(StatusCode::PRECONDITION_REQUIRED, "If-Match required"));
    };
    let want = h.to_str().ok().and_then(parse_if_match);
    if want != Some(version as i64) {
        return Err(code(StatusCode::PRECONDITION_FAILED, "version is not current"));
    }

    let row = tx
        .query_one(
            "UPDATE events SET note = $1, version = version + 1 WHERE id = $2 \
             RETURNING id, camera, at, kind, labels, note, version",
            &[&note, &id],
        )
        .await?;
    Ok(reply(StatusCode::OK, &event_json(&row)))
}

async fn delete_event(tx: &Tx<'_>, caller: &Caller, id: &str) -> R<Response> {
    let row = tx
        .query_opt("SELECT camera FROM events WHERE id = $1 FOR UPDATE", &[&id])
        .await?;
    let Some(row) = row else {
        return Err(code(StatusCode::NOT_FOUND, "no such event"));
    };
    let camera: String = row.get(0);
    let lvl = caller.level(&camera);
    if lvl < VIEW {
        return Err(code(StatusCode::NOT_FOUND, "no such event"));
    }
    if lvl < MANAGE {
        return Err(code(StatusCode::FORBIDDEN, "manage needed on camera"));
    }
    tx.execute("DELETE FROM events WHERE id = $1", &[&id])
        .await?;
    Ok(ok_empty())
}

async fn list_events(tx: &Tx<'_>, caller: &Caller, query: Option<&str>) -> R<Response> {
    let mut camera: Option<String> = None;
    let mut kind: Option<String> = None;
    let mut from: Option<i64> = None;
    let mut to: Option<i64> = None;
    let mut limit: i64 = 50;
    let mut after: Option<(i64, String)> = None;
    let mut seen: HashSet<String> = HashSet::new();

    if let Some(q) = query {
        for (k, v) in form_urlencoded::parse(q.as_bytes()) {
            let k = k.into_owned();
            let v = v.into_owned();
            let known = matches!(
                k.as_str(),
                "camera" | "kind" | "from" | "to" | "limit" | "after"
            );
            if known && !seen.insert(k.clone()) {
                return Err(bad("duplicate parameter"));
            }
            match k.as_str() {
                "camera" => {
                    if !valid_name(&v) {
                        return Err(bad("invalid camera"));
                    }
                    camera = Some(v);
                }
                "kind" => {
                    if !valid_kind(&v) {
                        return Err(bad("invalid kind"));
                    }
                    kind = Some(v);
                }
                "from" => from = Some(parse_nonneg(&v).ok_or_else(|| bad("invalid from"))?),
                "to" => to = Some(parse_nonneg(&v).ok_or_else(|| bad("invalid to"))?),
                "limit" => {
                    limit = parse_nonneg(&v)
                        .filter(|n| (1..=500).contains(n))
                        .ok_or_else(|| bad("invalid limit"))?;
                }
                "after" => {
                    after = Some(parse_cursor(&v).ok_or_else(|| bad("invalid after"))?);
                }
                _ => {}
            }
        }
    }

    let (all, cams) = caller.visibility();
    if !all && cams.is_empty() {
        return Ok(reply(
            StatusCode::OK,
            &json!({ "events": [], "next": Value::Null }),
        ));
    }
    let (after_at, after_id): (Option<i64>, Option<String>) = match after {
        Some((a, i)) => (Some(a), Some(i)),
        None => (None, None),
    };
    let fetch: i64 = limit + 1;

    let rows = tx
        .query(
            LIST_SQL,
            &[
                &camera, &kind, &from, &to, &all, &cams, &after_at, &after_id, &fetch,
            ],
        )
        .await?;

    let has_more = rows.len() as i64 > limit;
    let page = &rows[..rows.len().min(limit as usize)];
    let events: Vec<Value> = page.iter().map(event_json).collect();
    let next = if has_more {
        match page.last() {
            Some(last) => {
                let at: i64 = last.get("at");
                let id: String = last.get("id");
                Value::String(make_cursor(at, &id))
            }
            None => Value::Null,
        }
    } else {
        Value::Null
    };
    Ok(reply(
        StatusCode::OK,
        &json!({ "events": events, "next": next }),
    ))
}

// ---------------------------------------------------------------------------
// Startup

#[tokio::main]
async fn main() {
    let port: u16 = env::var("PORT")
        .ok()
        .and_then(|p| p.trim().parse().ok())
        .unwrap_or(8080);
    let db_url = env::var("DATABASE_URL").unwrap_or_default();
    let admin = env::var("ADMIN").ok().filter(|s| !s.is_empty());

    let mut cfg: tokio_postgres::Config = match db_url.parse() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("invalid DATABASE_URL: {e}");
            std::process::exit(1);
        }
    };
    cfg.connect_timeout(Duration::from_millis(1000));
    cfg.keepalives(true);
    cfg.keepalives_idle(Duration::from_secs(5));

    let mgr = Manager::from_config(
        cfg,
        NoTls,
        ManagerConfig {
            recycling_method: RecyclingMethod::Verified,
            ..Default::default()
        },
    );
    let pool = match Pool::builder(mgr)
        .max_size(10)
        .wait_timeout(Some(Duration::from_millis(1000)))
        .create_timeout(Some(Duration::from_millis(1000)))
        .recycle_timeout(Some(Duration::from_millis(500)))
        .runtime(Runtime::Tokio1)
        .build()
    {
        Ok(p) => p,
        Err(e) => {
            eprintln!("cannot build pool: {e}");
            std::process::exit(1);
        }
    };

    let app = Arc::new(App {
        pool,
        admin,
        ready: AtomicBool::new(false),
        init_lock: tokio::sync::Mutex::new(()),
    });

    let listener = match tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("cannot listen on port {port}: {e}");
            std::process::exit(1);
        }
    };

    // Prepare the schema in the background; requests also do it lazily.
    {
        let app = app.clone();
        tokio::spawn(async move {
            loop {
                if let Ok(Ok(())) =
                    tokio::time::timeout(Duration::from_secs(3), app.ensure_schema()).await
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        });
    }

    let router = Router::new().fallback(handle).with_state(app);
    if let Err(e) = axum::serve(listener, router).await {
        eprintln!("server error: {e}");
        std::process::exit(1);
    }
}
