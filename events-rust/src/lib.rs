//! Events service: HTTP + PostgreSQL, with per-request authorization.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Notify;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::routing::{get, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::postgres::{PgPool, PgRow, Postgres};
use sqlx::{QueryBuilder, Row};
use tower_http::limit::RequestBodyLimitLayer;
use uuid::Uuid;

pub mod cursor;
pub mod validate;

const LOCK_KEY: i64 = 0x4e55_484b; // advisory lock for admin mutations + schema
const BODY_LIMIT: usize = 64 * 1024;

// ---------------------------------------------------------------- errors

#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, msg: &str) -> Self {
        Self {
            status,
            message: msg.to_string(),
        }
    }
    fn bad(msg: &str) -> Self {
        Self::new(StatusCode::BAD_REQUEST, msg)
    }
    fn unauth() -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "unauthorized")
    }
    fn forbidden() -> Self {
        Self::new(StatusCode::FORBIDDEN, "forbidden")
    }
    fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, "not found")
    }
    fn conflict(msg: &str) -> Self {
        Self::new(StatusCode::CONFLICT, msg)
    }
    fn precondition_failed() -> Self {
        Self::new(StatusCode::PRECONDITION_FAILED, "version mismatch")
    }
    fn unprocessable(msg: &str) -> Self {
        Self::new(StatusCode::UNPROCESSABLE_ENTITY, msg)
    }
    fn precondition_required() -> Self {
        Self::new(StatusCode::PRECONDITION_REQUIRED, "If-Match required")
    }
    fn db() -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, "database unavailable")
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(_: sqlx::Error) -> Self {
        ApiError::db()
    }
}

impl axum::response::IntoResponse for ApiError {
    fn into_response(self) -> axum::response::Response {
        let body = Json(json!({ "error": self.message }));
        (self.status, body).into_response()
    }
}

type Res = (StatusCode, Json<Value>);

// ---------------------------------------------------------------- state

#[derive(Clone)]
pub struct AppState {
    pool: PgPool,
    /// set by handlers when the schema is missing, waking bootstrap at once
    kick: Arc<Notify>,
}

impl AppState {
    /// Maps any DB error to 503; a missing table also wakes bootstrap.
    fn db_err(&self, e: sqlx::Error) -> ApiError {
        if let sqlx::Error::Database(d) = &e {
            if d.code().as_deref() == Some("42P01") {
                self.kick.notify_one();
            }
        }
        ApiError::db()
    }
}

pub fn make_pool(url: &str) -> PgPool {
    // A request must answer 503 within 2s while the DB is unreachable:
    // refused connections fail fast; the acquire timeout bounds the rest.
    // Generous enough that a cold connect on a loaded machine succeeds.
    let opts = sqlx::postgres::PgPoolOptions::new()
        .max_connections(10)
        .acquire_timeout(Duration::from_millis(1900))
        .max_lifetime(Duration::from_secs(300))
        .idle_timeout(Duration::from_secs(120));
    opts.connect_lazy(url).unwrap_or_else(|e| {
        // A syntactically broken URL: keep serving (everything answers 503).
        eprintln!("DATABASE_URL is not usable: {e}");
        sqlx::postgres::PgPoolOptions::new()
            .max_connections(10)
            .acquire_timeout(Duration::from_millis(1900))
            .connect_lazy("postgres://invalid.invalid:1/none")
            .expect("static url")
    })
}

pub fn build_router(pool: PgPool, _admin: String) -> Router {
    build_router_with(pool, Arc::new(Notify::new()))
}

fn build_router_with(pool: PgPool, kick: Arc<Notify>) -> Router {
    let state = AppState { pool, kick };
    Router::new()
        .route("/me", get(me))
        .route("/grants", put(grant_put).delete(grant_delete))
        .route("/users/{id}", put(user_put).delete(user_delete))
        .route("/events", get(list_events).post(create_event))
        .route(
            "/events/{id}",
            get(get_event).patch(patch_event).delete(delete_event),
        )
        .layer(RequestBodyLimitLayer::new(BODY_LIMIT))
        .with_state(state)
}

pub async fn run() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(8080);
    let url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgres://127.0.0.1:5432/app".to_string());
    let admin = std::env::var("ADMIN").unwrap_or_else(|_| "admin".to_string());
    let admin = if validate::valid_id(&admin) {
        admin
    } else {
        eprintln!("ADMIN is not a valid user id; using \"admin\"");
        "admin".to_string()
    };

    let pool = make_pool(&url);
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    // bind first: the port answers within seconds even with the DB down
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let kick = Arc::new(Notify::new());
    tokio::spawn(bootstrap(pool.clone(), admin, kick.clone()));
    axum::serve(listener, build_router_with(pool, kick)).await?;
    Ok(())
}

// ---------------------------------------------------------------- bootstrap

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS users (
  id   text PRIMARY KEY,
  role text NOT NULL CHECK (role IN ('admin','member','device'))
);
CREATE TABLE IF NOT EXISTS grants (
  user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  camera  text NOT NULL CHECK (camera = '*' OR camera ~ '^[a-z0-9-]{1,40}$'),
  level   text NOT NULL CHECK (level IN ('view','manage')),
  PRIMARY KEY (user_id, camera)
);
CREATE TABLE IF NOT EXISTS events (
  id      text COLLATE "C" PRIMARY KEY,
  camera  text NOT NULL,
  "at"    bigint NOT NULL CHECK ("at" >= 0),
  kind    text NOT NULL CHECK (kind IN ('person','vehicle','animal','motion')),
  labels  jsonb  NOT NULL,
  note    text   NOT NULL DEFAULT '',
  version bigint NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS idempotency (
  user_id   text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  key       text NOT NULL,
  event_id  text REFERENCES events(id) ON DELETE CASCADE,
  body_hash text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id, key)
);
"#;

const INDEXES: &str = r#"
CREATE INDEX IF NOT EXISTS events_at_id ON events ("at" DESC, id DESC);
CREATE INDEX IF NOT EXISTS events_camera_at ON events (camera, "at" DESC);
"#;

/// Creates the schema, then the $ADMIN user if the DB has no users. All
/// under the advisory lock, so several copies agree. Runs at once, then
/// every second (and immediately when a request finds the schema missing);
/// after a failure it retries fast, so readiness does not depend on luck.
async fn bootstrap(pool: PgPool, admin: String, kick: Arc<Notify>) {
    let mut fails: u32 = 0;
    loop {
        let res = ensure_ready(&pool, &admin).await;
        match res {
            Ok(()) => fails = 0,
            Err(e) => {
                fails = fails.saturating_add(1);
                if fails == 1 || fails % 30 == 0 {
                    eprintln!("bootstrap round failed (#{fails}): {e}");
                }
            }
        }
        let nap = if fails > 0 {
            Duration::from_millis(250)
        } else {
            Duration::from_secs(1)
        };
        tokio::select! {
            _ = kick.notified() => {}
            _ = tokio::time::sleep(nap) => {}
        }
    }
}

/// Schema + admin, in order.
pub async fn ensure_ready(pool: &PgPool, admin: &str) -> Result<(), sqlx::Error> {
    ensure_schema(pool).await?;
    ensure_admin(pool, admin).await
}

pub async fn ensure_schema(pool: &PgPool) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(LOCK_KEY)
        .execute(&mut *tx)
        .await?;
    for stmt in SCHEMA
        .split(';')
        .chain(INDEXES.split(';'))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        sqlx::query(stmt).execute(&mut *tx).await?;
    }
    tx.commit().await
}

async fn ensure_admin(pool: &PgPool, admin: &str) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(LOCK_KEY)
        .execute(&mut *tx)
        .await?;
    let row = sqlx::query("SELECT count(*) AS n FROM users")
        .fetch_one(&mut *tx)
        .await?;
    let n: i64 = row.get("n");
    if n == 0 {
        sqlx::query("INSERT INTO users (id, role) VALUES ($1, 'admin') ON CONFLICT (id) DO NOTHING")
            .bind(admin)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await
}

// ---------------------------------------------------------------- auth

struct AuthUser {
    id: String,
    role: String,
}

impl AuthUser {
    fn is_admin(&self) -> bool {
        self.role == "admin"
    }
}

/// 401 on missing/invalid X-User or unknown user; 503 while the DB is down.
async fn auth(st: &AppState, headers: &HeaderMap) -> Result<AuthUser, ApiError> {
    let raw = headers
        .get("x-user")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let id = match raw {
        Some(v) if validate::valid_id(&v) => v,
        _ => return Err(ApiError::unauth()),
    };
    let row = sqlx::query("SELECT role FROM users WHERE id = $1")
        .bind(&id)
        .fetch_optional(&st.pool)
        .await
        .map_err(|e| st.db_err(e))?;
    match row {
        Some(r) => Ok(AuthUser {
            id,
            role: r.get("role"),
        }),
        None => Err(ApiError::unauth()),
    }
}

fn require_admin(u: &AuthUser) -> Result<(), ApiError> {
    if u.is_admin() {
        Ok(())
    } else {
        Err(ApiError::forbidden())
    }
}

/// The grant level on a camera ('*' grants count everywhere), if any.
async fn grant_level(st: &AppState, user: &str, camera: &str) -> Result<Option<String>, ApiError> {
    let rows = sqlx::query("SELECT level FROM grants WHERE user_id = $1 AND camera IN ($2, '*')")
        .bind(user)
        .bind(camera)
        .fetch_all(&st.pool)
        .await
        .map_err(|e| st.db_err(e))?;
    let mut best: Option<String> = None;
    for r in rows {
        let l: String = r.get("level");
        if l == "manage" {
            best = Some("manage".to_string());
        } else if best.is_none() {
            best = Some("view".to_string());
        }
    }
    Ok(best)
}

async fn can_view(st: &AppState, u: &AuthUser, camera: &str) -> Result<bool, ApiError> {
    if u.is_admin() {
        return Ok(true);
    }
    Ok(grant_level(st, &u.id, camera).await?.is_some())
}

async fn can_manage(st: &AppState, u: &AuthUser, camera: &str) -> Result<bool, ApiError> {
    if u.is_admin() {
        return Ok(true);
    }
    Ok(grant_level(st, &u.id, camera).await?.as_deref() == Some("manage"))
}

// ---------------------------------------------------------------- bodies

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CreateEventReq {
    pub camera: String,
    pub at: i64,
    pub kind: String,
    pub labels: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchReq {
    pub note: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantReq {
    pub user: String,
    pub camera: String,
    pub level: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantDelReq {
    pub user: String,
    pub camera: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleReq {
    pub role: String,
}

fn parse_json<T: for<'de> Deserialize<'de>>(body: &Bytes) -> Result<T, ApiError> {
    serde_json::from_slice(body).map_err(|_| ApiError::bad("body is not valid JSON as described"))
}

/// Canonical hash of the validated request body: same meaning, same hash.
fn body_hash(req: &CreateEventReq) -> String {
    let canon = serde_json::to_vec(req).expect("serializable");
    let digest = Sha256::digest(&canon);
    digest.iter().map(|b| format!("{:02x}", b)).collect()
}

// ---------------------------------------------------------------- events rows

fn event_json(r: &PgRow) -> Value {
    json!({
        "id": r.get::<String, _>("id"),
        "camera": r.get::<String, _>("camera"),
        "at": r.get::<i64, _>("at"),
        "kind": r.get::<String, _>("kind"),
        "labels": r.get::<Value, _>("labels"),
        "note": r.get::<String, _>("note"),
        "version": r.get::<i64, _>("version"),
    })
}

const EVENT_COLS: &str = "id, camera, \"at\", kind, labels, note, version";

async fn fetch_event<'e, E: sqlx::Executor<'e, Database = Postgres>>(
    st: &AppState,
    ex: E,
    id: &str,
) -> Result<Option<PgRow>, ApiError> {
    let q = format!("SELECT {} FROM events WHERE id = $1", EVENT_COLS);
    let row = sqlx::query(&q)
        .bind(id)
        .fetch_optional(ex)
        .await
        .map_err(|e| st.db_err(e))?;
    Ok(row)
}

async fn insert_event<'e, E: sqlx::Executor<'e, Database = Postgres>>(
    st: &AppState,
    ex: E,
    req: &CreateEventReq,
) -> Result<PgRow, ApiError> {
    let q = format!(
        "INSERT INTO events (id, camera, \"at\", kind, labels, note, version) \
         VALUES ($1, $2, $3, $4, $5, '', 1) RETURNING {}",
        EVENT_COLS
    );
    let labels = Value::Array(req.labels.iter().map(|s| json!(s)).collect());
    let row = sqlx::query(&q)
        .bind(Uuid::new_v4().to_string())
        .bind(&req.camera)
        .bind(req.at)
        .bind(&req.kind)
        .bind(labels)
        .fetch_one(ex)
        .await
        .map_err(|e| st.db_err(e))?;
    Ok(row)
}

// ---------------------------------------------------------------- handlers: events

async fn create_event(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Res, ApiError> {
    let u = auth(&st, &headers).await?;

    let req: CreateEventReq = parse_json(&body)?;
    if !validate::valid_id(&req.camera)
        || req.at < 0
        || !validate::valid_kind(&req.kind)
        || !validate::valid_labels(&req.labels)
    {
        return Err(ApiError::bad("event fields are not as described"));
    }
    if !can_manage(&st, &u, &req.camera).await? {
        return Err(ApiError::forbidden());
    }

    let key: Option<String> = match headers.get("idempotency-key") {
        None => None,
        Some(v) => {
            let s = v
                .to_str()
                .map_err(|_| ApiError::bad("Idempotency-Key is not text"))?
                .to_string();
            let n = s.chars().count();
            if n < 1 || n > 100 {
                return Err(ApiError::bad("Idempotency-Key must be 1 to 100 characters"));
            }
            Some(s)
        }
    };

    let mut tx = st.pool.begin().await.map_err(|e| st.db_err(e))?;
    sqlx::query("DELETE FROM idempotency WHERE created_at < now() - interval '24 hours'")
        .execute(&mut *tx)
        .await
        .map_err(|e| st.db_err(e))?;

    let row = insert_event(&st, &mut *tx, &req).await?;
    let ev = event_json(&row);
    let ev_id: String = row.get("id");

    if let Some(k) = key {
        let hash = body_hash(&req);
        let res = sqlx::query(
            "INSERT INTO idempotency (user_id, key, event_id, body_hash) \
             VALUES ($1, $2, $3, $4) ON CONFLICT (user_id, key) DO NOTHING",
        )
        .bind(&u.id)
        .bind(&k)
        .bind(&ev_id)
        .bind(&hash)
        .execute(&mut *tx)
        .await
        .map_err(|e| st.db_err(e))?;

        if res.rows_affected() != 1 {
            // A row for this (user, key) exists (the concurrent writer
            // committed before our INSERT finished, thanks to the unique key).
            let existing = sqlx::query(
                "SELECT event_id, body_hash, \
                 created_at > now() - interval '24 hours' AS fresh \
                 FROM idempotency WHERE user_id = $1 AND key = $2",
            )
            .bind(&u.id)
            .bind(&k)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| st.db_err(e))?;
            match existing {
                None => {
                    // the row vanished (its event was deleted concurrently);
                    // keep our new event
                }
                Some(er) => {
                    let fresh: bool = er.get("fresh");
                    if fresh {
                        let stored: String = er.get("body_hash");
                        if stored == hash {
                            // same body: drop ours, return theirs
                            let existing_id: String = er.get("event_id");
                            drop(tx);
                            match fetch_event(&st, &st.pool, &existing_id).await? {
                                Some(r) => {
                                    return Ok((StatusCode::CREATED, Json(event_json(&r))))
                                }
                                None => {
                                    // deleted between select and here; the
                                    // key is free again — store a fresh event
                                    return reclaim_key(&st, &u.id, &k, &hash, &req).await;
                                }
                            }
                        } else {
                            return Err(ApiError::conflict(
                                "Idempotency-Key was used with a different body",
                            ));
                        }
                    }
                    // stale (older than 24h): point the key at our new event
                    sqlx::query(
                        "UPDATE idempotency SET event_id = $3, body_hash = $4, created_at = now() \
                         WHERE user_id = $1 AND key = $2",
                    )
                    .bind(&u.id)
                    .bind(&k)
                    .bind(&ev_id)
                    .bind(&hash)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| st.db_err(e))?;
                }
            }
        }
    }

    tx.commit().await.map_err(|e| st.db_err(e))?;
    Ok((StatusCode::CREATED, Json(ev)))
}

/// Rare race: a matching key's event was deleted, so the key is free. Store a
/// fresh event in one transaction (a concurrent re-registration of the key
/// wins; then its event is returned instead).
async fn reclaim_key(
    st: &AppState,
    user: &str,
    key: &str,
    hash: &str,
    req: &CreateEventReq,
) -> Result<Res, ApiError> {
    let mut tx = st.pool.begin().await.map_err(|e| st.db_err(e))?;
    let row = insert_event(st, &mut *tx, req).await?;
    let ev = event_json(&row);
    let ev_id: String = row.get("id");
    let res = sqlx::query(
        "INSERT INTO idempotency (user_id, key, event_id, body_hash) \
         VALUES ($1, $2, $3, $4) ON CONFLICT (user_id, key) DO UPDATE \
         SET event_id = EXCLUDED.event_id, body_hash = EXCLUDED.body_hash, created_at = now() \
         WHERE idempotency.created_at < now() - interval '24 hours'",
    )
    .bind(user)
    .bind(key)
    .bind(&ev_id)
    .bind(hash)
    .execute(&mut *tx)
    .await
    .map_err(|e| st.db_err(e))?;
    if res.rows_affected() == 0 {
        // the key was freshly re-registered by a concurrent request
        let r = sqlx::query("SELECT event_id FROM idempotency WHERE user_id = $1 AND key = $2")
            .bind(user)
            .bind(key)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| st.db_err(e))?;
        let ex_id: String = r.get("event_id");
        drop(tx); // discard ours
        return match fetch_event(st, &st.pool, &ex_id).await? {
            Some(r) => Ok((StatusCode::CREATED, Json(event_json(&r)))),
            None => create_plain(st, req).await,
        };
    }
    tx.commit().await.map_err(|e| st.db_err(e))?;
    Ok((StatusCode::CREATED, Json(ev)))
}

async fn create_plain(st: &AppState, req: &CreateEventReq) -> Result<Res, ApiError> {
    let mut tx = st.pool.begin().await.map_err(|e| st.db_err(e))?;
    let row = insert_event(st, &mut *tx, req).await?;
    let ev = event_json(&row);
    tx.commit().await.map_err(|e| st.db_err(e))?;
    Ok((StatusCode::CREATED, Json(ev)))
}

async fn get_event(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Res, ApiError> {
    let u = auth(&st, &headers).await?;
    let row = fetch_event(&st, &st.pool, &id).await?;
    let row = match row {
        Some(r) => r,
        None => return Err(ApiError::not_found()),
    };
    let camera: String = row.get("camera");
    // not viewable looks exactly like missing
    if !can_view(&st, &u, &camera).await? {
        return Err(ApiError::not_found());
    }
    Ok((StatusCode::OK, Json(event_json(&row))))
}

async fn patch_event(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Res, ApiError> {
    let u = auth(&st, &headers).await?;
    let row = match fetch_event(&st, &st.pool, &id).await? {
        Some(r) => r,
        None => return Err(ApiError::not_found()),
    };
    let camera: String = row.get("camera");
    if !can_manage(&st, &u, &camera).await? {
        return Err(ApiError::forbidden());
    }

    let req: PatchReq = parse_json(&body)?;
    if !validate::valid_note(&req.note) {
        return Err(ApiError::bad("note must be at most 2000 characters"));
    }

    let expected = match headers.get("if-match") {
        None => return Err(ApiError::precondition_required()),
        Some(v) => {
            let s = v
                .to_str()
                .map_err(|_| ApiError::bad("If-Match is not text"))?
                .trim()
                .trim_matches('"')
                .to_string();
            s.parse::<i64>().map_err(|_| ApiError::bad("If-Match must be a version"))?
        }
    };

    let q = format!(
        "UPDATE events SET note = $1, version = version + 1 \
         WHERE id = $2 AND version = $3 RETURNING {}",
        EVENT_COLS
    );
    let updated = sqlx::query(&q)
        .bind(&req.note)
        .bind(&id)
        .bind(expected)
        .fetch_optional(&st.pool)
        .await
        .map_err(|e| st.db_err(e))?;
    match updated {
        Some(r) => Ok((StatusCode::OK, Json(event_json(&r)))),
        None => Err(ApiError::precondition_failed()),
    }
}

async fn delete_event(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Res, ApiError> {
    let u = auth(&st, &headers).await?;
    let row = match fetch_event(&st, &st.pool, &id).await? {
        Some(r) => r,
        None => return Err(ApiError::not_found()),
    };
    let camera: String = row.get("camera");
    if !can_manage(&st, &u, &camera).await? {
        return Err(ApiError::forbidden());
    }
    sqlx::query("DELETE FROM events WHERE id = $1")
        .bind(&id)
        .execute(&st.pool)
        .await
        .map_err(|e| st.db_err(e))?;
    Ok((StatusCode::OK, Json(json!({}))))
}

// ---------------------------------------------------------------- handler: list

pub struct ListParams {
    camera: Option<String>,
    kind: Option<String>,
    from: Option<i64>,
    to: Option<i64>,
    limit: i64,
    after: Option<(i64, String)>,
}

/// Parses the query string; empty values count as "not given".
pub fn parse_list_params(qs: &str) -> Result<ListParams, ApiError> {
    let mut camera = None;
    let mut kind = None;
    let mut from = None;
    let mut to = None;
    let mut limit = None;
    let mut after = None;

    for (k, v) in form_urlencoded::parse(qs.as_bytes()) {
        if v.is_empty() {
            continue;
        }
        match k.as_ref() {
            "camera" => {
                if !validate::valid_id(&v) {
                    return Err(ApiError::bad("camera is not as described"));
                }
                camera = Some(v.into_owned());
            }
            "kind" => {
                if !validate::valid_kind(&v) {
                    return Err(ApiError::bad("kind is not as described"));
                }
                kind = Some(v.into_owned());
            }
            "from" => {
                let n: i64 = v
                    .parse()
                    .map_err(|_| ApiError::bad("from must be an integer"))?;
                if n < 0 {
                    return Err(ApiError::bad("from must be 0 or more"));
                }
                from = Some(n);
            }
            "to" => {
                let n: i64 = v
                    .parse()
                    .map_err(|_| ApiError::bad("to must be an integer"))?;
                if n < 0 {
                    return Err(ApiError::bad("to must be 0 or more"));
                }
                to = Some(n);
            }
            "limit" => {
                let n: i64 = v
                    .parse()
                    .map_err(|_| ApiError::bad("limit must be an integer"))?;
                if n < 1 || n > 500 {
                    return Err(ApiError::bad("limit must be 1 to 500"));
                }
                limit = Some(n);
            }
            "after" => {
                let c = cursor::decode(&v).ok_or_else(|| ApiError::bad("after is not a cursor"))?;
                after = Some(c);
            }
            _ => return Err(ApiError::bad("unknown query parameter")),
        }
    }

    Ok(ListParams {
        camera,
        kind,
        from,
        to,
        limit: limit.unwrap_or(50),
        after,
    })
}

async fn list_events(
    State(st): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
) -> Result<Res, ApiError> {
    let u = auth(&st, &headers).await?;
    let p = parse_list_params(uri.query().unwrap_or(""))?;

    // cameras this caller can view
    let admin = u.is_admin();
    let (has_star, cameras) = if admin {
        (true, Vec::new())
    } else {
        let rows = sqlx::query("SELECT camera FROM grants WHERE user_id = $1")
            .bind(&u.id)
            .fetch_all(&st.pool)
            .await
            .map_err(|e| st.db_err(e))?;
        let cams: Vec<String> = rows.iter().map(|r| r.get("camera")).collect();
        let star = cams.iter().any(|c| c == "*");
        (star, cams)
    };

    // A camera filter the caller cannot view yields NO events (200 with an
    // empty list) — the listing is "the events the caller may view"; a
    // filter is not an access request, so there is no 403 here.
    if !has_star && cameras.is_empty() {
        return Ok((StatusCode::OK, Json(json!({"events": [], "next": Value::Null}))));
    }

    // Keyset pagination on ("at" DESC, id DESC): rows added/removed while
    // paging cannot repeat or skip an event that existed and still exists.
    let mut qb: QueryBuilder<Postgres> =
        QueryBuilder::new(format!("SELECT {} FROM events WHERE 1=1", EVENT_COLS));
    if !has_star {
        qb.push(" AND camera IN (");
        let mut sep = qb.separated(", ");
        for c in &cameras {
            sep.push_bind(c.clone());
        }
        sep.push_unseparated(")");
    }
    if let Some(c) = &p.camera {
        qb.push(" AND camera = ").push_bind(c.clone());
    }
    if let Some(k) = &p.kind {
        qb.push(" AND kind = ").push_bind(k.clone());
    }
    if let Some(f) = p.from {
        qb.push(" AND \"at\" >= ").push_bind(f);
    }
    if let Some(t) = p.to {
        qb.push(" AND \"at\" < ").push_bind(t);
    }
    if let Some((at, id)) = &p.after {
        qb.push(" AND (\"at\" < ").push_bind(*at);
        qb.push(" OR (\"at\" = ").push_bind(*at);
        qb.push(" AND id < ").push_bind(id.clone());
        qb.push("))");
    }
    qb.push(" ORDER BY \"at\" DESC, id DESC LIMIT ");
    qb.push(p.limit + 1);

    let rows = qb.build().fetch_all(&st.pool).await.map_err(|e| st.db_err(e))?;

    let mut events: Vec<Value> = rows.iter().map(event_json).collect();
    let has_more = (events.len() as i64) > p.limit;
    if has_more {
        events.truncate(p.limit as usize);
    }
    let next = if has_more {
        events.last().map(|e| {
            cursor::encode(
                e.get("at").and_then(|v| v.as_i64()).unwrap_or(0),
                e.get("id").and_then(|v| v.as_str()).unwrap_or(""),
            )
        })
    } else {
        None
    };
    Ok((
        StatusCode::OK,
        Json(json!({"events": events, "next": next})),
    ))
}

// ---------------------------------------------------------------- handlers: users

async fn user_put(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Res, ApiError> {
    let u = auth(&st, &headers).await?;
    require_admin(&u)?;
    if !validate::valid_id(&id) {
        return Err(ApiError::bad("user id is not as described"));
    }
    let req: RoleReq = parse_json(&body)?;
    if !validate::valid_role(&req.role) {
        return Err(ApiError::bad("role must be admin, member or device"));
    }

    let mut tx = st.pool.begin().await.map_err(|e| st.db_err(e))?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(LOCK_KEY)
        .execute(&mut *tx)
        .await
        .map_err(|e| st.db_err(e))?;

    let existing = sqlx::query("SELECT role FROM users WHERE id = $1")
        .bind(&id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| st.db_err(e))?;
    let existing_role: Option<String> = existing.map(|r| r.get("role"));

    if existing_role.as_deref() == Some("admin") && req.role != "admin" {
        let row = sqlx::query("SELECT count(*) AS n FROM users WHERE role = 'admin'")
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| st.db_err(e))?;
        let n: i64 = row.get("n");
        if n <= 1 {
            return Err(ApiError::conflict("cannot change the role of the last admin"));
        }
    }
    if req.role == "device" {
        let row = sqlx::query("SELECT count(*) AS n FROM grants WHERE user_id = $1 AND level = 'manage'")
            .bind(&id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| st.db_err(e))?;
        let n: i64 = row.get("n");
        if n > 0 {
            return Err(ApiError::conflict("a user with a manage grant cannot become a device"));
        }
    }

    sqlx::query("INSERT INTO users (id, role) VALUES ($1, $2) ON CONFLICT (id) DO UPDATE SET role = EXCLUDED.role")
        .bind(&id)
        .bind(&req.role)
        .execute(&mut *tx)
        .await
        .map_err(|e| st.db_err(e))?;
    tx.commit().await.map_err(|e| st.db_err(e))?;
    Ok((StatusCode::OK, Json(json!({}))))
}

async fn user_delete(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Res, ApiError> {
    let u = auth(&st, &headers).await?;
    require_admin(&u)?;
    if !validate::valid_id(&id) {
        return Err(ApiError::bad("user id is not as described"));
    }

    let mut tx = st.pool.begin().await.map_err(|e| st.db_err(e))?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(LOCK_KEY)
        .execute(&mut *tx)
        .await
        .map_err(|e| st.db_err(e))?;

    let existing = sqlx::query("SELECT role FROM users WHERE id = $1")
        .bind(&id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| st.db_err(e))?;
    let role: String = match existing {
        Some(r) => r.get("role"),
        None => return Err(ApiError::not_found()),
    };
    if role == "admin" {
        let row = sqlx::query("SELECT count(*) AS n FROM users WHERE role = 'admin'")
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| st.db_err(e))?;
        let n: i64 = row.get("n");
        if n <= 1 {
            return Err(ApiError::conflict("cannot delete the last admin"));
        }
    }
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(&id)
        .execute(&mut *tx)
        .await
        .map_err(|e| st.db_err(e))?;
    tx.commit().await.map_err(|e| st.db_err(e))?;
    Ok((StatusCode::OK, Json(json!({}))))
}

// ---------------------------------------------------------------- handlers: grants

async fn grant_put(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Res, ApiError> {
    let u = auth(&st, &headers).await?;
    require_admin(&u)?;
    let req: GrantReq = parse_json(&body)?;
    if !validate::valid_id(&req.user) {
        return Err(ApiError::bad("user is not as described"));
    }
    if !validate::valid_camera(&req.camera) {
        return Err(ApiError::bad("camera is not as described"));
    }
    if !validate::valid_level(&req.level) {
        return Err(ApiError::bad("level must be view or manage"));
    }

    let mut tx = st.pool.begin().await.map_err(|e| st.db_err(e))?;
    let row = sqlx::query("SELECT role FROM users WHERE id = $1")
        .bind(&req.user)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| st.db_err(e))?;
    let role: String = match row {
        Some(r) => r.get("role"),
        None => return Err(ApiError::bad("user does not exist")),
    };
    if role == "device" && req.level == "manage" {
        return Err(ApiError::unprocessable("a device cannot be given manage"));
    }
    sqlx::query(
        "INSERT INTO grants (user_id, camera, level) VALUES ($1, $2, $3) \
         ON CONFLICT (user_id, camera) DO UPDATE SET level = EXCLUDED.level",
    )
    .bind(&req.user)
    .bind(&req.camera)
    .bind(&req.level)
    .execute(&mut *tx)
    .await
    .map_err(|e| st.db_err(e))?;
    tx.commit().await.map_err(|e| st.db_err(e))?;
    Ok((StatusCode::OK, Json(json!({}))))
}

async fn grant_delete(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Res, ApiError> {
    let u = auth(&st, &headers).await?;
    require_admin(&u)?;
    let req: GrantDelReq = parse_json(&body)?;
    if !validate::valid_id(&req.user) || !validate::valid_camera(&req.camera) {
        return Err(ApiError::bad("user and camera are not as described"));
    }
    let res = sqlx::query("DELETE FROM grants WHERE user_id = $1 AND camera = $2")
        .bind(&req.user)
        .bind(&req.camera)
        .execute(&st.pool)
        .await
        .map_err(|e| st.db_err(e))?;
    if res.rows_affected() == 0 {
        return Err(ApiError::not_found());
    }
    Ok((StatusCode::OK, Json(json!({}))))
}

// ---------------------------------------------------------------- handler: me

async fn me(State(st): State<AppState>, headers: HeaderMap) -> Result<Res, ApiError> {
    let u = auth(&st, &headers).await?;
    let rows = sqlx::query("SELECT camera, level FROM grants WHERE user_id = $1 ORDER BY camera")
        .bind(&u.id)
        .fetch_all(&st.pool)
        .await
        .map_err(|e| st.db_err(e))?;
    let grants: Vec<Value> = rows
        .iter()
        .map(|r| json!({"camera": r.get::<String, _>("camera"), "level": r.get::<String, _>("level")}))
        .collect();
    Ok((
        StatusCode::OK,
        Json(json!({"user": u.id, "role": u.role, "grants": grants})),
    ))
}

// ---------------------------------------------------------------- unit tests

#[cfg(test)]
mod tests {
    use super::*;

    fn req() -> CreateEventReq {
        CreateEventReq {
            camera: "cam-1".into(),
            at: 1000,
            kind: "person".into(),
            labels: vec!["a".into(), "b".into()],
        }
    }

    #[test]
    fn body_hash_is_canonical() {
        assert_eq!(body_hash(&req()), body_hash(&req()));
        let mut r2 = req();
        r2.at = 1001;
        assert_ne!(body_hash(&req()), body_hash(&r2));
        // label order is part of the body
        let mut r3 = req();
        r3.labels = vec!["b".into(), "a".into()];
        assert_ne!(body_hash(&req()), body_hash(&r3));
        // whitespace differences of the same content hash the same
        let v: CreateEventReq =
            serde_json::from_str(r#"{ "camera":"cam-1", "at": 1000, "kind":"person",
               "labels": ["a","b"] }"#)
                .unwrap();
        assert_eq!(body_hash(&v), body_hash(&req()));
    }

    #[test]
    fn strict_bodies() {
        let ok = serde_json::to_vec(&req()).unwrap();
        assert!(parse_json::<CreateEventReq>(&Bytes::from(ok)).is_ok());
        // extra field
        assert!(parse_json::<CreateEventReq>(&Bytes::from(
            r#"{"camera":"a","at":1,"kind":"person","labels":[],"x":1}"#
        ))
        .is_err());
        // missing field
        assert!(parse_json::<CreateEventReq>(&Bytes::from(
            r#"{"camera":"a","at":1,"kind":"person"}"#
        ))
        .is_err());
        // wrong type
        assert!(parse_json::<CreateEventReq>(&Bytes::from(
            r#"{"camera":"a","at":1.5,"kind":"person","labels":[]}"#
        ))
        .is_err());
        assert!(parse_json::<CreateEventReq>(&Bytes::from("")).is_err());
        assert!(parse_json::<CreateEventReq>(&Bytes::from("not json")).is_err());
    }

    #[test]
    fn list_params_defaults() {
        let p = parse_list_params("").unwrap();
        assert_eq!(p.limit, 50);
        assert!(p.camera.is_none() && p.kind.is_none() && p.from.is_none());
        assert!(p.to.is_none() && p.after.is_none());
        // the brief's canonical all-empty form
        let p = parse_list_params("camera=&kind=&from=&to=&limit=&after=").unwrap();
        assert_eq!(p.limit, 50);
        assert!(p.camera.is_none());
    }

    #[test]
    fn list_params_values() {
        let c = cursor::encode(42, "abc-1");
        let p = parse_list_params(&format!(
            "camera=cam-1&kind=vehicle&from=10&to=20&limit=7&after={}",
            c
        ))
        .unwrap();
        assert_eq!(p.camera.as_deref(), Some("cam-1"));
        assert_eq!(p.kind.as_deref(), Some("vehicle"));
        assert_eq!(p.from, Some(10));
        assert_eq!(p.to, Some(20));
        assert_eq!(p.limit, 7);
        assert_eq!(p.after, Some((42, "abc-1".to_string())));
    }

    #[test]
    fn list_params_rejects() {
        assert!(parse_list_params("limit=0").is_err());
        assert!(parse_list_params("limit=501").is_err());
        assert!(parse_list_params("limit=abc").is_err());
        assert!(parse_list_params("limit=-3").is_err());
        assert!(parse_list_params("from=-1").is_err());
        assert!(parse_list_params("kind=car").is_err());
        assert!(parse_list_params("camera=BAD").is_err());
        assert!(parse_list_params("after=zzz!!").is_err());
        assert!(parse_list_params("bogus=1").is_err());
    }
}
