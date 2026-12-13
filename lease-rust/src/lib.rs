use std::collections::HashMap;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

pub const MAX_BODY: usize = 64 * 1024;
pub const MAX_ID_CHARS: usize = 200;
pub const MAX_TTL_MS: u64 = 86_400_000;

#[derive(Clone, Default)]
pub struct Cam {
    pub holder: Option<String>,
    pub token: u64,
    pub expires_ms: i64,
}

#[derive(Serialize, Deserialize)]
struct Rec {
    cam: String,
    holder: Option<String>,
    token: u64,
    expires_ms: i64,
}

/// Authoritative state: per-camera lease info, rebuilt from an append-only,
/// fsynced log at startup.
pub struct Store {
    path: PathBuf,
    cams: HashMap<String, Cam>,
}

impl Store {
    pub fn open(dir: &Path) -> io::Result<Store> {
        fs::create_dir_all(dir)?;
        let path = dir.join("lease.log");
        let mut cams = HashMap::new();
        if let Ok(bytes) = fs::read(&path) {
            for line in bytes.split(|b| *b == b'\n') {
                if line.is_empty() {
                    continue;
                }
                // A torn trailing line (crash after write, before fsync) is
                // unparseable: it was never answered 200, so skipping is safe.
                if let Ok(r) = serde_json::from_slice::<Rec>(line) {
                    cams.insert(
                        r.cam,
                        Cam {
                            holder: r.holder,
                            token: r.token,
                            expires_ms: r.expires_ms,
                        },
                    );
                }
            }
        }
        Ok(Store { path, cams })
    }

    pub fn open_arc(dir: &Path) -> Arc<Mutex<Store>> {
        Arc::new(Mutex::new(Store::open(dir).expect("open data dir")))
    }

    fn now_ms() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    }

    fn persist(&self, cam: &str, c: &Cam) -> io::Result<()> {
        let rec = Rec {
            cam: cam.to_string(),
            holder: c.holder.clone(),
            token: c.token,
            expires_ms: c.expires_ms,
        };
        // Open append-only per write: the fd is a minor cost; fsync is the
        // guarantee that backs every 200.
        let mut f = fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(&self.path)?;
        let mut line = serde_json::to_vec(&rec).unwrap();
        line.push(b'\n');
        f.write_all(&line)?;
        f.flush()?;
        f.sync_all()?;
        Ok(())
    }

    fn held<'a>(&'a self, cam: &str, now: i64) -> Option<&'a Cam> {
        self.cams
            .get(cam)
            .filter(|c| c.holder.is_some() && now < c.expires_ms)
    }

    pub fn acquire(&mut self, cam: &str, holder: &str, ttl: u64) -> io::Result<Result<u64, String>> {
        let now = Self::now_ms();
        if let Some(c) = self.held(cam, now) {
            return Ok(Err(c.holder.clone().unwrap()));
        }
        let token = self.cams.get(cam).map(|c| c.token + 1).unwrap_or(0) + 1;
        let c = Cam {
            holder: Some(holder.to_string()),
            token,
            expires_ms: now.saturating_add(ttl as i64),
        };
        self.persist(cam, &c)?;
        self.cams.insert(cam.to_string(), c);
        Ok(Ok(token))
    }

    pub fn renew(&mut self, cam: &str, holder: &str, token: u64, ttl: u64) -> io::Result<bool> {
        let now = Self::now_ms();
        let ok = self
            .held(cam, now)
            .map(|c| c.holder.as_deref() == Some(holder) && c.token == token)
            .unwrap_or(false);
        if !ok {
            return Ok(false);
        }
        let mut c = self.cams[cam].clone();
        c.expires_ms = now.saturating_add(ttl as i64);
        self.persist(cam, &c)?;
        self.cams.insert(cam.to_string(), c);
        Ok(true)
    }

    pub fn release(&mut self, cam: &str, holder: &str, token: u64) -> io::Result<bool> {
        let now = Self::now_ms();
        let ok = self
            .held(cam, now)
            .map(|c| c.holder.as_deref() == Some(holder) && c.token == token)
            .unwrap_or(false);
        if !ok {
            return Ok(false);
        }
        let mut c = self.cams[cam].clone();
        c.holder = None;
        self.persist(cam, &c)?;
        self.cams.insert(cam.to_string(), c);
        Ok(true)
    }

    pub fn lease(&self, cam: &str) -> Option<(String, u64)> {
        let now = Self::now_ms();
        self.held(cam, now)
            .map(|c| (c.holder.clone().unwrap(), c.token))
    }

    /// 200 only if token is the newest token ever issued for this camera.
    pub fn write_ok(&self, cam: &str, token: u64) -> bool {
        self.cams.get(cam).map(|c| c.token == token).unwrap_or(false)
    }
}

/* ---------------- validation ---------------- */

fn id_field(v: &Value, k: &str) -> Option<String> {
    v.get(k)
        .and_then(|x| x.as_str())
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty() && s.chars().count() <= MAX_ID_CHARS)
}

fn ttl_field(v: &Value) -> Option<u64> {
    let n = v.get("ttl_ms").and_then(|x| x.as_u64())?;
    (n >= 1 && n <= MAX_TTL_MS).then_some(n)
}

fn token_field(v: &Value) -> Option<u64> {
    v.get("token").and_then(|x| x.as_u64()).filter(|t| *t >= 1)
}

/* ---------------- HTTP ---------------- */

type App = Arc<Mutex<Store>>;

fn resp(status: StatusCode, v: Value) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "application/json")],
        serde_json::to_vec(&v).unwrap(),
    )
        .into_response()
}

fn bad() -> Response {
    resp(StatusCode::BAD_REQUEST, json!({"error": "invalid request"}))
}
fn ok(v: Value) -> Response {
    resp(StatusCode::OK, v)
}
fn conflict(v: Value) -> Response {
    resp(StatusCode::CONFLICT, v)
}
fn io_err() -> Response {
    resp(StatusCode::INTERNAL_SERVER_ERROR, json!({"error": "storage error"}))
}

fn parse_body(body: &Bytes) -> Option<Value> {
    serde_json::from_slice(body).ok()
}

async fn acquire(State(st): State<App>, body: Bytes) -> Response {
    let Some(v) = parse_body(&body) else {
        return bad();
    };
    let (Some(cam), Some(holder), Some(ttl)) = (id_field(&v, "camera"), id_field(&v, "holder"), ttl_field(&v))
    else {
        return bad();
    };
    match st.lock().await.acquire(&cam, &holder, ttl) {
        Ok(Ok(token)) => ok(json!({"token": token})),
        Ok(Err(h)) => conflict(json!({"holder": h})),
        Err(_) => io_err(),
    }
}

async fn renew(State(st): State<App>, body: Bytes) -> Response {
    let Some(v) = parse_body(&body) else {
        return bad();
    };
    let (Some(cam), Some(holder), Some(token), Some(ttl)) = (
        id_field(&v, "camera"),
        id_field(&v, "holder"),
        token_field(&v),
        ttl_field(&v),
    ) else {
        return bad();
    };
    match st.lock().await.renew(&cam, &holder, token, ttl) {
        Ok(true) => ok(json!({})),
        Ok(false) => conflict(json!({})),
        Err(_) => io_err(),
    }
}

async fn release(State(st): State<App>, body: Bytes) -> Response {
    let Some(v) = parse_body(&body) else {
        return bad();
    };
    let (Some(cam), Some(holder), Some(token)) = (
        id_field(&v, "camera"),
        id_field(&v, "holder"),
        token_field(&v),
    ) else {
        return bad();
    };
    match st.lock().await.release(&cam, &holder, token) {
        Ok(true) => ok(json!({})),
        Ok(false) => conflict(json!({})),
        Err(_) => io_err(),
    }
}

async fn write_h(State(st): State<App>, body: Bytes) -> Response {
    let Some(v) = parse_body(&body) else {
        return bad();
    };
    let (Some(cam), Some(token)) = (id_field(&v, "camera"), token_field(&v)) else {
        return bad();
    };
    if st.lock().await.write_ok(&cam, token) {
        ok(json!({}))
    } else {
        conflict(json!({}))
    }
}

async fn lease_get(State(st): State<App>, Query(q): Query<HashMap<String, String>>) -> Response {
    let Some(cam) = q
        .get("camera")
        .filter(|c| !c.is_empty() && c.chars().count() <= MAX_ID_CHARS)
    else {
        return bad();
    };
    match st.lock().await.lease(cam) {
        Some((holder, token)) => ok(json!({"holder": holder, "token": token})),
        None => resp(StatusCode::NOT_FOUND, json!({"error": "not held"})),
    }
}

pub fn router(st: App) -> Router {
    Router::new()
        .route("/acquire", post(acquire))
        .route("/renew", post(renew))
        .route("/release", post(release))
        .route("/write", post(write_h))
        .route("/lease", get(lease_get))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(st)
}

pub async fn serve_on(listener: TcpListener, st: App) -> io::Result<()> {
    axum::serve(listener, router(st)).await
}

pub async fn serve(port: u16, data_dir: &Path) -> io::Result<()> {
    let st = Store::open_arc(data_dir);
    let listener = TcpListener::bind(("127.0.0.1", port)).await?;
    serve_on(listener, st).await
}
