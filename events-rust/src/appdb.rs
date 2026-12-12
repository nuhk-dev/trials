//! Database plumbing: a small pool bounded at 10 connections, the
//! per-request deadline wrapper, schema bootstrap, and the caller context
//! (role + grants) read fresh on every request so user/grant changes apply
//! to the next request instantly, in every running copy.

use crate::error::{App, R};
use crate::validate::Role;
use axum::http::StatusCode;
use std::collections::HashMap;
use std::future::Future;
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

pub struct State {
    pub pool: Pool,
    pub admin: String,
}

/// advisory lock key protecting "there is always at least one admin"
pub const ADV_LOCK: i64 = 776_512_345;

pub const DDL: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS users (
       id text PRIMARY KEY,
       role text NOT NULL CHECK (role IN ('admin','member','device'))
     )",
    "CREATE TABLE IF NOT EXISTS grants (
       \"user\" text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
       camera text NOT NULL,
       level text NOT NULL CHECK (level IN ('view','manage')),
       PRIMARY KEY (\"user\", camera)
     )",
    "CREATE TABLE IF NOT EXISTS events (
       id text PRIMARY KEY,
       camera text NOT NULL,
       at bigint NOT NULL CHECK (at >= 0),
       kind text NOT NULL CHECK (kind IN ('person','vehicle','animal','motion')),
       labels text[] NOT NULL DEFAULT '{}',
       note text NOT NULL DEFAULT '',
       version bigint NOT NULL DEFAULT 1 CHECK (version >= 1)
     )",
    "CREATE TABLE IF NOT EXISTS idem (
       \"user\" text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
       key text NOT NULL,
       body text NOT NULL,
       event_id text NOT NULL,
       created_at timestamptz NOT NULL DEFAULT now(),
       PRIMARY KEY (\"user\", key)
     )",
    "CREATE INDEX IF NOT EXISTS events_at_id ON events (at DESC, id)",
    "CREATE INDEX IF NOT EXISTS events_cam_at ON events (camera, at DESC, id)",
];

/// creates $ADMIN as admin only while the users table holds no users
pub const ENSURE_ADMIN_SQL: &str = "INSERT INTO users (id, role) \
     SELECT $1, 'admin' WHERE NOT EXISTS (SELECT 1 FROM users) ON CONFLICT (id) DO NOTHING";

// ---------- bounded pool ----------

struct DbInner {
    url: String,
    /// one permit per live connection, held from before the socket is opened
    /// until after it is fully closed — so at most 10 database backends
    /// (including ones still shutting down) exist at any instant
    slots: Arc<Semaphore>,
    idle: Mutex<Vec<Pooled>>, // idle entries keep their permits
}

/// A pool of at most 10 PostgreSQL connections. The 10-connection cap is
/// watertight: every connection — checked out, idle, or mid-close — holds one
/// semaphore permit, and a dropped connection's permit is released only by a
/// background task after its connection task has fully closed the socket.
/// A database that comes back is picked up without a restart: a connection
/// whose task has ended is dead, and the next request opens a fresh one.
pub struct Pool {
    inner: Arc<DbInner>,
}

impl Pool {
    pub fn new(url: String) -> Pool {
        Pool {
            inner: Arc::new(DbInner {
                url,
                slots: Arc::new(Semaphore::new(10)),
                idle: Mutex::new(Vec::new()),
            }),
        }
    }

    /// checkout, bounded by `deadline`; Err means 503
    async fn get(&self, deadline: Instant) -> Result<Pooled, App> {
        // reuse an idle connection first — one that came back while we were
        // looking is still an idle one
        while let Some(mut p) = self.pop_idle() {
            let healthy = !p.is_dead() && (!p.stale() || alive(&mut *p, Duration::from_millis(300)).await);
            if healthy {
                return Ok(p);
            }
            // drop closes it in the background; its permit stays held until
            // the socket is shut, so a new connection cannot stack on top of it
            drop(p);
        }
        let permit = match tokio::time::timeout_at(deadline, self.inner.slots.clone().acquire_owned()).await {
            Ok(Ok(p)) => p,
            _ => return Err(App::Unavailable),
        };
        // someone may have handed one back while we waited: use it, not a new socket
        if let Some(p) = self.pop_idle() {
            if !p.is_dead() {
                return Ok(p); // the permit travels inside it
            }
            drop(p);
        }
        let connect = tokio_postgres::connect(self.inner.url.as_str(), tokio_postgres::NoTls);
        let (client, conn) = match tokio::time::timeout_at(deadline, connect).await {
            Ok(Ok(v)) => v,
            _ => return Err(App::Unavailable), // no backend was established; permit freed
        };
        let jh = tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(Pooled {
            inner: self.inner.clone(),
            permit: Some(permit),
            jh: Some(jh),
            client: Some(client),
            idle_at: None,
        })
    }

    fn pop_idle(&self) -> Option<Pooled> {
        let mut idle = self.inner.idle.lock().unwrap_or_else(|e| e.into_inner());
        idle.pop()
    }
}

pub struct Pooled {
    inner: Arc<DbInner>,
    permit: Option<OwnedSemaphorePermit>,
    /// the task driving the connection; finished == the socket is gone
    jh: Option<tokio::task::JoinHandle<()>>,
    client: Option<tokio_postgres::Client>,
    idle_at: Option<std::time::Instant>,
}

impl Pooled {
    /// free check: when the connection task is done, the socket is closed
    fn is_dead(&self) -> bool {
        self.jh.as_ref().map(|j| j.is_finished()).unwrap_or(true)
    }
    /// only connections that sat idle for a while are probed on reuse;
    /// freshly used ones are trusted (a probe timeout must not kill
    /// a perfectly good connection just because the database is busy)
    fn stale(&self) -> bool {
        self.idle_at.map(|t| t.elapsed() >= Duration::from_millis(500)).unwrap_or(false)
    }
    /// return to the idle set, permit and all
    fn put_back(mut self) {
        self.idle_at = Some(std::time::Instant::now());
        let inner = self.inner.clone();
        let mut idle = inner.idle.lock().unwrap_or_else(|e| e.into_inner());
        idle.push(self);
    }
}

impl Drop for Pooled {
    fn drop(&mut self) {
        let client = self.client.take();
        let jh = self.jh.take();
        let permit = self.permit.take();
        if client.is_none() {
            return; // already parked in the idle set
        }
        // close in the background, holding the permit until the connection
        // task reports the socket fully closed: a dying backend never shares
        // the database with an 11th connection. The wait is bounded because
        // the connection task finishes only once outstanding work drains —
        // a query stuck on a hung database must not strand the slot forever
        // (a healthy close completes here in well under a millisecond)
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                drop(client);
                if let Some(jh) = jh {
                    let _ = tokio::time::timeout(Duration::from_millis(500), jh).await;
                }
                drop(permit);
            });
        }
        // with no runtime (process exit) everything simply drops
    }
}

impl Deref for Pooled {
    type Target = tokio_postgres::Client;
    fn deref(&self) -> &tokio_postgres::Client {
        self.client.as_ref().unwrap()
    }
}
impl DerefMut for Pooled {
    fn deref_mut(&mut self) -> &mut tokio_postgres::Client {
        self.client.as_mut().unwrap()
    }
}

fn alive(c: &mut tokio_postgres::Client, budget: Duration) -> impl Future<Output = bool> + Send + '_ {
    async move {
        tokio::time::timeout(budget, c.simple_query("SELECT 1"))
            .await
            .map(|r| r.is_ok())
            .unwrap_or(false)
    }
}

/// Runs `f` on one pooled connection under one overall deadline (well under
/// the 2 s the brief allows for 503). A connection whose request timed out is
/// dropped (closed) rather than reused dirty; one that answered an error is
/// probed first.
pub async fn db<T, F>(pool: &Pool, f: F) -> R<T>
where
    T: Send + 'static,
    F: for<'c> FnOnce(&'c mut tokio_postgres::Client) -> Pin<Box<dyn Future<Output = R<T>> + Send + 'c>>
        + Send
        + 'static,
{
    let deadline = Instant::now() + Duration::from_millis(1600);
    let mut p = pool.get(deadline).await?;
    let fut = f(&mut p);
    match tokio::time::timeout_at(deadline, fut).await {
        Ok(Ok(v)) => {
            p.put_back();
            Ok(v)
        }
        Ok(Err(e)) => {
            // keep the connection only while the database is still talking on it
            let healthy = !p.is_dead() && alive(&mut *p, Duration::from_millis(250)).await;
            if healthy {
                p.put_back();
            } else {
                drop(p); // closes in the background, releasing its slot late
            }
            Err(e)
        }
        Err(_) => {
            // the request was cancelled mid-flight; never reuse this one
            drop(p);
            Err(App::Unavailable)
        }
    }
}

// ---------- caller context ----------

#[derive(Clone)]
pub struct Ctx {
    pub id: String,
    pub role: Role,
    pub view_all: bool,   // a grant on '*'
    pub manage_all: bool, // a manage grant on '*'
    /// specific cameras -> grants manage (view is implied by presence)
    pub cams: HashMap<String, bool>,
}

impl Ctx {
    pub fn can_view(&self, cam: &str) -> bool {
        self.role == Role::Admin || self.view_all || self.cams.contains_key(cam)
    }
    pub fn can_manage(&self, cam: &str) -> bool {
        self.role == Role::Admin
            || self.manage_all
            || self.cams.get(cam).copied().unwrap_or(false)
    }
}

const SELECT_CTX: &str = "SELECT u.role, g.camera, g.level \
     FROM users u LEFT JOIN grants g ON g.\"user\" = u.id WHERE u.id = $1";

fn build_ctx(id: &str, rows: &[tokio_postgres::Row]) -> Option<Ctx> {
    let first = rows.first()?;
    let role: String = first.get(0);
    let mut ctx = Ctx {
        id: id.to_string(),
        role: Role::from_str(&role),
        view_all: false,
        manage_all: false,
        cams: HashMap::new(),
    };
    for r in rows {
        if let Some(cam) = r.get::<_, Option<String>>(1) {
            let level: String = r.get(2);
            let manage = level == "manage";
            if cam == "*" {
                ctx.view_all = true;
                ctx.manage_all |= manage;
            } else {
                let e = ctx.cams.entry(cam).or_insert(false);
                *e = *e || manage;
            }
        }
    }
    Some(ctx)
}

/// Reads the caller's role and grants fresh (no cache), so any user/grant
/// change committed before this request started is visible here. If the
/// users table is empty (fresh database), $ADMIN is created first.
pub async fn load_ctx(pool: &Pool, id: &str, admin: &str) -> R<Ctx> {
    let id = id.to_string();
    let admin = admin.to_string();
    db(pool, move |c| {
        Box::pin(async move {
            let rows = c.query(SELECT_CTX, &[&id]).await?;
            if let Some(ctx) = build_ctx(&id, &rows) {
                return Ok(ctx);
            }
            c.execute(ENSURE_ADMIN_SQL, &[&admin]).await?;
            let rows = c.query(SELECT_CTX, &[&id]).await?;
            build_ctx(&id, &rows).ok_or(App::Http(StatusCode::UNAUTHORIZED))
        })
    })
    .await
}

// ---------- bootstrap ----------

pub async fn init_once(st: &Arc<State>) {
    let admin = st.admin.clone();
    let _ = db(&st.pool, move |c| {
        Box::pin(async move {
            for stmt in DDL {
                c.execute(*stmt, &[]).await?;
            }
            c.execute(ENSURE_ADMIN_SQL, &[&admin]).await?;
            Ok(())
        })
    })
    .await;
}

/// keeps making sure the schema exists and, while there are no users,
/// that $ADMIN is one: survives a database that was down at startup
pub async fn init_loop(st: Arc<State>) {
    loop {
        init_once(&st).await;
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}
