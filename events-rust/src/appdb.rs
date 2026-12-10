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
    slots: Arc<Semaphore>, // at most 10 live connections, ever
    idle: Mutex<Vec<tokio_postgres::Client>>,
}

/// A pool of at most 10 PostgreSQL connections, created lazily, reused while
/// valid, and discarded the moment they turn bad or a request gives up on
/// them — so a database that comes back is picked up without a restart.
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

    async fn get(&self) -> Result<Pooled, ()> {
        let permit = self.inner.slots.clone().acquire_owned().await.map_err(|_| ())?;
        // reuse an idle connection, checking (cheaply, bounded) that it is
        // still alive; a dead one is closed by dropping it here
        for _ in 0..3 {
            let Some(mut c) = self.inner.idle.lock().unwrap().pop() else {
                break;
            };
            if alive(&mut c, Duration::from_millis(200)).await {
                return Ok(Pooled {
                    permit,
                    inner: self.inner.clone(),
                    client: Some(c),
                });
            }
        }
        let (client, conn) = tokio_postgres::connect(self.inner.url.as_str(), tokio_postgres::NoTls)
            .await
            .map_err(|_| ())?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(Pooled {
            permit,
            inner: self.inner.clone(),
            client: Some(client),
        })
    }
}

pub struct Pooled {
    permit: OwnedSemaphorePermit,
    inner: Arc<DbInner>,
    client: Option<tokio_postgres::Client>,
}

impl Pooled {
    /// return it to the idle set (caller checked it is healthy)
    fn put_back(mut self) {
        if let Some(c) = self.client.take() {
            if let Ok(mut idle) = self.inner.idle.lock() {
                idle.push(c);
            }
        }
    }
    /// never hand this connection to anyone again: dropping self closes it
    fn discard(self) {}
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
/// dropped (closing it) rather than reused dirty; one that answered an error
/// is probed first.
pub async fn db<T, F>(pool: &Pool, f: F) -> R<T>
where
    T: Send + 'static,
    F: for<'c> FnOnce(&'c mut tokio_postgres::Client) -> Pin<Box<dyn Future<Output = R<T>> + Send + 'c>>
        + Send
        + 'static,
{
    let deadline = Instant::now() + Duration::from_millis(1600);
    let mut p = match tokio::time::timeout_at(deadline, pool.get()).await {
        Err(_) => return Err(App::Unavailable),
        Ok(Err(_)) => return Err(App::Unavailable),
        Ok(Ok(p)) => p,
    };
    let fut = f(&mut p);
    match tokio::time::timeout_at(deadline, fut).await {
        Ok(Ok(v)) => {
            p.put_back();
            Ok(v)
        }
        Ok(Err(e)) => {
            // keep the connection only while the database is still talking on it
            if alive(&mut p, Duration::from_millis(250)).await {
                p.put_back();
            } else {
                p.discard();
            }
            Err(e)
        }
        Err(_) => {
            p.discard();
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
