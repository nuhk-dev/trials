//! Database plumbing: a small pool bounded at 10 connections, the
//! per-request deadline wrapper, schema bootstrap, and the caller context
//! (role + grants) read fresh on every request so user/grant changes apply
//! to the next request instantly, in every running copy.
//!
//! The invariant behind the bound: every open connection owns one of the 10
//! semaphore permits for its whole life, and a permit is handed back only
//! once the connection's server-side backend is confirmed gone — a client
//! that drops a connection is still counted by pg_stat_activity until the
//! server notices, so the permit (the right to open a replacement) waits
//! for that. Connections are therefore never opened and closed at once.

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
use tokio::task::JoinHandle;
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

/// one connection with everything that must live exactly as long as the
/// backend it opens can still be counted: its permit and its driver task.
struct Idle {
    client: tokio_postgres::Client,
    /// this connection's server-side pid, to confirm the server let it go
    pid: Option<i32>,
    permit: OwnedSemaphorePermit,
    task: JoinHandle<()>,
}

struct DbInner {
    url: String,
    slots: Arc<Semaphore>, // 10 permits, one held per open connection
    idle: Mutex<Vec<Idle>>,
}

/// A pool of at most 10 PostgreSQL connections, created lazily and reused
/// while valid — with no liveness probe on healthy reuse. A connection that
/// turns out broken, or whose request gave up on it, is reaped (see `reap`)
/// instead of reused; the next request opens a fresh one, so a database that
/// comes back is picked up without a restart.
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
        if let Some(entry) = self.inner.idle.lock().unwrap().pop() {
            return Ok(Pooled {
                inner: self.inner.clone(),
                entry: Some(entry),
            });
        }
        // A fresh connection starts only on a free permit, and a permit is
        // free only once its old connection's backend is gone — so the
        // server never counts more than 10 of our backends at once.
        let permit = self.inner.slots.clone().acquire_owned().await.map_err(|_| ())?;
        match connect(&self.inner.url, permit).await {
            Ok(entry) => Ok(Pooled {
                inner: self.inner.clone(),
                entry: Some(entry),
            }),
            // a connect that never became a backend releases its permit
            Err(_) => Err(()),
        }
    }
}

async fn connect(url: &str, permit: OwnedSemaphorePermit) -> Result<Idle, ()> {
    let (client, conn) = tokio_postgres::connect(url, tokio_postgres::NoTls)
        .await
        .map_err(|_| ())?;
    let task = tokio::spawn(async move {
        let _ = conn.await;
    });
    // remembering the pid only makes closing confirmable; failing to learn
    // it (a connection already dying) just releases its permit early, as
    // that backend is going away anyway
    let pid = client
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .ok()
        .map(|r| r.get(0));
    Ok(Idle {
        client,
        pid,
        permit,
        task,
    })
}

/// Closes `e` hard, and only then gives its permit back — after confirming
/// through any idle connection that the server no longer counts the backend
/// `e` was (or after a bounded wait). Runs on its own task holding the
/// permit, so no replacement connection can overlap the dying backend in
/// pg_stat_activity.
fn reap(inner: Arc<DbInner>, e: Idle) {
    tokio::spawn(async move {
        let Idle {
            client,
            pid,
            permit,
            task,
        } = e;
        // close for real: a driver task parked on a socket with a query in
        // flight would keep the backend alive until that query finished
        task.abort();
        drop(client);
        if let Some(pid) = pid {
            let until = Instant::now() + Duration::from_millis(1500);
            loop {
                if Instant::now() >= until {
                    break; // nothing was able to answer; give the slot back
                }
                let borrowed = inner.idle.lock().unwrap().pop();
                match borrowed {
                    Some(mut b) => {
                        let q = tokio::time::timeout(
                            Duration::from_millis(400),
                            b.client.simple_query(&format!(
                                "SELECT 1 FROM pg_stat_activity WHERE pid = {pid}"
                            )),
                        )
                        .await;
                        match q {
                            Ok(Ok(rows)) => {
                                // the borrowed one served fine: back it can go
                                inner.idle.lock().unwrap().push(b);
                                if rows.is_empty() {
                                    break; // backend gone -> permit may go
                                }
                            }
                            // the borrowed connection is dead too; if the
                            // database is unreachable there is no backend to
                            // wait for, and the wait is capped either way
                            _ => reap(inner.clone(), b),
                        }
                    }
                    None => tokio::time::sleep(Duration::from_millis(25)).await,
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
        drop(permit); // the slot becomes open for a replacement now
    });
}

pub struct Pooled {
    inner: Arc<DbInner>,
    entry: Option<Idle>,
}

impl Pooled {
    /// return it to the idle set, its permit travelling with it
    fn put_back(mut self) {
        if let Some(e) = self.entry.take() {
            match self.inner.idle.lock() {
                Ok(mut idle) => idle.push(e),
                Err(_) => reap(self.inner.clone(), e),
            }
        }
    }
    /// never hand this connection to anyone again
    fn reap(mut self) {
        if let Some(e) = self.entry.take() {
            reap(self.inner.clone(), e);
        }
    }
}

/// A dropped without ever being put back (the request was cancelled, say its
/// client hung up) must not leak: reap it exactly as an abandoned one, or the
/// parked driver task would hold the socket open while the permit goes free.
impl Drop for Pooled {
    fn drop(&mut self) {
        if let Some(e) = self.entry.take() {
            reap(self.inner.clone(), e);
        }
    }
}

impl Deref for Pooled {
    type Target = tokio_postgres::Client;
    fn deref(&self) -> &tokio_postgres::Client {
        &self.entry.as_ref().unwrap().client
    }
}
impl DerefMut for Pooled {
    fn deref_mut(&mut self) -> &mut tokio_postgres::Client {
        &mut self.entry.as_mut().unwrap().client
    }
}

/// Runs `f` on one pooled connection under one overall deadline (well under
/// the 2 s the brief allows for 503). A statement that answered with a
/// caller error leaves a good connection, which goes straight back to the
/// pool; a connection that failed at the connection level, or that the
/// request timed out on, is reaped rather than reused, and the request
/// answers 503. No retry here: f may write, and running it twice must never
/// happen.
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
        Ok(Err(App::Unavailable)) => {
            p.reap();
            Err(App::Unavailable)
        }
        Ok(Err(e)) => {
            // the database answered; only the statement was wrong
            p.put_back();
            Err(e)
        }
        Err(_) => {
            p.reap();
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
