//! Database plumbing: the bounded pool, the per-request deadline wrapper,
//! schema bootstrap and the caller context (role + grants) read fresh on
//! every request so user/grant changes apply to the next request instantly.

use crate::error::{App, R};
use crate::validate::Role;
use axum::http::StatusCode;
use deadpool_postgres::Pool;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;

pub struct State {
    pub pool: Pool,
    pub admin: String,
}

/// advisory lock key protecting "there is always at least one admin"
pub const ADV_LOCK: i64 = 776_512_345;

pub const DDL: &str = "
CREATE TABLE IF NOT EXISTS users (
  id text PRIMARY KEY,
  role text NOT NULL CHECK (role IN ('admin','member','device'))
);
CREATE TABLE IF NOT EXISTS grants (
  \"user\" text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  camera text NOT NULL,
  level text NOT NULL CHECK (level IN ('view','manage')),
  PRIMARY KEY (\"user\", camera)
);
CREATE TABLE IF NOT EXISTS events (
  id text PRIMARY KEY,
  camera text NOT NULL,
  at bigint NOT NULL CHECK (at >= 0),
  kind text NOT NULL CHECK (kind IN ('person','vehicle','animal','motion')),
  labels text[] NOT NULL DEFAULT '{}',
  note text NOT NULL DEFAULT '',
  version bigint NOT NULL DEFAULT 1 CHECK (version >= 1)
);
CREATE TABLE IF NOT EXISTS idem (
  \"user\" text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  key text NOT NULL,
  body text NOT NULL,
  event_id text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (\"user\", key)
);
CREATE INDEX IF NOT EXISTS events_at_id ON events (at DESC, id);
CREATE INDEX IF NOT EXISTS events_cam_at ON events (camera, at DESC, id);
";

/// creates $ADMIN as admin only while the users table holds no users
pub const ENSURE_ADMIN_SQL: &str =
    "INSERT INTO users (id, role) SELECT $1, 'admin' WHERE NOT EXISTS (SELECT 1 FROM users) ON CONFLICT (id) DO NOTHING";

/// Runs `f` on one pooled connection under one overall deadline (well under
/// the 2 s the brief allows for 503). On timeout the in-flight query is
/// cancelled and the connection is detached (closed, never reused) so a
/// connection stuck mid-transaction can never poison the pool.
pub async fn db<T, F>(pool: &Pool, f: F) -> R<T>
where
    T: Send + 'static,
    F: for<'c> FnOnce(&'c mut tokio_postgres::Client) -> Pin<Box<dyn Future<Output = R<T>> + Send + 'c>>
        + Send
        + 'static,
{
    let deadline = Instant::now() + Duration::from_millis(1600);
    let mut obj = match tokio::time::timeout_at(deadline, pool.get()).await {
        Err(_) => return Err(App::Unavailable),
        Ok(Err(_)) => return Err(App::Unavailable),
        Ok(Ok(o)) => o,
    };
    let fut = f(&mut obj);
    match tokio::time::timeout_at(deadline, fut).await {
        Ok(r) => r,
        Err(_) => {
            let mut ct = obj.cancel_token();
            let _ = tokio::time::timeout(Duration::from_millis(250), ct.cancel_attempt()).await;
            let _ = obj.detach();
            Err(App::Unavailable)
        }
    }
}

#[derive(Clone)]
pub struct Ctx {
    pub id: String,
    pub role: Role,
    pub view_all: bool,  // a grant on '*'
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

pub async fn init_once(st: &Arc<State>) {
    let admin = st.admin.clone();
    let _ = db(&st.pool, move |c| {
        Box::pin(async move {
            c.batch(DDL).await?;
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
