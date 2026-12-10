//! Events service: detection events in PostgreSQL, guarded by per-user grants.
//!
//! Starts listening first, talks to the database afterwards: the HTTP socket
//! is up within seconds even when the database is unreachable, and requests
//! answer 503 quickly until it returns.

mod appdb;
mod cursor;
mod error;
mod handlers;
mod validate;

use crate::appdb::{init_loop, init_once, State};
use crate::validate::valid_name;
use axum::extract::DefaultBodyLimit;
use axum::routing::{delete, get, patch, post, put};
use axum::Router;
use deadpool_postgres::Pool;
use std::sync::Arc;
use std::time::Duration;

fn build_pool(url: &str) -> Result<Pool, Box<dyn std::error::Error + Send + Sync>> {
    let cfg = deadpool_postgres::Config::from_url(url)?;
    let mgr = deadpool_postgres::Manager::new::<tokio_postgres::NoTls>(cfg)?;
    // at most 10 database connections, ever
    Ok(deadpool_postgres::Pool::builder().max_size(10).build(mgr)?)
}

#[tokio::main]
async fn main() {
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.trim().parse().ok())
        .unwrap_or(8080);
    let admin = std::env::var("ADMIN")
        .ok()
        .filter(|a| valid_name(a))
        .unwrap_or_else(|| "admin".to_string());
    let url = std::env::var("DATABASE_URL").unwrap_or_default();
    let pool = build_pool(&url)
        // a missing/invalid URL must not stop the service: every request
        // then answers 503 and it recovers as soon as a URL is provided
        .or_else(|_| build_pool("postgres://events:events@127.0.0.1:1/events"))
        .expect("pool");
    let st = Arc::new(State { pool, admin });

    // if the database is reachable, have the schema ready before binding;
    // bounded, so an unreachable database cannot delay listening
    let _ = tokio::time::timeout(Duration::from_secs(2), init_once(&st)).await;
    let bg = {
        let st = st.clone();
        tokio::spawn(async move { init_loop(st).await; })
    };
    let _ = bg;

    let app = router(st);
    let listener = match tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("cannot bind 127.0.0.1:{port}: {e}");
            std::process::exit(1);
        }
    };
    axum::serve(listener, app).await.expect("serve");
}

pub fn router(st: Arc<State>) -> Router {
    Router::new()
        .route("/me", get(handlers::me).method_not_allowed_fallback(handlers::method_not_allowed))
        .route(
            "/users/:id",
            put(handlers::put_user)
                .delete(handlers::del_user)
                .method_not_allowed_fallback(handlers::method_not_allowed),
        )
        .route(
            "/grants",
            put(handlers::put_grant)
                .delete(handlers::del_grant)
                .method_not_allowed_fallback(handlers::method_not_allowed),
        )
        .route(
            "/events",
            post(handlers::post_event)
                .get(handlers::list_events)
                .method_not_allowed_fallback(handlers::method_not_allowed),
        )
        .route(
            "/events/:id",
            get(handlers::get_event)
                .patch(handlers::patch_event)
                .delete(handlers::del_event)
                .method_not_allowed_fallback(handlers::method_not_allowed),
        )
        .fallback(handlers::not_found)
        // a body over 64 KiB is refused with 413
        .layer(DefaultBodyLimit::max(65_536))
        .with_state(st)
}
