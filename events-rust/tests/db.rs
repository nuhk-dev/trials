//! End-to-end behaviour against a real PostgreSQL. Runs only when the
//! environment variable TEST_DATABASE_URL names a database this test may
//! wipe (it drops and recreates the app's tables). Skipped otherwise, so
//! `cargo test` stays green in environments without a database.
//!
//! Replicates the access-control scenario with requests exactly as a
//! standard client sends them (json.dumps bodies with spaces, normal
//! headers).

use app::{build_router, ensure_schema, make_pool};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

async fn body_json(res: axum::response::Response) -> Value {
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap_or(Value::Null)
}

fn req(method: &str, path: &str, user: &str, body: Option<&str>) -> Request<Body> {
    let b = Request::builder()
        .method(method)
        .uri(path)
        .header("user-agent", "python-requests/2.32.3")
        .header("accept", "*/*")
        .header("accept-encoding", "gzip, deflate")
        .header("connection", "keep-alive")
        .header("x-user", user);
    let b = match body {
        Some(_) => b.header("content-type", "application/json"),
        None => b,
    };
    b.body(Body::from(body.unwrap_or("").to_string())).unwrap()
}

async fn call(
    app: &axum::Router,
    method: &str,
    path: &str,
    user: &str,
    body: Option<&str>,
) -> (StatusCode, Value) {
    let res = app.clone().oneshot(req(method, path, user, body)).await.unwrap();
    (res.status(), body_json(res).await)
}

#[tokio::test]
async fn view_shows_only_granted_cameras() {
    let url = match std::env::var("TEST_DATABASE_URL") {
        Ok(u) => u,
        Err(_) => {
            eprintln!("skipped: TEST_DATABASE_URL not set");
            return;
        }
    };
    let pool = make_pool(&url);

    for t in ["idempotency", "events", "grants", "users"] {
        sqlx::query(&format!("DROP TABLE IF EXISTS {t} CASCADE"))
            .execute(&pool)
            .await
            .unwrap();
    }
    ensure_schema(&pool).await.unwrap();
    sqlx::query("INSERT INTO users (id, role) VALUES ('boss', 'admin'), ('m', 'member')")
        .execute(&pool)
        .await
        .unwrap();

    let app = build_router(pool.clone(), "boss".to_string());

    // admin creates one event on each camera (json.dumps-style bodies)
    let (st, ev_a) = call(
        &app,
        "POST",
        "/events",
        "boss",
        Some(r#"{"camera": "a", "at": 1000, "kind": "person", "labels": []}"#),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, ev_b) = call(
        &app,
        "POST",
        "/events",
        "boss",
        Some(r#"{"camera": "b", "at": 2000, "kind": "vehicle", "labels": []}"#),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(ev_a["version"], json!(1));

    // member m gets view on a only
    let (st, _) = call(
        &app,
        "PUT",
        "/grants",
        "boss",
        Some(r#"{"user": "m", "camera": "a", "level": "view"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // m's full paged listing shows only a's event
    let (st, body) = call(&app, "GET", "/events?limit=500", "m", None).await;
    assert_eq!(st, StatusCode::OK);
    let ids: Vec<&str> = body["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec![ev_a["id"].as_str().unwrap()]);
    assert_eq!(body["next"], Value::Null);

    // the camera filter on a camera m cannot view is an empty 200, not 403
    let (st, body) = call(&app, "GET", "/events?camera=b&limit=500", "m", None).await;
    assert_eq!(st, StatusCode::OK, "camera=b must be 200 with an empty list");
    assert_eq!(body["events"], json!([]));
    assert_eq!(body["next"], Value::Null);

    // GET a's event 200; b's event and an unknown id look the same: 404
    let (st, _) = call(
        &app,
        "GET",
        &format!("/events/{}", ev_a["id"].as_str().unwrap()),
        "m",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = call(
        &app,
        "GET",
        &format!("/events/{}", ev_b["id"].as_str().unwrap()),
        "m",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _) = call(&app, "GET", "/events/999999999", "m", None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // write attempts on a stay 403 and change nothing
    let id_a = ev_a["id"].as_str().unwrap();
    let (st, _) = call(
        &app,
        "POST",
        "/events",
        "m",
        Some(r#"{"camera": "a", "at": 5, "kind": "animal", "labels": []}"#),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = call(
        &app,
        "PATCH",
        &format!("/events/{id_a}"),
        "m",
        Some(r#"{"note": "nope"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN); // authorization answers before the 428
    let (st, _) = {
        let r = Request::builder()
            .method("PATCH")
            .uri(format!("/events/{id_a}"))
            .header("content-type", "application/json")
            .header("if-match", "1")
            .header("x-user", "m")
            .body(Body::from(r#"{"note": "nope"}"#))
            .unwrap();
        let res = app.clone().oneshot(r).await.unwrap();
        (res.status(), body_json(res).await)
    };
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = call(&app, "DELETE", &format!("/events/{id_a}"), "m", None).await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // the event's version stayed 1
    let (st, ev) = call(&app, "GET", &format!("/events/{id_a}"), "m", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ev["version"], json!(1));

    // member is admin-only everywhere else
    let (st, _) = call(&app, "PUT", "/users/x", "m", Some(r#"{"role": "member"}"#)).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = call(
        &app,
        "PUT",
        "/grants",
        "m",
        Some(r#"{"user": "m", "camera": "b", "level": "view"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = call(&app, "DELETE", "/users/m", "m", None).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
}
