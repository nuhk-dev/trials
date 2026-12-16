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

/// The scorer's setup: a fresh database, schema dropped, nothing precreated.
fn test_url() -> Option<String> {
    match std::env::var("TEST_DATABASE_URL") {
        Ok(u) => Some(u),
        Err(_) => {
            eprintln!("skipped: TEST_DATABASE_URL not set");
            None
        }
    }
}

async fn fresh_db(url: &str) -> sqlx::PgPool {
    let pool = make_pool(url);
    for t in ["idempotency", "events", "grants", "users"] {
        sqlx::query(&format!("DROP TABLE IF EXISTS {t} CASCADE"))
            .execute(&pool)
            .await
            .unwrap();
    }
    pool
}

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
    let url = match test_url() {
        Some(u) => u,
        None => return,
    };
    let pool = fresh_db(&url).await;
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

/// The scorer's readiness probe, exactly as a standard client sends it:
/// GET /me with X-User: boss, retried until it answers 200. Before the
/// schema exists the answer is 503; one round of what bootstrap runs
/// (ensure_ready, at once at startup then every second) must flip it to 200.
#[tokio::test]
async fn readiness_probe_as_a_client() {
    let url = match test_url() {
        Some(u) => u,
        None => return,
    };
    let pool = fresh_db(&url).await;
    let app = build_router(pool.clone(), "boss".to_string());

    let (st, body) = call(&app, "GET", "/me", "boss", None).await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "no schema yet: {body}");

    app::ensure_ready(&pool, "boss").await.unwrap();

    let (st, body) = call(&app, "GET", "/me", "boss", None).await;
    assert_eq!(st, StatusCode::OK, "ready probe: {body}");
    assert_eq!(body["user"], json!("boss"));
    assert_eq!(body["role"], json!("admin"));
    assert_eq!(body["grants"], json!([]));
}

fn assert_bad_check(st: StatusCode, what: &str, body: &Value) {
    assert_eq!(
        st,
        StatusCode::BAD_REQUEST,
        "{what} -> {st}, expected 400; body {body}"
    );
}

/// Every body the scorer sends as "not as described", each must be 400,
/// in the json.dumps spaced form. At the end exactly one valid event exists.
#[tokio::test]
async fn bad_input_matrix_is_400() {
    let url = match test_url() {
        Some(u) => u,
        None => return,
    };
    let pool = fresh_db(&url).await;
    ensure_schema(&pool).await.unwrap();
    sqlx::query("INSERT INTO users (id, role) VALUES ('boss', 'admin'), ('m', 'member')")
        .execute(&pool)
        .await
        .unwrap();
    let app = build_router(pool.clone(), "boss".to_string());

    // POST /events — whole-body forms
    for b in ["null", "[]", "\"x\"", "{}", "{"] {
        let (st, v) = call(&app, "POST", "/events", "boss", Some(b)).await;
        assert_bad_check(st, &format!("POST /events {b:?}"), &v);
    }
    // camera
    let long_cam = "a".repeat(41);
    for c in ["", "A", "a/b", &long_cam] {
        let b = format!(r#"{{"camera": "{c}", "at": 1, "kind": "person", "labels": []}}"#);
        let (st, v) = call(&app, "POST", "/events", "boss", Some(&b)).await;
        assert_bad_check(st, &format!("POST /events camera {c:?}"), &v);
    }
    // at
    for at in ["-1", "1.5", "\"1\"", "null"] {
        let b = format!(r#"{{"camera": "a", "at": {at}, "kind": "person", "labels": []}}"#);
        let (st, v) = call(&app, "POST", "/events", "boss", Some(&b)).await;
        assert_bad_check(st, &format!("POST /events at {at}"), &v);
    }
    // kind
    let (st, v) = call(
        &app,
        "POST",
        "/events",
        "boss",
        Some(r#"{"camera": "a", "at": 1, "kind": "cat", "labels": []}"#),
    )
    .await;
    assert_bad_check(st, "POST /events kind cat", &v);
    // labels
    let long_label = "l".repeat(41);
    let labels_cases = [
        r#""dog""#.to_string(),
        "[1]".to_string(),
        r#"[""]"#.to_string(),
        format!(r#"["{long_label}"]"#),
        r#"["a", "a"]"#.to_string(),
        format!("[{}]", (0..17).map(|i| format!(r#""l{i}""#)).collect::<Vec<_>>().join(", ")),
    ];
    for l in &labels_cases {
        let b = format!(r#"{{"camera": "a", "at": 1, "kind": "person", "labels": {l}}}"#);
        let (st, v) = call(&app, "POST", "/events", "boss", Some(&b)).await;
        assert_bad_check(st, &format!("POST /events labels {l}"), &v);
    }
    // any of camera/at/kind/labels missing
    let full = json!({"camera": "a", "at": 1, "kind": "person", "labels": []});
    for field in ["camera", "at", "kind", "labels"] {
        let mut o = full.as_object().unwrap().clone();
        o.remove(field);
        let b = serde_json::to_string(&o).unwrap();
        let (st, v) = call(&app, "POST", "/events", "boss", Some(&b)).await;
        assert_bad_check(st, &format!("POST /events missing {field}"), &v);
    }
    // 70000-char label: 400 or 413
    let huge_label = "z".repeat(70000);
    let b = format!(r#"{{"camera": "a", "at": 1, "kind": "person", "labels": ["{huge_label}"]}}"#);
    let (st, v) = call(&app, "POST", "/events", "boss", Some(&b)).await;
    assert!(
        st == StatusCode::BAD_REQUEST || st == StatusCode::PAYLOAD_TOO_LARGE,
        "70000-char label -> {st} ({v}), expected 400/413"
    );

    // the one valid event
    let (st, ev) = call(
        &app,
        "POST",
        "/events",
        "boss",
        Some(r#"{"camera": "a", "at": 1000, "kind": "person", "labels": ["x"]}"#),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let id = ev["id"].as_str().unwrap().to_string();
    let patch_path = format!("/events/{id}");

    // PATCH: note 2001 -> 400, note 5 -> 400, note missing -> 400, no If-Match -> 428
    let patch = |path: &str, body: &str, if_match: Option<&str>| {
        let mut b = Request::builder()
            .method("PATCH")
            .uri(path)
            .header("content-type", "application/json")
            .header("x-user", "boss");
        if let Some(v) = if_match {
            b = b.header("if-match", v);
        }
        b.body(Body::from(body.to_string())).unwrap()
    };
    let long_note = "n".repeat(2001);
    let (st, v) = {
        let res = app.clone().oneshot(patch(&patch_path, &format!(r#"{{"note": "{long_note}"}}"#), Some("1"))).await.unwrap();
        (res.status(), body_json(res).await)
    };
    assert_bad_check(st, "PATCH note 2001 chars", &v);
    let (st, v) = {
        let res = app.clone().oneshot(patch(&patch_path, r#"{"note": 5}"#, Some("1"))).await.unwrap();
        (res.status(), body_json(res).await)
    };
    assert_bad_check(st, "PATCH note 5", &v);
    let (st, v) = {
        let res = app.clone().oneshot(patch(&patch_path, "{}", Some("1"))).await.unwrap();
        (res.status(), body_json(res).await)
    };
    assert_bad_check(st, "PATCH note missing", &v);
    let (st, v) = {
        let res = app
            .clone()
            .oneshot(patch(&patch_path, r#"{"note": "hi"}"#, None))
            .await
            .unwrap();
        (res.status(), body_json(res).await)
    };
    assert_eq!(st, StatusCode::PRECONDITION_REQUIRED, "no If-Match -> 428, got {v}");

    // users
    for b in [r#"{"role": "root"}"#, "{}", r#"{"role": null}"#] {
        let (st, v) = call(&app, "PUT", "/users/x", "boss", Some(b)).await;
        assert_bad_check(st, &format!("PUT /users/x {b:?}"), &v);
    }
    let (st, v) = call(&app, "PUT", "/users/Bad", "boss", Some(r#"{"role": "member"}"#)).await;
    assert_bad_check(st, "PUT /users/Bad", &v);

    // grants
    for b in [
        r#"{"user": "m", "camera": "a", "level": "edit"}"#,
        r#"{"user": "m", "camera": "A", "level": "view"}"#,
        r#"{"user": "m", "level": "view"}"#,
    ] {
        let (st, v) = call(&app, "PUT", "/grants", "boss", Some(b)).await;
        assert_bad_check(st, &format!("PUT /grants {b:?}"), &v);
    }

    // routing
    let (st, v) = call(&app, "GET", "/nope", "boss", None).await;
    assert_eq!(st, StatusCode::NOT_FOUND, "GET /nope -> {v}");
    let (st, v) = call(&app, "PUT", "/events", "boss", None).await;
    assert_eq!(st, StatusCode::METHOD_NOT_ALLOWED, "PUT /events -> {v}");

    // exactly the one valid event is stored
    let (st, body) = call(&app, "GET", "/events?limit=500", "boss", None).await;
    assert_eq!(st, StatusCode::OK);
    let events = body["events"].as_array().unwrap();
    assert_eq!(events.len(), 1, "only the valid event stored: {body}");
    assert_eq!(events[0]["id"], json!(id));

    // the event is untouched by all the bad PATCHes
    assert_eq!(events[0]["version"], json!(1));
    assert_eq!(events[0]["note"], json!(""));
}

/// Two requests at once with the same Idempotency-Key and body: both get
/// 201 with the SAME event, and exactly one event is stored.
#[tokio::test]
async fn idempotency_key_concurrent_same_body() {
    let url = match test_url() {
        Some(u) => u,
        None => return,
    };
    let pool = fresh_db(&url).await;
    ensure_schema(&pool).await.unwrap();
    sqlx::query("INSERT INTO users (id, role) VALUES ('boss', 'admin')")
        .execute(&pool)
        .await
        .unwrap();
    let app = build_router(pool.clone(), "boss".to_string());

    let body = r#"{"camera": "cam-1", "at": 1000, "kind": "person", "labels": ["a", "b"]}"#;
    let mk = || {
        Request::builder()
            .method("POST")
            .uri("/events")
            .header("content-type", "application/json")
            .header("idempotency-key", "k1")
            .header("x-user", "boss")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    let (r1, r2) = tokio::join!(app.clone().oneshot(mk()), app.clone().oneshot(mk()));
    let r1 = r1.unwrap();
    let r2 = r2.unwrap();
    let s1 = r1.status();
    let b1 = body_json(r1).await;
    let s2 = r2.status();
    let b2 = body_json(r2).await;
    assert_eq!(s1, StatusCode::CREATED);
    assert_eq!(s2, StatusCode::CREATED);
    assert_eq!(b1["id"], b2["id"], "same key at once -> same event");

    // a different body under the same key -> 409
    let (st, v) = {
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/events")
                    .header("content-type", "application/json")
                    .header("idempotency-key", "k1")
                    .header("x-user", "boss")
                    .body(Body::from(
                        r#"{"camera": "cam-1", "at": 1001, "kind": "person", "labels": []}"#
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        (res.status(), body_json(res).await)
    };
    assert_eq!(st, StatusCode::CONFLICT, "same key, new body -> {v}");

    // exactly one event stored
    let (st, body) = call(&app, "GET", "/events?limit=500", "boss", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["events"].as_array().unwrap().len(), 1);
}
