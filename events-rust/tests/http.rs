//! HTTP behaviour that does not need a database: routing, auth rejection,
//! body limit, and fast 503s while the database is unreachable.

use app::{build_router, make_pool};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use tower::ServiceExt;

// port 1: nothing listens there, connects are refused fast
const DOWN_DB: &str = "postgres://u:p@127.0.0.1:1/nodb";

fn router() -> axum::Router {
    build_router(make_pool(DOWN_DB), "admin".to_string())
}

fn get(path: &str, user: Option<&str>) -> Request<Body> {
    let mut b = Request::builder().method("GET").uri(path);
    if let Some(u) = user {
        b = b.header("x-user", u);
    }
    b.body(Body::empty()).unwrap()
}

#[tokio::test]
async fn me_requires_xuser() {
    let res = router().oneshot(get("/me", None)).await.unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn me_rejects_invalid_xuser() {
    for bad in ["BAD", "", "a".repeat(41).as_str(), "a_b", "a b"] {
        let res = router().oneshot(get("/me", Some(bad))).await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "x-user {:?}", bad);
    }
}

#[tokio::test]
async fn db_down_gives_503_within_2s() {
    let started = std::time::Instant::now();
    let res = router().oneshot(get("/me", Some("alice"))).await.unwrap();
    let dur = started.elapsed();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(dur.as_secs_f64() < 2.0, "took {:?}", dur);
}

#[tokio::test]
async fn db_down_on_event_routes() {
    let r = router();
    let res = r
        .clone()
        .oneshot(get("/events", Some("alice")))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    let res = r
        .oneshot(get("/events/some-id", Some("alice")))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn unknown_path_is_404() {
    let res = router().oneshot(get("/nope", Some("alice"))).await.unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    let res = router().oneshot(get("/users", Some("alice"))).await.unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    let res = router().oneshot(get("/events/", Some("alice"))).await.unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn wrong_method_is_405() {
    for (method, path) in [
        ("POST", "/me"),
        ("GET", "/grants"),
        ("POST", "/grants"),
        ("GET", "/users/alice"),
        ("POST", "/users/alice"),
        ("PUT", "/events"),
        ("POST", "/events/some-id"),
        ("PUT", "/events/some-id"),
        ("DELETE", "/me"),
    ] {
        let req = Request::builder().method(method).uri(path).body(Body::empty()).unwrap();
        let res = router().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::METHOD_NOT_ALLOWED, "{} {}", method, path);
    }
}

#[tokio::test]
async fn big_body_is_413() {
    let big = vec![b'x'; 64 * 1024 + 1];
    let req = Request::builder()
        .method("POST")
        .uri("/events")
        .header("x-user", "alice")
        .body(Body::from(big))
        .unwrap();
    let res = router().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn exactly_64k_body_is_not_413() {
    // 64 KiB is allowed; it then fails auth (503, DB down), not 413
    let big = vec![b'x'; 64 * 1024];
    let req = Request::builder()
        .method("POST")
        .uri("/events")
        .header("x-user", "alice")
        .body(Body::from(big))
        .unwrap();
    let res = router().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn grant_delete_with_db_down_is_503() {
    let req = Request::builder()
        .method("DELETE")
        .uri("/grants")
        .header("x-user", "alice")
        .body(Body::from(r#"{"user":"a","camera":"cam"}"#))
        .unwrap();
    let res = router().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
}
