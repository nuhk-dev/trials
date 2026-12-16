//! Requests exactly as a standard client library sends them: JSON bodies as
//! Python `json.dumps` writes them (spaces after ':' and ','), the headers a
//! normal HTTP client puts on the wire. With the DB unreachable these must
//! not be rejected as bad bodies, oversized, or unsupported content types:
//! the only legal answer is 503.

use app::{build_router, make_pool, validate};
use axum::http::{Request, StatusCode};
use tower::ServiceExt;

const DOWN_DB: &str = "postgres://u:p@127.0.0.1:1/nodb";

fn router() -> axum::Router {
    build_router(make_pool(DOWN_DB), "boss".to_string())
}

/// A POST as python-requests would send it: json.dumps default form (spaces
/// after ':' and ','), Content-Type, Accept, User-Agent, Connection.
fn client_post(path: &str, user: &str, json_dumps_body: &str) -> Request<axum::body::Body> {
    Request::builder()
        .method("POST")
        .uri(path)
        .header("host", "127.0.0.1:8080")
        .header("user-agent", "python-requests/2.32.3")
        .header("accept-encoding", "gzip, deflate")
        .header("accept", "*/*")
        .header("connection", "keep-alive")
        .header("content-type", "application/json")
        .header("x-user", user)
        .body(axum::body::Body::from(json_dumps_body.to_string()))
        .unwrap()
}

/// json.dumps({"camera": "cam-1", "at": 1000, "kind": "person", "labels": ["a", "b"]})
const DUMPS_CREATE: &str =
    r#"{"camera": "cam-1", "at": 1000, "kind": "person", "labels": ["a", "b"]}"#;

#[tokio::test]
async fn json_dumps_body_is_accepted_by_the_parser() {
    // parse_json accepts the spaced form, and the compact separators form,
    // and both mean the same event.
    let a: app::CreateEventReq =
        serde_json::from_str(DUMPS_CREATE).expect("json.dumps form must parse");
    assert_eq!(a.camera, "cam-1");
    assert_eq!(a.at, 1000);
    assert_eq!(a.labels, vec!["a".to_string(), "b".to_string()]);

    // json.dumps(obj, separators=(",", ":"))
    let b: app::CreateEventReq = serde_json::from_str(
        r#"{"camera":"cam-1","at":1000,"kind":"person","labels":["a","b"]}"#,
    )
    .expect("compact form must parse");
    assert_eq!(a.camera, b.camera);
    assert_eq!(a.labels, b.labels);

    // json.dumps default ensure_ascii=True escapes non-ASCII as \uXXXX
    let c: app::CreateEventReq = serde_json::from_str(
        r#"{"camera": "cam-1", "at": 0, "kind": "motion", "labels": ["café", "ü"]}"#,
    )
    .expect("escaped unicode must parse");
    assert_eq!(c.labels, vec!["café".to_string(), "ü".to_string()]);
    assert!(validate::valid_labels(&c.labels));
}

#[tokio::test]
async fn standard_headers_do_not_break_any_route() {
    // With the DB down, a well-formed standard-client request must reach the
    // DB layer: 503, never 400/413/415/401.
    let cases: Vec<(&str, &str, Option<&str>)> = vec![
        ("/events", "POST", Some(DUMPS_CREATE)),
        ("/events/some-id", "PATCH", Some(r#"{"note": "hello, world"}"#)),
        ("/users/x", "PUT", Some(r#"{"role": "member"}"#)),
        ("/grants", "PUT", Some(r#"{"user": "m", "camera": "cam-1", "level": "view"}"#)),
        ("/grants", "DELETE", Some(r#"{"user": "m", "camera": "cam-1"}"#)),
    ];
    for (path, method, body) in cases {
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header("user-agent", "python-requests/2.32.3")
            .header("accept", "*/*")
            .header("connection", "keep-alive")
            .header("content-type", "application/json")
            .header("x-user", "boss")
            .body(axum::body::Body::from(body.unwrap_or("")))
            .unwrap();
        let res = router().oneshot(req).await.unwrap();
        assert_eq!(
            res.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "{method} {path} with standard client headers"
        );
    }
}

#[tokio::test]
async fn standard_get_query_is_accepted() {
    let req = Request::builder()
        .method("GET")
        .uri("/events?camera=b&limit=500")
        .header("user-agent", "python-requests/2.32.3")
        .header("accept-encoding", "gzip, deflate")
        .header("accept", "*/*")
        .header("connection", "keep-alive")
        .header("x-user", "m")
        .body(axum::body::Body::empty())
        .unwrap();
    let res = router().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn spaced_json_over_64k_is_413_not_400() {
    // The client sends spaces; the limit counts bytes of the whole body.
    let mut body = String::from(r#"{"note": ""#);
    while body.len() < 64 * 1024 + 1 {
        body.push_str("aaaaaaaaaa, aaaaaaaaaa, aaaaaaaaaa, aaaaaaaaaa, ");
    }
    body.push_str(r#""}"#);
    let res = router()
        .oneshot(client_post("/events", "boss", &body))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);
}
