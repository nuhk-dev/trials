// Talks to the real server with raw TCP requests written EXACTLY as a standard
// client library sends them: python-requests headers, keep-alive connection reuse,
// and JSON bodies as json.dumps writes them (spaces after ':' and ',').

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const PORT: u16 = 18098;

fn base() -> PathBuf {
    PathBuf::from("/tmp/retention_std")
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

fn server() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        let b = base();
        let _ = std::fs::remove_dir_all(&b);
        std::fs::create_dir_all(b.join("video")).unwrap();
        std::fs::create_dir_all(b.join("state")).unwrap();
        std::fs::write(b.join("clock"), now_ms().to_string()).unwrap();
        std::env::set_var("PORT", PORT.to_string());
        std::env::set_var("VIDEO_DIR", b.join("video"));
        std::env::set_var("STATE_DIR", b.join("state"));
        std::env::set_var("CLOCK_FILE", b.join("clock"));
        std::thread::spawn(|| {
            app::start().unwrap();
        });
        for _ in 0..200 {
            if TcpStream::connect(("127.0.0.1", PORT)).is_ok() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("server did not start in time");
    });
}

fn connect() -> TcpStream {
    let s = TcpStream::connect(("127.0.0.1", PORT)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s
}

/// One HTTP response: status, headers, body (body read fully via Content-Length).
fn read_response(s: &mut TcpStream) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let mut buf: Vec<u8> = Vec::new();
    loop {
        if let Some(pos) = find(&buf, b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..pos]).to_string();
            let mut headers = Vec::new();
            for line in head.split("\r\n").skip(1) {
                if let Some((k, v)) = line.split_once(':') {
                    headers.push((k.trim().to_lowercase(), v.trim().to_string()));
                }
            }
            let status: u16 = head
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse()
                .unwrap();
            let cl: usize = headers
                .iter()
                .find(|(k, _)| k == "content-length")
                .map(|(_, v)| v.parse().unwrap())
                .unwrap_or(0);
            let mut body = buf[pos + 4..].to_vec();
            while body.len() < cl {
                let mut b = [0u8; 4096];
                let n = s.read(&mut b).unwrap();
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&b[..n]);
            }
            body.truncate(cl);
            return (status, headers, body);
        }
        let mut b = [0u8; 4096];
        let n = s.read(&mut b).unwrap();
        if n == 0 {
            panic!("connection closed with no complete response");
        }
        buf.extend_from_slice(&b[..n]);
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Send one request as python-requests does over a keep-alive connection.
fn send(s: &mut TcpStream, method: &str, path: &str, body: Option<&str>) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: 127.0.0.1:{PORT}\r\n\
         User-Agent: python-requests/2.32.3\r\n\
         Accept-Encoding: gzip, deflate\r\n\
         Accept: */*\r\n\
         Connection: keep-alive\r\n"
    );
    if let Some(b) = body {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("\r\n");
    if let Some(b) = body {
        req.push_str(b);
    }
    s.write_all(req.as_bytes()).unwrap();
    s.flush().unwrap();
    read_response(s)
}

#[test]
fn standard_client_requests() {
    server();
    let mut s = connect();

    // json.dumps default format: spaces after ':' and ','
    let t = now_ms();
    let policy_body = format!(
        "{{\"reserve\": 1048576, \"cameras\": {{\"*\": {{\"min\": 0, \"max\": 3600}}}}}}"
    );
    let (code, headers, body) = send(&mut s, "PUT", "/policy", Some(&policy_body));
    assert_eq!(code, 200, "PUT /policy (json.dumps body)");
    assert_eq!(std::str::from_utf8(&body).unwrap(), "{}");
    assert!(
        headers.iter().any(|(k, v)| k == "content-type" && v == "application/json"),
        "json content type: {headers:?}"
    );

    // keep-alive: a second request on the SAME connection (what requests does).
    // /status is a cached snapshot (the spec: at most 3 s old), so give it a cycle.
    let (code, _, body) = send(&mut s, "GET", "/status", None);
    assert_eq!(code, 200, "GET /status on kept-alive connection");
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(
        v["free"].is_u64() && v["segments"].is_u64() && v["bytes"].is_u64() && v["held"].is_u64(),
        "status fields: {v}"
    );
    let mut state = v["state"].clone();
    for _ in 0..30 {
        if state == serde_json::json!("ok") {
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
        let (_, _, body) = send(&mut s, "GET", "/status", None);
        state = serde_json::from_slice::<serde_json::Value>(&body).unwrap()["state"].clone();
    }
    assert_eq!(state, serde_json::json!("ok"), "policy set -> ok within 3 s");

    // PUT /hold, dumps format, keep-alive
    let hold_body = format!(
        "{{\"id\": \"h-std\", \"camera\": \"cam-1\", \"from\": {}, \"to\": {}}}",
        t - 60_000,
        t + 60_000
    );
    let (code, _, _) = send(&mut s, "PUT", "/hold", Some(&hold_body));
    assert_eq!(code, 200, "PUT /hold (json.dumps body)");
    // exact duplicate is 200 again; changed content is 409
    let (code, _, _) = send(&mut s, "PUT", "/hold", Some(&hold_body));
    assert_eq!(code, 200, "duplicate hold");
    let changed = format!(
        "{{\"id\": \"h-std\", \"camera\": \"cam-1\", \"from\": {}, \"to\": {}}}",
        t - 60_000,
        t + 60_001
    );
    let (code, _, _) = send(&mut s, "PUT", "/hold", Some(&changed));
    assert_eq!(code, 409, "same id, different content");

    // GET /holds: sorted, exact fields
    let (code, _, body) = send(&mut s, "GET", "/holds", None);
    assert_eq!(code, 200);
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        v["holds"],
        serde_json::json!([{"id": "h-std", "camera": "cam-1", "from": t - 60_000, "to": t + 60_000}]),
        "holds list"
    );

    // DELETE, then 404; bad method 405; unknown path 404; malformed 400
    let (code, _, _) = send(&mut s, "DELETE", "/hold/h-std", None);
    assert_eq!(code, 200, "DELETE /hold/h-std");
    let (code, _, _) = send(&mut s, "DELETE", "/hold/h-std", None);
    assert_eq!(code, 404, "DELETE twice");
    let (code, _, _) = send(&mut s, "POST", "/policy", Some("{}"));
    assert_eq!(code, 405, "POST is not a method here");
    let (code, _, _) = send(&mut s, "GET", "/nope", None);
    assert_eq!(code, 404, "unknown path");
    let (code, _, _) = send(&mut s, "PUT", "/policy", Some("{\"reserve\": 1,\"cameras\": {\"*\": {\"min\": 0, \"max\": 1}}"));
    assert_eq!(code, 400, "malformed JSON");

    // urllib-style: lowercase header names, no keep-alive (Connection: close)
    let mut u = connect();
    let b = "{\"reserve\": 0, \"cameras\": {\"*\": {\"min\": 0, \"max\": 10}}}";
    let req = format!(
        "PUT /policy HTTP/1.1\r\nhost: 127.0.0.1:{PORT}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{b}",
        b.len()
    );
    u.write_all(req.as_bytes()).unwrap();
    u.flush().unwrap();
    let (code, _, _) = read_response(&mut u);
    assert_eq!(code, 200, "urllib-style PUT /policy");
}
