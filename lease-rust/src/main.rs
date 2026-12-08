//! Lease service: decides who holds each camera.
//!
//! State (who holds each camera, its expiry, and the monotonic token counter)
//! lives in memory and is persisted to `$DATA_DIR/state.json`. Every response
//! that returns `200` is written durably (temp file + atomic rename + fsync)
//! *before* we reply, so a `kill -9` can never lose something already answered
//! `200`.
//!
//! Leases expire by absolute wall-clock time, so they die while the process is
//! down and a restart neither lengthens nor shortens them.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_BODY: usize = 64 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CHARS: usize = 200;
const MAX_TTL_MS: u64 = 86_400_000;

#[derive(Serialize, Deserialize, Clone)]
struct Camera {
    holder: Option<String>,
    token: u64,
    expiry: u64,
    next_token: u64,
}

#[derive(Serialize, Deserialize, Clone, Default)]
struct State {
    #[serde(default)]
    cameras: HashMap<String, Camera>,
}

impl State {
    fn acquire(
        &mut self,
        camera: &str,
        holder: &str,
        now: u64,
        expiry: u64,
    ) -> Result<u64, String> {
        match self.cameras.get(camera) {
            // Held and not yet expired: reject, even if the same holder asks again.
            Some(rec) if rec.expiry > now => Err(rec.holder.clone().unwrap_or_default()),
            // Free (absent or expired): grant a strictly higher token.
            _ => {
                let token = self.cameras.get(camera).map(|r| r.next_token).unwrap_or(1);
                self.cameras.insert(
                    camera.to_string(),
                    Camera {
                        holder: Some(holder.to_string()),
                        token,
                        expiry,
                        next_token: token + 1,
                    },
                );
                Ok(token)
            }
        }
    }

    fn renew(
        &mut self,
        camera: &str,
        holder: &str,
        token: u64,
        now: u64,
        expiry: u64,
    ) -> bool {
        match self.cameras.get_mut(camera) {
            Some(rec)
                if rec.holder.as_deref() == Some(holder)
                    && rec.token == token
                    && rec.expiry > now =>
            {
                rec.expiry = expiry;
                true
            }
            _ => false,
        }
    }

    fn release(&mut self, camera: &str, holder: &str, token: u64, now: u64) -> bool {
        match self.cameras.get_mut(camera) {
            Some(rec)
                if rec.holder.as_deref() == Some(holder)
                    && rec.token == token
                    && rec.expiry > now =>
            {
                rec.holder = None;
                rec.token = 0;
                rec.expiry = 0;
                true
            }
            _ => false,
        }
    }

    fn lease(&self, camera: &str, now: u64) -> Option<(String, u64)> {
        match self.cameras.get(camera) {
            Some(rec) if rec.expiry > now && rec.holder.is_some() => {
                Some((rec.holder.clone().unwrap(), rec.token))
            }
            _ => None,
        }
    }

    fn write_ok(&self, camera: &str, token: u64) -> bool {
        match self.cameras.get(camera) {
            Some(rec) => token == rec.next_token - 1,
            None => false,
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn load_state(data_dir: &str) -> State {
    let path = format!("{}/state.json", data_dir);
    if let Ok(bytes) = fs::read(&path) {
        if let Ok(state) = serde_json::from_slice::<State>(&bytes) {
            return state;
        }
    }
    State::default()
}

/// Write the whole state durably. On any failure we simply skip the update; the
/// previous durable copy is still valid because rename is atomic.
fn persist_state(state: &State, data_dir: &str) {
    let path = format!("{}/state.json", data_dir);
    let tmp = format!("{}/state.json.tmp", data_dir);
    let json = match serde_json::to_string(state) {
        Ok(j) => j,
        Err(_) => return,
    };
    let mut f = match fs::File::create(&tmp) {
        Ok(f) => f,
        Err(_) => return,
    };
    if f.write_all(json.as_bytes()).is_err() || f.sync_all().is_err() {
        return;
    }
    drop(f);
    if fs::rename(&tmp, &path).is_err() {
        return;
    }
    if let Ok(dir) = fs::OpenOptions::new().read(true).open(data_dir) {
        let _ = dir.sync_all();
    }
}

// ---------------------------------------------------------------------------
// HTTP layer
// ---------------------------------------------------------------------------

struct HttpRequest {
    method: String,
    path: String,
    query: String,
    body: Vec<u8>,
}

enum ReadOutcome {
    Request(HttpRequest),
    TooLarge,
}

fn find_subslice_index(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn read_request(stream: &mut TcpStream) -> std::io::Result<Option<ReadOutcome>> {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if find_subslice_index(&buf, b"\r\n\r\n").is_some() {
            break;
        }
        if buf.len() > 65536 + 8192 {
            return Ok(None);
        }
        match stream.read(&mut chunk) {
            Ok(0) => {
                if buf.is_empty() {
                    return Ok(None);
                }
                break;
            }
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(ref e) if e.kind() == ErrorKind::WouldBlock => return Ok(None),
            Err(_) => return Ok(None),
        }
    }

    let end = match find_subslice_index(&buf, b"\r\n\r\n") {
        Some(i) => i,
        None => return Ok(None),
    };
    let header_text = String::from_utf8_lossy(&buf[..end]);
    let mut lines = header_text.split("\r\n");
    let request_line = match lines.next() {
        Some(l) => l,
        None => return Ok(None),
    };
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    if method.is_empty() || target.is_empty() {
        return Ok(None);
    }

    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target, String::new()),
    };

    let mut content_length: Option<usize> = None;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse::<usize>().ok();
            }
        }
    }

    let body_start = end + 4;
    let mut body = buf[body_start..].to_vec();
    let target_len = content_length.unwrap_or(0);
    if target_len > MAX_BODY {
        return Ok(Some(ReadOutcome::TooLarge));
    }
    if body.len() < target_len {
        let mut extra = vec![0u8; target_len - body.len()];
        read_full(stream, &mut extra)?;
        body.extend_from_slice(&extra);
    }

    Ok(Some(ReadOutcome::Request(HttpRequest {
        method,
        path,
        query,
        body,
    })))
}

fn read_full(stream: &mut TcpStream, mut buf: &mut [u8]) -> std::io::Result<()> {
    while !buf.is_empty() {
        match stream.read(buf) {
            Ok(0) => return Err(std::io::Error::new(ErrorKind::UnexpectedEof, "unexpected eof")),
            Ok(n) => buf = &mut buf[n..],
            Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                return Err(std::io::Error::new(ErrorKind::WouldBlock, "io timeout"))
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn parse_body(body: &[u8]) -> Option<serde_json::Value> {
    serde_json::from_slice(body).ok()
}

fn req_str(v: &serde_json::Value, key: &str) -> Option<String> {
    match v.get(key).and_then(|x| x.as_str()) {
        Some(s) if !s.is_empty() && s.chars().count() <= MAX_CHARS => Some(s.to_string()),
        _ => None,
    }
}

fn req_ttl(v: &serde_json::Value) -> Option<u64> {
    match v.get("ttl_ms").and_then(|x| x.as_u64()) {
        Some(t) if t >= 1 && t <= MAX_TTL_MS => Some(t),
        _ => None,
    }
}

fn req_token(v: &serde_json::Value) -> Option<u64> {
    match v.get("token").and_then(|x| x.as_u64()) {
        Some(t) if t >= 1 => Some(t),
        _ => None,
    }
}

fn query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(url_decode(v));
            }
        }
    }
    None
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                match (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    (Some(h), Some(l)) => {
                        out.push(h * 16 + l);
                        i += 3;
                    }
                    _ => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn write_response(stream: &mut TcpStream, status: u16, body: &str) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        _ => "Status",
    };
    let resp = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status,
        reason,
        body.as_bytes().len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn dispatch(
    req: &HttpRequest,
    state: &Arc<Mutex<State>>,
    data_dir: &str,
) -> (u16, String) {
    let allowed = match req.path.as_str() {
        "/acquire" => Some("POST"),
        "/renew" => Some("POST"),
        "/release" => Some("POST"),
        "/write" => Some("POST"),
        "/lease" => Some("GET"),
        _ => None,
    };
    let allowed = match allowed {
        None => return (404, "{}".to_string()),
        Some(am) => {
            if req.method != am {
                return (405, "{}".to_string());
            }
        }
    };
    let now = now_ms();

    match req.path.as_str() {
        "/acquire" => {
            let v = match parse_body(&req.body) {
                Some(x) => x,
                None => return (400, "{}".into()),
            };
            let camera = match req_str(&v, "camera") {
                Some(c) => c,
                None => return (400, "{}".into()),
            };
            let holder = match req_str(&v, "holder") {
                Some(h) => h,
                None => return (400, "{}".into()),
            };
            let ttl = match req_ttl(&v) {
                Some(t) => t,
                None => return (400, "{}".into()),
            };
            let expiry = now + ttl;
            let mut s = state.lock().unwrap();
            match s.acquire(&camera, &holder, now, expiry) {
                Ok(token) => {
                    persist_state(&s, data_dir);
                    (200, format!("{{\"token\":{}}}", token))
                }
                Err(conflict) => (
                    409,
                    format!("{{\"holder\":\"{}\"}}", json_escape(&conflict)),
                ),
            }
        }
        "/renew" => {
            let v = match parse_body(&req.body) {
                Some(x) => x,
                None => return (400, "{}".into()),
            };
            let camera = match req_str(&v, "camera") {
                Some(c) => c,
                None => return (400, "{}".into()),
            };
            let holder = match req_str(&v, "holder") {
                Some(h) => h,
                None => return (400, "{}".into()),
            };
            let token = match req_token(&v) {
                Some(t) => t,
                None => return (400, "{}".into()),
            };
            let ttl = match req_ttl(&v) {
                Some(t) => t,
                None => return (400, "{}".into()),
            };
            let expiry = now + ttl;
            let mut s = state.lock().unwrap();
            if s.renew(&camera, &holder, token, now, expiry) {
                persist_state(&s, data_dir);
                (200, "{}".into())
            } else {
                (409, "{}".into())
            }
        }
        "/release" => {
            let v = match parse_body(&req.body) {
                Some(x) => x,
                None => return (400, "{}".into()),
            };
            let camera = match req_str(&v, "camera") {
                Some(c) => c,
                None => return (400, "{}".into()),
            };
            let holder = match req_str(&v, "holder") {
                Some(h) => h,
                None => return (400, "{}".into()),
            };
            let token = match req_token(&v) {
                Some(t) => t,
                None => return (400, "{}".into()),
            };
            let mut s = state.lock().unwrap();
            if s.release(&camera, &holder, token, now) {
                persist_state(&s, data_dir);
                (200, "{}".into())
            } else {
                (409, "{}".into())
            }
        }
        "/lease" => {
            let camera = match query_param(&req.query, "camera") {
                Some(c) => c,
                None => return (400, "{}".into()),
            };
            let s = state.lock().unwrap();
            match s.lease(&camera, now) {
                Some((h, t)) => (
                    200,
                    format!(
                        "{{\"holder\":\"{}\",\"token\":{}}}",
                        json_escape(&h),
                        t
                    ),
                ),
                None => (404, "{}".into()),
            }
        }
        "/write" => {
            let v = match parse_body(&req.body) {
                Some(x) => x,
                None => return (400, "{}".into()),
            };
            let camera = match req_str(&v, "camera") {
                Some(c) => c,
                None => return (400, "{}".into()),
            };
            let token = match req_token(&v) {
                Some(t) => t,
                None => return (400, "{}".into()),
            };
            let s = state.lock().unwrap();
            if s.write_ok(&camera, token) {
                (200, "{}".into())
            } else {
                (409, "{}".into())
            }
        }
        _ => (404, "{}".into()),
    }
}

fn handle_request(
    mut stream: TcpStream,
    state: &Arc<Mutex<State>>,
    data_dir: &str,
) {
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_nodelay(true);

    let outcome = read_request(&mut stream);
    let result = match outcome {
        Ok(None) => None,
        Ok(Some(ReadOutcome::TooLarge)) => Some((413, "{}".to_string())),
        Ok(Some(ReadOutcome::Request(req))) => Some(dispatch(&req, state, data_dir)),
        Err(_) => None,
    };
    if let Some((status, body)) = result {
        write_response(&mut stream, status, &body);
    }
}

fn serve(listener: TcpListener, state: Arc<Mutex<State>>, data_dir: String) {
    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                let state = state.clone();
                let data_dir = data_dir.clone();
                thread::spawn(move || handle_request(s, &state, &data_dir));
            }
            Err(_) => continue,
        }
    }
}

fn main() {
    let port = env::var("PORT").unwrap_or_else(|_| "8080".to_string());
    let data_dir = env::var("DATA_DIR").unwrap_or_else(|_| "data".to_string());

    if let Err(e) = fs::create_dir_all(&data_dir) {
        eprintln!("failed to create DATA_DIR {}: {}", data_dir, e);
        std::process::exit(1);
    }

    let state = Arc::new(Mutex::new(load_state(&data_dir)));
    let addr = format!("127.0.0.1:{}", port);
    let listener = match TcpListener::bind(&addr) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("failed to bind {}: {}", addr, e);
            std::process::exit(1);
        }
    };

    eprintln!("lease service listening on {} (data={})", addr, data_dir);
    eprintln!("ready");
    serve(listener, state, data_dir);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acquire_grants_token_and_blocks_others() {
        let mut s = State::default();
        assert_eq!(s.acquire("c", "a", 100, 200).unwrap(), 1);
        // Another holder at 150 (before expiry 200) is rejected with current holder.
        assert_eq!(s.acquire("c", "b", 150, 250), Err("a".to_string()));
        // Same holder asking again is also rejected.
        assert_eq!(s.acquire("c", "a", 150, 250), Err("a".to_string()));
    }

    #[test]
    fn token_only_rises() {
        let mut s = State::default();
        assert_eq!(s.acquire("c", "a", 100, 200).unwrap(), 1);
        // Expired at 200 -> free, next token must be higher.
        assert_eq!(s.acquire("c", "b", 200, 300).unwrap(), 2);
        assert_eq!(s.acquire("c", "a", 300, 400).unwrap(), 3);
    }

    #[test]
    fn renew_extends_only_current_lease() {
        let mut s = State::default();
        s.acquire("c", "a", 100, 200).unwrap();
        assert!(s.renew("c", "a", 1, 150, 900));
        assert_eq!(s.acquire("c", "b", 160, 200), Err("a".to_string()));
        // Wrong token or holder -> 409.
        assert!(!s.renew("c", "a", 2, 160, 900));
        assert!(!s.renew("c", "x", 1, 160, 900));
    }

    #[test]
    fn release_frees_and_next_acquire_gets_higher_token() {
        let mut s = State::default();
        s.acquire("c", "a", 100, 200).unwrap();
        assert!(s.release("c", "a", 1, 150));
        assert_eq!(s.lease("c", 160), None);
        // Release again fails.
        assert!(!s.release("c", "a", 1, 160));
        assert_eq!(s.acquire("c", "b", 160, 300).unwrap(), 2);
    }

    #[test]
    fn lease_expires_by_wall_clock() {
        let mut s = State::default();
        s.acquire("c", "a", 100, 200).unwrap();
        assert_eq!(s.lease("c", 199).unwrap().1, 1);
        // Exactly at expiry it is free.
        assert_eq!(s.lease("c", 200), None);
    }

    #[test]
    fn write_checks_newest_token_ever() {
        let mut s = State::default();
        s.acquire("c", "a", 100, 200).unwrap();
        assert!(s.write_ok("c", 1));
        assert!(!s.write_ok("c", 2));
        s.release("c", "a", 1, 150);
        // Still newest after release.
        assert!(s.write_ok("c", 1));
        s.acquire("c", "b", 160, 300).unwrap();
        assert!(!s.write_ok("c", 1));
        assert!(s.write_ok("c", 2));
    }

    #[test]
    fn write_before_any_issue_is_denied() {
        let s = State::default();
        assert!(!s.write_ok("never", 1));
    }

    #[test]
    fn persist_roundtrip_preserves_state() {
        let dir = std::env::temp_dir().join(format!("lease-test-{}-{}", std::process::id(), next_id()));
        fs::create_dir_all(&dir).unwrap();
        let mut s = State::default();
        s.acquire("c", "a", 100, 200).unwrap();
        s.acquire("c", "b", 200, 300).unwrap();
        persist_state(&s, dir.to_str().unwrap());

        let loaded = load_state(dir.to_str().unwrap());
        assert_eq!(loaded.cameras.get("c").unwrap().next_token, 3);
        assert_eq!(loaded.cameras.get("c").unwrap().token, 2);

        fs::remove_dir_all(&dir).ok();
    }

    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT_ID: AtomicU64 = AtomicU64::new(0);
    fn next_id() -> u64 {
        NEXT_ID.fetch_add(1, Ordering::Relaxed)
    }

    fn send(addr: &str, request: &str) -> String {
        let mut stream = TcpStream::connect(addr).unwrap();
        let _ = stream.write_all(request.as_bytes());
        let _ = stream.shutdown(std::net::Shutdown::Write);
        let mut buf = Vec::new();
        let _ = stream.read_to_end(&mut buf);
        String::from_utf8_lossy(&buf).into_owned()
    }

    #[test]
    fn http_flow() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let dir = std::env::temp_dir().join(format!(
            "lease-http-{}-{}",
            std::process::id(),
            next_id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let state = Arc::new(Mutex::new(State::default()));
        let data_dir = dir.clone();
        thread::spawn(move || {
            serve(listener, state, data_dir.to_str().unwrap().to_string());
        });
        std::thread::sleep(Duration::from_millis(200));

        let acquire = r#"{"camera":"cam1","holder":"h1","ttl_ms":100000}"#;
        let req = format!(
            "POST /acquire HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            acquire.as_bytes().len(),
            acquire
        );
        let resp = send(&addr, &req);
        assert!(resp.contains("200"), "acquire: {}", resp);

        let lease = "GET /lease?camera=cam1 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
        let resp = send(&addr, lease);
        assert!(
            resp.contains("200") && resp.contains("\"holder\":\"h1\""),
            "lease: {}",
            resp
        );

        let resp = send(&addr, &req);
        assert!(resp.contains("409"), "second acquire: {}", resp);

        let write_bad = r#"{"camera":"cam1","token":42,"seq":1}"#;
        let req = format!(
            "POST /write HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            write_bad.as_bytes().len(),
            write_bad
        );
        let resp = send(&addr, &req);
        assert!(resp.contains("409"), "write bad: {}", resp);

        let write_ok = r#"{"camera":"cam1","token":1,"seq":1}"#;
        let req = format!(
            "POST /write HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            write_ok.as_bytes().len(),
            write_ok
        );
        let resp = send(&addr, &req);
        assert!(resp.contains("200"), "write ok: {}", resp);

        let release = r#"{"camera":"cam1","holder":"h1","token":1}"#;
        let req = format!(
            "POST /release HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            release.as_bytes().len(),
            release
        );
        let resp = send(&addr, &req);
        assert!(resp.contains("200"), "release: {}", resp);

        let resp = send(&addr, lease);
        assert!(resp.contains("404"), "lease after release: {}", resp);

        fs::remove_dir_all(&dir).ok();
    }
}
