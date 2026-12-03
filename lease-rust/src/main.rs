use std::collections::HashMap;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{json, Map, Value};

const MAX_BODY: usize = 64 * 1024;
const MAX_HEADER: usize = 64 * 1024;
const MAX_TTL: u64 = 86_400_000;
const LOG_NAME: &str = "leases.log";
const TMP_NAME: &str = "leases.log.tmp";

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

struct Lease {
    holder: String,
    expiry: u64, // absolute wall-clock ms since the Unix epoch
}

#[derive(Default)]
struct Cam {
    max_token: u64, // newest token ever issued; the current lease (if any) has this token
    lease: Option<Lease>,
}

struct Inner {
    cams: HashMap<String, Cam>,
    pending: Vec<u8>, // log bytes not yet handed to the writer
    appended: u64,    // number of records appended so far
}

struct Store {
    inner: Mutex<Inner>,
    work: Condvar, // paired with `inner`: wakes the writer
    durable: Mutex<u64>, // number of records known to be on disk
    done: Condvar,       // paired with `durable`
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn now_ms() -> u64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_millis() as u64,
        Err(_) => 0,
    }
}

fn record(name: &str, cam: &Cam) -> String {
    let (h, e) = match &cam.lease {
        Some(l) => (Value::String(l.holder.clone()), l.expiry),
        None => (Value::Null, 0u64),
    };
    let mut s = json!({"c": name, "m": cam.max_token, "h": h, "e": e}).to_string();
    s.push('\n');
    s
}

fn apply_line(cams: &mut HashMap<String, Cam>, line: &[u8]) {
    let v: Value = match serde_json::from_slice(line) {
        Ok(v) => v,
        Err(_) => return,
    };
    let c = match v.get("c").and_then(|x| x.as_str()) {
        Some(c) => c.to_string(),
        None => return,
    };
    let m = match v.get("m").and_then(|x| x.as_u64()) {
        Some(m) => m,
        None => return,
    };
    let e = v.get("e").and_then(|x| x.as_u64()).unwrap_or(0);
    let lease = v.get("h").and_then(|x| x.as_str()).map(|h| Lease {
        holder: h.to_string(),
        expiry: e,
    });
    let entry = cams.entry(c).or_default();
    if m >= entry.max_token {
        entry.max_token = m;
        entry.lease = lease;
    }
}

/// Reads the log, drops any torn tail, rewrites it as a compact snapshot
/// (atomically, via rename) and returns the state plus the file opened for append.
fn load(dir: &Path) -> io::Result<(HashMap<String, Cam>, File)> {
    fs::create_dir_all(dir)?;
    let log = dir.join(LOG_NAME);
    let tmp = dir.join(TMP_NAME);
    let mut cams: HashMap<String, Cam> = HashMap::new();
    match fs::read(&log) {
        Ok(bytes) => {
            let mut segs: Vec<&[u8]> = bytes.split(|&b| b == b'\n').collect();
            // The last segment is either empty or an incomplete (never acknowledged) record.
            segs.pop();
            for seg in segs {
                if !seg.is_empty() {
                    apply_line(&mut cams, seg);
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    {
        let mut out = String::new();
        for (k, c) in &cams {
            out.push_str(&record(k, c));
        }
        let mut f = File::create(&tmp)?;
        f.write_all(out.as_bytes())?;
        f.sync_all()?;
    }
    fs::rename(&tmp, &log)?;
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    let file = OpenOptions::new().append(true).open(&log)?;
    Ok((cams, file))
}

fn writer_loop(store: Arc<Store>, mut file: File) {
    loop {
        let (buf, seq) = {
            let mut g = lock(&store.inner);
            while g.pending.is_empty() {
                g = store.work.wait(g).unwrap_or_else(|e| e.into_inner());
            }
            (std::mem::take(&mut g.pending), g.appended)
        };
        // Group commit: everything appended so far goes out with one fsync.
        if let Err(e) = file.write_all(&buf).and_then(|_| file.sync_data()) {
            eprintln!("fatal: cannot write log: {}", e);
            std::process::abort();
        }
        let mut d = lock(&store.durable);
        *d = seq;
        store.done.notify_all();
    }
}

type Reply = (u16, Value);

impl Store {
    fn wait(&self, seq: u64) {
        let mut d = lock(&self.durable);
        while *d < seq {
            d = self.done.wait(d).unwrap_or_else(|e| e.into_inner());
        }
    }

    /// Runs `f` under the state lock. If it returns a log line, the line is
    /// appended. Before answering, waits until every record appended so far
    /// (including any the answer may depend on) is on disk.
    fn op<F>(&self, f: F) -> Reply
    where
        F: FnOnce(&mut HashMap<String, Cam>, u64) -> (Option<String>, u16, Value),
    {
        let now = now_ms();
        let (seq, status, body) = {
            let mut g = lock(&self.inner);
            let inner: &mut Inner = &mut g;
            let (line, status, body) = f(&mut inner.cams, now);
            if let Some(l) = line {
                inner.pending.extend_from_slice(l.as_bytes());
                inner.appended += 1;
                self.work.notify_one();
            }
            (inner.appended, status, body)
        };
        self.wait(seq);
        (status, body)
    }

    fn acquire(&self, camera: String, holder: String, ttl: u64) -> Reply {
        self.op(move |cams, now| {
            let cam = cams.entry(camera.clone()).or_default();
            if let Some(l) = &cam.lease {
                if l.expiry > now {
                    return (None, 409, json!({"holder": l.holder.clone()}));
                }
            }
            cam.max_token += 1;
            let token = cam.max_token;
            cam.lease = Some(Lease {
                holder,
                expiry: now.saturating_add(ttl),
            });
            let line = record(&camera, cam);
            (Some(line), 200, json!({"token": token}))
        })
    }

    fn renew(&self, camera: String, holder: String, token: u64, ttl: u64) -> Reply {
        self.op(move |cams, now| {
            let cam = match cams.get_mut(&camera) {
                Some(c) => c,
                None => return (None, 409, json!({"error": "not the current lease"})),
            };
            let ok = cam.max_token == token
                && matches!(&cam.lease, Some(l) if l.holder == holder && l.expiry > now);
            if !ok {
                return (None, 409, json!({"error": "not the current lease"}));
            }
            if let Some(l) = cam.lease.as_mut() {
                l.expiry = now.saturating_add(ttl);
            }
            let line = record(&camera, cam);
            (Some(line), 200, json!({"token": token}))
        })
    }

    fn release(&self, camera: String, holder: String, token: u64) -> Reply {
        self.op(move |cams, now| {
            let cam = match cams.get_mut(&camera) {
                Some(c) => c,
                None => return (None, 409, json!({"error": "not the current lease"})),
            };
            let ok = cam.max_token == token
                && matches!(&cam.lease, Some(l) if l.holder == holder && l.expiry > now);
            if !ok {
                return (None, 409, json!({"error": "not the current lease"}));
            }
            cam.lease = None;
            let line = record(&camera, cam);
            (Some(line), 200, json!({}))
        })
    }

    fn get(&self, camera: String) -> Reply {
        self.op(move |cams, now| match cams.get(&camera) {
            Some(c) => match &c.lease {
                Some(l) if l.expiry > now => (
                    None,
                    200,
                    json!({"holder": l.holder.clone(), "token": c.max_token}),
                ),
                _ => (None, 404, json!({"error": "not held"})),
            },
            None => (None, 404, json!({"error": "not held"})),
        })
    }

    fn write_check(&self, camera: String, token: u64) -> Reply {
        self.op(move |cams, _now| match cams.get(&camera) {
            Some(c) if c.max_token == token => (None, 200, json!({})),
            _ => (None, 409, json!({"error": "stale token"})),
        })
    }
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

struct Request {
    method: String,
    target: String,
    body: Vec<u8>,
    keep_alive: bool,
}

enum ReqErr {
    Close,
    Status(u16),
}

fn reason(code: u16) -> &'static str {
    match code {
        100 => "Continue",
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        _ => "Unknown",
    }
}

fn read_line_limited(
    r: &mut BufReader<TcpStream>,
    buf: &mut Vec<u8>,
    limit: usize,
    too_long: u16,
) -> Result<usize, ReqErr> {
    buf.clear();
    let n = r
        .by_ref()
        .take(limit as u64 + 1)
        .read_until(b'\n', buf)
        .map_err(|_| ReqErr::Close)?;
    if n > limit {
        return Err(ReqErr::Status(too_long));
    }
    Ok(n)
}

fn trim_crlf(b: &[u8]) -> &[u8] {
    let mut end = b.len();
    while end > 0 && (b[end - 1] == b'\n' || b[end - 1] == b'\r') {
        end -= 1;
    }
    &b[..end]
}

fn read_request(
    r: &mut BufReader<TcpStream>,
    w: &mut TcpStream,
) -> Result<Option<Request>, ReqErr> {
    let mut line = Vec::new();
    // Request line (tolerate a few stray empty lines between requests).
    let mut blanks = 0;
    loop {
        let n = read_line_limited(r, &mut line, MAX_HEADER, 400)?;
        if n == 0 {
            return Ok(None);
        }
        if trim_crlf(&line).is_empty() {
            blanks += 1;
            if blanks > 8 {
                return Err(ReqErr::Status(400));
            }
            continue;
        }
        break;
    }
    let req_line = String::from_utf8_lossy(trim_crlf(&line)).into_owned();
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() != 3 || !parts[2].starts_with("HTTP/1.") {
        return Err(ReqErr::Status(400));
    }
    let method = parts[0].to_string();
    let target = parts[1].to_string();
    let mut keep_alive = parts[2] == "HTTP/1.1";

    let mut total = 0usize;
    let mut content_length: Option<u64> = None;
    let mut chunked = false;
    let mut expect_continue = false;
    loop {
        let n = read_line_limited(r, &mut line, MAX_HEADER, 431)?;
        if n == 0 {
            return Err(ReqErr::Close);
        }
        total += n;
        if total > MAX_HEADER {
            return Err(ReqErr::Status(431));
        }
        let l = trim_crlf(&line);
        if l.is_empty() {
            break;
        }
        let s = String::from_utf8_lossy(l);
        let (name, value) = match s.split_once(':') {
            Some((n, v)) => (n.trim().to_ascii_lowercase(), v.trim().to_string()),
            None => return Err(ReqErr::Status(400)),
        };
        let lv = value.to_ascii_lowercase();
        match name.as_str() {
            "content-length" => {
                if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(ReqErr::Status(400));
                }
                content_length = Some(value.parse::<u64>().unwrap_or(u64::MAX));
            }
            "transfer-encoding" => {
                if lv.contains("chunked") {
                    chunked = true;
                }
            }
            "connection" => {
                if lv.contains("close") {
                    keep_alive = false;
                }
            }
            "expect" => {
                if lv == "100-continue" {
                    expect_continue = true;
                }
            }
            _ => {}
        }
    }

    let mut body = Vec::new();
    if chunked {
        if expect_continue {
            w.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                .map_err(|_| ReqErr::Close)?;
        }
        loop {
            let n = read_line_limited(r, &mut line, 4096, 400)?;
            if n == 0 {
                return Err(ReqErr::Close);
            }
            let l = String::from_utf8_lossy(trim_crlf(&line)).into_owned();
            let size_str = l.split(';').next().unwrap_or("").trim();
            if size_str.is_empty() || !size_str.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(ReqErr::Status(400));
            }
            let size = match u64::from_str_radix(size_str, 16) {
                Ok(s) => s,
                Err(_) => return Err(ReqErr::Status(413)),
            };
            if size == 0 {
                // Trailers until an empty line.
                let mut t = 0usize;
                loop {
                    let n = read_line_limited(r, &mut line, MAX_HEADER, 431)?;
                    if n == 0 {
                        return Err(ReqErr::Close);
                    }
                    t += n;
                    if t > MAX_HEADER {
                        return Err(ReqErr::Status(431));
                    }
                    if trim_crlf(&line).is_empty() {
                        break;
                    }
                }
                break;
            }
            if (body.len() as u64).saturating_add(size) > MAX_BODY as u64 {
                return Err(ReqErr::Status(413));
            }
            let start = body.len();
            body.resize(start + size as usize, 0);
            r.read_exact(&mut body[start..]).map_err(|_| ReqErr::Close)?;
            let n = read_line_limited(r, &mut line, 2, 400)?;
            if n == 0 || !trim_crlf(&line).is_empty() {
                return Err(ReqErr::Status(400));
            }
        }
    } else if let Some(cl) = content_length {
        if cl > MAX_BODY as u64 {
            return Err(ReqErr::Status(413));
        }
        if expect_continue && cl > 0 {
            w.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                .map_err(|_| ReqErr::Close)?;
        }
        body.resize(cl as usize, 0);
        r.read_exact(&mut body).map_err(|_| ReqErr::Close)?;
    }

    Ok(Some(Request {
        method,
        target,
        body,
        keep_alive,
    }))
}

fn write_response(w: &mut TcpStream, status: u16, body: &Value, close: bool) -> io::Result<()> {
    let b = body.to_string();
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{}\r\n",
        status,
        reason(status),
        b.len(),
        if close { "Connection: close\r\n" } else { "" }
    );
    let mut out = head.into_bytes();
    out.extend_from_slice(b.as_bytes());
    w.write_all(&out)?;
    w.flush()
}

fn drain(r: &mut BufReader<TcpStream>) {
    let _ = r.get_ref().set_read_timeout(Some(Duration::from_millis(500)));
    let mut buf = [0u8; 8192];
    let mut total = 0usize;
    while total < 4 * 1024 * 1024 {
        match r.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => total += n,
        }
    }
}

fn handle_conn(stream: TcpStream, store: Arc<Store>) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(120)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let mut writer = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut reader = BufReader::new(stream);
    loop {
        match read_request(&mut reader, &mut writer) {
            Ok(None) => return,
            Ok(Some(req)) => {
                let (status, body) = route(&store, &req);
                let close = !req.keep_alive;
                if write_response(&mut writer, status, &body, close).is_err() || close {
                    let _ = writer.shutdown(Shutdown::Both);
                    return;
                }
            }
            Err(ReqErr::Close) => return,
            Err(ReqErr::Status(code)) => {
                let _ = write_response(&mut writer, code, &json!({"error": reason(code)}), true);
                let _ = writer.shutdown(Shutdown::Write);
                drain(&mut reader);
                return;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Routing and validation
// ---------------------------------------------------------------------------

fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.chars().count() <= 200
}

fn get_name(m: &Map<String, Value>, key: &str) -> Option<String> {
    match m.get(key) {
        Some(Value::String(s)) if valid_name(s) => Some(s.clone()),
        _ => None,
    }
}

fn get_uint(m: &Map<String, Value>, key: &str) -> Option<u64> {
    let v = m.get(key)?;
    if !v.is_number() {
        return None;
    }
    if let Some(u) = v.as_u64() {
        return Some(u);
    }
    if let Some(f) = v.as_f64() {
        if f.is_finite() && f.fract() == 0.0 && f >= 0.0 && f < 1.8e19 {
            return Some(f as u64);
        }
    }
    None
}

fn get_ttl(m: &Map<String, Value>) -> Option<u64> {
    get_uint(m, "ttl_ms").filter(|&t| (1..=MAX_TTL).contains(&t))
}

fn get_token(m: &Map<String, Value>) -> Option<u64> {
    get_uint(m, "token").filter(|&t| t >= 1)
}

fn hexval(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn pct_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= b.len() {
                    return None;
                }
                let h = hexval(b[i + 1])?;
                let l = hexval(b[i + 2])?;
                out.push(h * 16 + l);
                i += 3;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

fn query_param(query: &str, key: &str) -> Option<Option<String>> {
    for part in query.split('&') {
        let (k, v) = part.split_once('=').unwrap_or((part, ""));
        if pct_decode(k).as_deref() == Some(key) {
            return Some(pct_decode(v));
        }
    }
    None
}

fn bad() -> Reply {
    (400, json!({"error": "bad request"}))
}

fn route(store: &Store, req: &Request) -> Reply {
    let (path, query) = match req.target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (req.target.as_str(), ""),
    };
    match path {
        "/lease" => {
            if req.method != "GET" {
                return (405, json!({"error": "method not allowed"}));
            }
            match query_param(query, "camera") {
                Some(Some(c)) if valid_name(&c) => store.get(c),
                _ => bad(),
            }
        }
        "/acquire" | "/renew" | "/release" | "/write" => {
            if req.method != "POST" {
                return (405, json!({"error": "method not allowed"}));
            }
            let obj = match serde_json::from_slice::<Value>(&req.body) {
                Ok(Value::Object(m)) => m,
                _ => return bad(),
            };
            match path {
                "/acquire" => match (get_name(&obj, "camera"), get_name(&obj, "holder"), get_ttl(&obj)) {
                    (Some(c), Some(h), Some(t)) => store.acquire(c, h, t),
                    _ => bad(),
                },
                "/renew" => match (
                    get_name(&obj, "camera"),
                    get_name(&obj, "holder"),
                    get_token(&obj),
                    get_ttl(&obj),
                ) {
                    (Some(c), Some(h), Some(tok), Some(t)) => store.renew(c, h, tok, t),
                    _ => bad(),
                },
                "/release" => match (get_name(&obj, "camera"), get_name(&obj, "holder"), get_token(&obj)) {
                    (Some(c), Some(h), Some(tok)) => store.release(c, h, tok),
                    _ => bad(),
                },
                _ => match (get_name(&obj, "camera"), get_token(&obj)) {
                    (Some(c), Some(tok)) => store.write_check(c, tok),
                    _ => bad(),
                },
            }
        }
        _ => (404, json!({"error": "not found"})),
    }
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

fn main() {
    let port = env::var("PORT").unwrap_or_else(|_| "8080".to_string());
    let dir = PathBuf::from(env::var("DATA_DIR").unwrap_or_else(|_| ".".to_string()));

    let (cams, file) = match load(&dir) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("fatal: cannot load data dir {}: {}", dir.display(), e);
            std::process::exit(1);
        }
    };

    let store = Arc::new(Store {
        inner: Mutex::new(Inner {
            cams,
            pending: Vec::new(),
            appended: 0,
        }),
        work: Condvar::new(),
        durable: Mutex::new(0),
        done: Condvar::new(),
    });

    {
        let s = store.clone();
        thread::spawn(move || writer_loop(s, file));
    }

    let addr = format!("127.0.0.1:{}", port);
    let mut attempts = 0;
    let listener = loop {
        match TcpListener::bind(&addr) {
            Ok(l) => break l,
            Err(e) => {
                attempts += 1;
                if attempts > 80 {
                    eprintln!("fatal: cannot bind {}: {}", addr, e);
                    std::process::exit(1);
                }
                thread::sleep(Duration::from_millis(100));
            }
        }
    };

    for conn in listener.incoming() {
        match conn {
            Ok(s) => {
                let st = store.clone();
                let _ = thread::Builder::new().spawn(move || handle_conn(s, st));
            }
            Err(_) => thread::sleep(Duration::from_millis(5)),
        }
    }
}
