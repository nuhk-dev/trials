use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_BODY: usize = 64 * 1024;
const MAX_HEAD: usize = 16 * 1024;
const MAX_STR: usize = 200;
const MAX_TTL: u64 = 86_400_000;

// ---------------------------------------------------------------- state

struct Lease {
    holder: String,
    token: u64,
    expires: u64, // wall-clock ms since the Unix epoch
}

struct Cam {
    last: u64, // newest token ever issued for this camera
    lease: Option<Lease>,
}

struct Inner {
    cams: HashMap<String, Cam>,
    pending: Vec<u8>, // log bytes not yet handed to the flusher
    appended: u64,    // number of records appended to the log (in memory)
    durable: u64,     // number of records known to be fsynced
}

struct Store {
    inner: Mutex<Inner>,
    flush_cv: Condvar,
    done_cv: Condvar,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn lock(store: &Store) -> MutexGuard<'_, Inner> {
    store.inner.lock().unwrap_or_else(|e| e.into_inner())
}

/// Runs an operation under the lock, appends its log record (if any), and
/// waits until everything appended so far (including state this answer may
/// have observed) is on disk before returning the answer.
fn exec<F>(store: &Store, f: F) -> (u16, Value)
where
    F: FnOnce(&mut HashMap<String, Cam>, u64) -> (u16, Value, Option<Value>),
{
    let mut g = lock(store);
    let now = now_ms();
    let (status, body, rec) = f(&mut g.cams, now);
    if let Some(r) = rec {
        let mut line = serde_json::to_vec(&r).unwrap_or_default();
        line.push(b'\n');
        g.pending.extend_from_slice(&line);
        g.appended += 1;
        store.flush_cv.notify_one();
    }
    let mine = g.appended;
    while g.durable < mine {
        g = store.done_cv.wait(g).unwrap_or_else(|e| e.into_inner());
    }
    (status, body)
}

fn flusher(store: Arc<Store>, mut file: File) {
    loop {
        let (buf, target) = {
            let mut g = lock(&store);
            while g.pending.is_empty() {
                g = store.flush_cv.wait(g).unwrap_or_else(|e| e.into_inner());
            }
            (std::mem::take(&mut g.pending), g.appended)
        };
        let res = file.write_all(&buf).and_then(|_| file.sync_data());
        if let Err(e) = res {
            eprintln!("fatal: cannot write log: {}", e);
            std::process::abort();
        }
        {
            let mut g = lock(&store);
            g.durable = target;
        }
        store.done_cv.notify_all();
    }
}

// ---------------------------------------------------------------- log replay

fn apply(cams: &mut HashMap<String, Cam>, rec: &Value) {
    let t = match rec.get("t").and_then(|v| v.as_str()) {
        Some(t) => t,
        None => return,
    };
    let c = match rec.get("c").and_then(|v| v.as_str()) {
        Some(c) => c.to_string(),
        None => return,
    };
    let num = |k: &str| rec.get(k).and_then(|v| v.as_u64());
    match t {
        "a" => {
            let (h, k, e) = match (rec.get("h").and_then(|v| v.as_str()), num("k"), num("e")) {
                (Some(h), Some(k), Some(e)) => (h.to_string(), k, e),
                _ => return,
            };
            let cam = cams.entry(c).or_insert_with(|| Cam { last: 0, lease: None });
            if k > cam.last {
                cam.last = k;
            }
            cam.lease = Some(Lease { holder: h, token: k, expires: e });
        }
        "n" => {
            let (k, e) = match (num("k"), num("e")) {
                (Some(k), Some(e)) => (k, e),
                _ => return,
            };
            if let Some(cam) = cams.get_mut(&c) {
                if let Some(l) = cam.lease.as_mut() {
                    if l.token == k {
                        l.expires = e;
                    }
                }
            }
        }
        "r" => {
            let k = match num("k") {
                Some(k) => k,
                None => return,
            };
            if let Some(cam) = cams.get_mut(&c) {
                let matches = cam.lease.as_ref().map(|l| l.token == k).unwrap_or(false);
                if matches {
                    cam.lease = None;
                }
            }
        }
        "s" => {
            let k = match num("k") {
                Some(k) => k,
                None => return,
            };
            let cam = cams.entry(c).or_insert_with(|| Cam { last: 0, lease: None });
            if k > cam.last {
                cam.last = k;
            }
            if let (Some(h), Some(lt), Some(e)) =
                (rec.get("h").and_then(|v| v.as_str()), num("lt"), num("e"))
            {
                if lt > cam.last {
                    cam.last = lt;
                }
                cam.lease = Some(Lease { holder: h.to_string(), token: lt, expires: e });
            }
        }
        _ => {}
    }
}

fn sync_dir(dir: &Path) {
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}

fn open_store(dir: &Path) -> io::Result<(HashMap<String, Cam>, File)> {
    let log = dir.join("lease.log");
    let mut cams: HashMap<String, Cam> = HashMap::new();
    match fs::read(&log) {
        Ok(data) => {
            let mut start = 0usize;
            while start < data.len() {
                let rest = &data[start..];
                let nl = match rest.iter().position(|&b| b == b'\n') {
                    Some(i) => i,
                    None => break, // torn tail: never acknowledged
                };
                let line = &rest[..nl];
                start += nl + 1;
                if line.is_empty() {
                    continue;
                }
                match serde_json::from_slice::<Value>(line) {
                    Ok(v) => apply(&mut cams, &v),
                    Err(_) => break,
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }

    // Compact: write a snapshot to a temp file, fsync, atomically rename.
    let now = now_ms();
    let tmp = dir.join("lease.log.tmp");
    {
        let mut buf: Vec<u8> = Vec::new();
        for (c, cam) in &cams {
            let mut rec = json!({"t": "s", "c": c, "k": cam.last});
            if let Some(l) = &cam.lease {
                if l.expires > now {
                    rec["h"] = json!(l.holder);
                    rec["lt"] = json!(l.token);
                    rec["e"] = json!(l.expires);
                }
            }
            buf.extend_from_slice(&serde_json::to_vec(&rec).unwrap_or_default());
            buf.push(b'\n');
        }
        let mut f = File::create(&tmp)?;
        f.write_all(&buf)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, &log)?;
    sync_dir(dir);

    let file = OpenOptions::new().append(true).open(&log)?;
    Ok((cams, file))
}

// ---------------------------------------------------------------- operations

fn conflict() -> Value {
    json!({"error": "conflict"})
}

fn op_acquire(store: &Store, camera: String, holder: String, ttl: u64) -> (u16, Value) {
    exec(store, move |cams, now| {
        let cam = cams.entry(camera.clone()).or_insert_with(|| Cam { last: 0, lease: None });
        if let Some(l) = &cam.lease {
            if l.expires > now {
                return (409, json!({"holder": l.holder}), None);
            }
        }
        let token = cam.last + 1;
        let e = now + ttl;
        cam.last = token;
        cam.lease = Some(Lease { holder: holder.clone(), token, expires: e });
        (
            200,
            json!({"token": token}),
            Some(json!({"t": "a", "c": camera, "h": holder, "k": token, "e": e})),
        )
    })
}

fn op_renew(store: &Store, camera: String, holder: String, token: u64, ttl: u64) -> (u16, Value) {
    exec(store, move |cams, now| {
        if let Some(cam) = cams.get_mut(&camera) {
            if let Some(l) = cam.lease.as_mut() {
                if l.token == token && l.holder == holder && l.expires > now {
                    let e = now + ttl;
                    l.expires = e;
                    return (
                        200,
                        json!({"token": token}),
                        Some(json!({"t": "n", "c": camera, "k": token, "e": e})),
                    );
                }
            }
        }
        (409, conflict(), None)
    })
}

fn op_release(store: &Store, camera: String, holder: String, token: u64) -> (u16, Value) {
    exec(store, move |cams, now| {
        if let Some(cam) = cams.get_mut(&camera) {
            let ok = match &cam.lease {
                Some(l) => l.token == token && l.holder == holder && l.expires > now,
                None => false,
            };
            if ok {
                cam.lease = None;
                return (
                    200,
                    json!({}),
                    Some(json!({"t": "r", "c": camera, "k": token})),
                );
            }
        }
        (409, conflict(), None)
    })
}

fn op_lease(store: &Store, camera: String) -> (u16, Value) {
    exec(store, move |cams, now| {
        if let Some(cam) = cams.get(&camera) {
            if let Some(l) = &cam.lease {
                if l.expires > now {
                    return (200, json!({"holder": l.holder, "token": l.token}), None);
                }
            }
        }
        (404, json!({"error": "not held"}), None)
    })
}

fn op_write(store: &Store, camera: String, token: u64) -> (u16, Value) {
    exec(store, move |cams, _now| {
        if let Some(cam) = cams.get(&camera) {
            if cam.last >= 1 && cam.last == token {
                return (200, json!({}), None);
            }
        }
        (409, conflict(), None)
    })
}

// ---------------------------------------------------------------- validation

fn get_str(o: &Map<String, Value>, k: &str) -> Option<String> {
    let s = o.get(k)?.as_str()?;
    let n = s.chars().count();
    if n == 0 || n > MAX_STR {
        None
    } else {
        Some(s.to_string())
    }
}

fn get_int(o: &Map<String, Value>, k: &str) -> Option<u64> {
    let v = o.get(k)?;
    if !v.is_number() {
        return None;
    }
    if let Some(u) = v.as_u64() {
        return Some(u);
    }
    if v.is_i64() {
        return None; // negative
    }
    let f = v.as_f64()?;
    if f.is_finite() && f >= 0.0 && f.fract() == 0.0 {
        Some(f as u64) // saturating cast
    } else {
        None
    }
}

fn get_ttl(o: &Map<String, Value>) -> Option<u64> {
    let t = get_int(o, "ttl_ms")?;
    if (1..=MAX_TTL).contains(&t) {
        Some(t)
    } else {
        None
    }
}

fn get_token(o: &Map<String, Value>) -> Option<u64> {
    let t = get_int(o, "token")?;
    if t >= 1 {
        Some(t)
    } else {
        None
    }
}

fn bad() -> (u16, Value) {
    (400, json!({"error": "bad request"}))
}

fn hexval(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn url_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                if i + 2 >= b.len() {
                    return None;
                }
                let h = hexval(b[i + 1])?;
                let l = hexval(b[i + 2])?;
                out.push(h * 16 + l);
                i += 3;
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
    String::from_utf8(out).ok()
}

fn query_param(query: &str, name: &str) -> Option<Option<String>> {
    // Outer None: malformed. Inner None: absent.
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.find('=') {
            Some(i) => (&pair[..i], &pair[i + 1..]),
            None => (pair, ""),
        };
        let k = url_decode(k)?;
        if k == name {
            return Some(Some(url_decode(v)?));
        }
    }
    Some(None)
}

// ---------------------------------------------------------------- routing

struct Request {
    method: String,
    target: String,
    body: Vec<u8>,
    close: bool,
}

fn route(store: &Store, req: &Request) -> (u16, Value) {
    let (path, query) = match req.target.find('?') {
        Some(i) => (&req.target[..i], &req.target[i + 1..]),
        None => (req.target.as_str(), ""),
    };
    match path {
        "/acquire" | "/renew" | "/release" | "/write" => {
            if req.method != "POST" {
                return (405, json!({"error": "method not allowed"}));
            }
            let v: Value = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(_) => return bad(),
            };
            let o = match v.as_object() {
                Some(o) => o,
                None => return bad(),
            };
            match path {
                "/acquire" => match (get_str(o, "camera"), get_str(o, "holder"), get_ttl(o)) {
                    (Some(c), Some(h), Some(t)) => op_acquire(store, c, h, t),
                    _ => bad(),
                },
                "/renew" => match (
                    get_str(o, "camera"),
                    get_str(o, "holder"),
                    get_token(o),
                    get_ttl(o),
                ) {
                    (Some(c), Some(h), Some(k), Some(t)) => op_renew(store, c, h, k, t),
                    _ => bad(),
                },
                "/release" => match (get_str(o, "camera"), get_str(o, "holder"), get_token(o)) {
                    (Some(c), Some(h), Some(k)) => op_release(store, c, h, k),
                    _ => bad(),
                },
                _ => match (get_str(o, "camera"), get_token(o)) {
                    (Some(c), Some(k)) => op_write(store, c, k),
                    _ => bad(),
                },
            }
        }
        "/lease" => {
            if req.method != "GET" {
                return (405, json!({"error": "method not allowed"}));
            }
            let camera = match query_param(query, "camera") {
                Some(Some(c)) => c,
                _ => return bad(),
            };
            let n = camera.chars().count();
            if n == 0 || n > MAX_STR {
                return bad();
            }
            op_lease(store, camera)
        }
        _ => (404, json!({"error": "not found"})),
    }
}

// ---------------------------------------------------------------- HTTP

enum ReqErr {
    Io,
    Bad,
    TooLarge,
}

fn read_line_limited(
    r: &mut BufReader<TcpStream>,
    budget: &mut usize,
) -> Result<Option<String>, ReqErr> {
    let mut buf: Vec<u8> = Vec::new();
    let n = r
        .by_ref()
        .take(*budget as u64 + 1)
        .read_until(b'\n', &mut buf)
        .map_err(|_| ReqErr::Io)?;
    if n == 0 {
        return Ok(None);
    }
    if n > *budget {
        return Err(ReqErr::Bad);
    }
    *budget -= n;
    if !buf.ends_with(b"\n") {
        return Err(ReqErr::Io);
    }
    buf.pop();
    if buf.ends_with(b"\r") {
        buf.pop();
    }
    String::from_utf8(buf).map(Some).map_err(|_| ReqErr::Bad)
}

fn read_request(
    r: &mut BufReader<TcpStream>,
    w: &mut TcpStream,
) -> Result<Option<Request>, ReqErr> {
    let mut budget = MAX_HEAD;
    // request line (skip stray empty lines)
    let line = loop {
        match read_line_limited(r, &mut budget)? {
            None => return Ok(None),
            Some(l) if l.is_empty() => continue,
            Some(l) => break l,
        }
    };
    let mut parts = line.split_whitespace();
    let method = parts.next().ok_or(ReqErr::Bad)?.to_string();
    let target = parts.next().ok_or(ReqErr::Bad)?.to_string();
    let version = parts.next().unwrap_or("HTTP/1.0").to_string();

    let mut close = version == "HTTP/1.0";
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut expect_continue = false;
    loop {
        let l = match read_line_limited(r, &mut budget)? {
            None => return Err(ReqErr::Io),
            Some(l) => l,
        };
        if l.is_empty() {
            break;
        }
        let (name, value) = match l.find(':') {
            Some(i) => (l[..i].trim().to_ascii_lowercase(), l[i + 1..].trim().to_string()),
            None => return Err(ReqErr::Bad),
        };
        let lv = value.to_ascii_lowercase();
        match name.as_str() {
            "content-length" => {
                let n: u64 = value.parse().map_err(|_| ReqErr::Bad)?;
                if n > MAX_BODY as u64 {
                    return Err(ReqErr::TooLarge);
                }
                content_length = Some(n as usize);
            }
            "transfer-encoding" => {
                if lv.contains("chunked") {
                    chunked = true;
                }
            }
            "connection" => {
                if lv.contains("close") {
                    close = true;
                } else if lv.contains("keep-alive") {
                    close = false;
                }
            }
            "expect" => {
                if lv.contains("100-continue") {
                    expect_continue = true;
                }
            }
            _ => {}
        }
    }

    if expect_continue && (chunked || content_length.unwrap_or(0) > 0) {
        let _ = w.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
        let _ = w.flush();
    }

    let mut body: Vec<u8> = Vec::new();
    if chunked {
        loop {
            let mut lb = MAX_HEAD;
            let sl = read_line_limited(r, &mut lb)?.ok_or(ReqErr::Io)?;
            let hex = sl.split(';').next().unwrap_or("").trim();
            let size = usize::from_str_radix(hex, 16).map_err(|_| ReqErr::Bad)?;
            if size == 0 {
                // trailers
                loop {
                    let t = read_line_limited(r, &mut lb)?.ok_or(ReqErr::Io)?;
                    if t.is_empty() {
                        break;
                    }
                }
                break;
            }
            if body.len() + size > MAX_BODY {
                return Err(ReqErr::TooLarge);
            }
            let start = body.len();
            body.resize(start + size, 0);
            r.read_exact(&mut body[start..]).map_err(|_| ReqErr::Io)?;
            let mut crlf = [0u8; 2];
            r.read_exact(&mut crlf).map_err(|_| ReqErr::Io)?;
            if &crlf != b"\r\n" {
                return Err(ReqErr::Bad);
            }
        }
    } else if let Some(n) = content_length {
        body.resize(n, 0);
        r.read_exact(&mut body).map_err(|_| ReqErr::Io)?;
    }

    Ok(Some(Request { method, target, body, close }))
}

fn write_response(w: &mut TcpStream, status: u16, body: &Value, close: bool) -> io::Result<()> {
    let b = serde_json::to_vec(body).unwrap_or_default();
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        _ => "Error",
    };
    let mut out = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{}\r\n",
        status,
        reason,
        b.len(),
        if close { "Connection: close\r\n" } else { "" }
    )
    .into_bytes();
    out.extend_from_slice(&b);
    w.write_all(&out)?;
    w.flush()
}

fn drain_and_close(r: &mut BufReader<TcpStream>, w: &mut TcpStream) {
    let _ = w.shutdown(Shutdown::Write);
    let _ = w.set_read_timeout(Some(Duration::from_millis(500)));
    let mut buf = [0u8; 8192];
    let mut total = 0usize;
    while total < 4 * 1024 * 1024 {
        match r.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => total += n,
        }
    }
}

fn handle_conn(store: Arc<Store>, stream: TcpStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_nodelay(true);
    let rs = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut r = BufReader::new(rs);
    let mut w = stream;
    loop {
        match read_request(&mut r, &mut w) {
            Ok(Some(req)) => {
                let (status, body) = route(&store, &req);
                if write_response(&mut w, status, &body, req.close).is_err() || req.close {
                    return;
                }
            }
            Ok(None) => return,
            Err(ReqErr::TooLarge) => {
                let _ = write_response(&mut w, 413, &json!({"error": "body too large"}), true);
                drain_and_close(&mut r, &mut w);
                return;
            }
            Err(ReqErr::Bad) => {
                let _ = write_response(&mut w, 400, &json!({"error": "bad request"}), true);
                return;
            }
            Err(ReqErr::Io) => return,
        }
    }
}

// ---------------------------------------------------------------- main

fn main() {
    let port = env::var("PORT").unwrap_or_else(|_| "8080".to_string());
    let dir = PathBuf::from(env::var("DATA_DIR").unwrap_or_else(|_| "data".to_string()));
    if let Err(e) = fs::create_dir_all(&dir) {
        eprintln!("fatal: cannot create data dir: {}", e);
        std::process::exit(1);
    }
    let (cams, file) = match open_store(&dir) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("fatal: cannot open store: {}", e);
            std::process::exit(1);
        }
    };
    let store = Arc::new(Store {
        inner: Mutex::new(Inner { cams, pending: Vec::new(), appended: 0, durable: 0 }),
        flush_cv: Condvar::new(),
        done_cv: Condvar::new(),
    });
    {
        let s = store.clone();
        thread::Builder::new()
            .name("flusher".to_string())
            .spawn(move || flusher(s, file))
            .expect("spawn flusher");
    }
    let listener = match TcpListener::bind(format!("127.0.0.1:{}", port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("fatal: cannot listen: {}", e);
            std::process::exit(1);
        }
    };
    for conn in listener.incoming() {
        match conn {
            Ok(s) => {
                let st = store.clone();
                let _ = thread::Builder::new().spawn(move || handle_conn(st, s));
            }
            Err(_) => thread::sleep(Duration::from_millis(5)),
        }
    }
}
