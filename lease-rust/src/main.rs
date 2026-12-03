//! Lease service: decides who holds each camera.
//!
//! State lives in memory and every change is appended to `lease.log` in
//! `$DATA_DIR`. A single writer thread batches appends and fsyncs them
//! (group commit). No request is answered until everything it changed or
//! observed is durable.

use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_BODY: usize = 64 * 1024;
const MAX_HEAD: usize = 32 * 1024;
const MAX_TTL: u64 = 86_400_000;
const MAX_NAME_CHARS: usize = 200;
const COMPACT_AT: u64 = 32 * 1024 * 1024;
const LOG_NAME: &str = "lease.log";
const TMP_NAME: &str = "lease.log.tmp";

// ---------------------------------------------------------------- state

#[derive(Clone)]
struct Lease {
    holder: String,
    token: u64,
    exp: u64, // absolute wall-clock time in ms since the Unix epoch
}

#[derive(Default, Clone)]
struct Cam {
    last: u64, // newest token ever issued for this camera
    lease: Option<Lease>,
}

struct Inner {
    cams: HashMap<String, Cam>,
    pending: Vec<u8>, // log records applied in memory but not yet written
    seq: u64,         // number of mutations applied so far
}

impl Inner {
    fn log(&mut self, v: Value) {
        let mut line = serde_json::to_vec(&v).unwrap_or_default();
        line.push(b'\n');
        self.pending.extend_from_slice(&line);
        self.seq += 1;
    }
}

struct Store {
    inner: Mutex<Inner>,
    work: Condvar, // paired with `inner`: wakes the writer
    durable: Mutex<u64>,
    durable_cv: Condvar,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn bad() -> (u16, Value) {
    (400, json!({"error": "bad request"}))
}

fn conflict() -> (u16, Value) {
    (409, json!({"error": "conflict"}))
}

fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.chars().count() <= MAX_NAME_CHARS
}

fn get_str(o: &Map<String, Value>, k: &str) -> Option<String> {
    match o.get(k) {
        Some(Value::String(s)) if valid_name(s) => Some(s.clone()),
        _ => None,
    }
}

fn get_num(o: &Map<String, Value>, k: &str, min: u64, max: u64) -> Option<u64> {
    let n = match o.get(k)? {
        Value::Number(num) => {
            if let Some(u) = num.as_u64() {
                u
            } else {
                let f = num.as_f64()?;
                if f.is_finite() && f.fract() == 0.0 && f >= 0.0 && f <= 9_007_199_254_740_992.0 {
                    f as u64
                } else {
                    return None;
                }
            }
        }
        _ => return None,
    };
    if n < min || n > max {
        None
    } else {
        Some(n)
    }
}

impl Store {
    fn notify_writer(&self) {
        self.work.notify_one();
    }

    fn wait_durable(&self, seq: u64) {
        let mut d = lock(&self.durable);
        while *d < seq {
            d = self.durable_cv.wait(d).unwrap_or_else(|e| e.into_inner());
        }
    }

    fn acquire(&self, o: &Map<String, Value>) -> (u16, Value) {
        let (camera, holder, ttl) = match (
            get_str(o, "camera"),
            get_str(o, "holder"),
            get_num(o, "ttl_ms", 1, MAX_TTL),
        ) {
            (Some(c), Some(h), Some(t)) => (c, h, t),
            _ => return bad(),
        };
        let mut g = lock(&self.inner);
        let now = now_ms();
        let exp = now + ttl;
        let inner = &mut *g;
        let outcome: Result<u64, String> = {
            let cam = inner.cams.entry(camera.clone()).or_default();
            let current: Option<String> = match &cam.lease {
                Some(l) if now < l.exp => Some(l.holder.clone()),
                _ => None,
            };
            match current {
                Some(h) => Err(h),
                None => {
                    let t = cam.last + 1;
                    cam.last = t;
                    cam.lease = Some(Lease {
                        holder: holder.clone(),
                        token: t,
                        exp,
                    });
                    Ok(t)
                }
            }
        };
        if let Ok(t) = outcome {
            inner.log(json!({"o": "a", "c": camera, "h": holder, "t": t, "e": exp}));
        }
        let seq = inner.seq;
        drop(g);
        if outcome.is_ok() {
            self.notify_writer();
        }
        self.wait_durable(seq);
        match outcome {
            Ok(t) => (200, json!({"token": t})),
            Err(h) => (409, json!({"holder": h})),
        }
    }

    fn renew(&self, o: &Map<String, Value>) -> (u16, Value) {
        let (camera, holder, token, ttl) = match (
            get_str(o, "camera"),
            get_str(o, "holder"),
            get_num(o, "token", 1, u64::MAX),
            get_num(o, "ttl_ms", 1, MAX_TTL),
        ) {
            (Some(c), Some(h), Some(tok), Some(t)) => (c, h, tok, t),
            _ => return bad(),
        };
        let mut g = lock(&self.inner);
        let now = now_ms();
        let exp = now + ttl;
        let inner = &mut *g;
        let ok = match inner.cams.get_mut(&camera) {
            Some(cam) => match &mut cam.lease {
                Some(l) if l.holder == holder && l.token == token && now < l.exp => {
                    l.exp = exp;
                    true
                }
                _ => false,
            },
            None => false,
        };
        if ok {
            inner.log(json!({"o": "r", "c": camera, "t": token, "e": exp}));
        }
        let seq = inner.seq;
        drop(g);
        if ok {
            self.notify_writer();
        }
        self.wait_durable(seq);
        if ok {
            (200, json!({"token": token}))
        } else {
            conflict()
        }
    }

    fn release(&self, o: &Map<String, Value>) -> (u16, Value) {
        let (camera, holder, token) = match (
            get_str(o, "camera"),
            get_str(o, "holder"),
            get_num(o, "token", 1, u64::MAX),
        ) {
            (Some(c), Some(h), Some(tok)) => (c, h, tok),
            _ => return bad(),
        };
        let mut g = lock(&self.inner);
        let now = now_ms();
        let inner = &mut *g;
        let ok = match inner.cams.get_mut(&camera) {
            Some(cam) => {
                let valid = matches!(&cam.lease,
                    Some(l) if l.holder == holder && l.token == token && now < l.exp);
                if valid {
                    cam.lease = None;
                }
                valid
            }
            None => false,
        };
        if ok {
            inner.log(json!({"o": "x", "c": camera, "t": token}));
        }
        let seq = inner.seq;
        drop(g);
        if ok {
            self.notify_writer();
        }
        self.wait_durable(seq);
        if ok {
            (200, json!({}))
        } else {
            conflict()
        }
    }

    fn write_check(&self, o: &Map<String, Value>) -> (u16, Value) {
        let (camera, token) = match (get_str(o, "camera"), get_num(o, "token", 1, u64::MAX)) {
            (Some(c), Some(t)) => (c, t),
            _ => return bad(),
        };
        let (ok, seq) = {
            let g = lock(&self.inner);
            let ok = g.cams.get(&camera).map_or(false, |c| c.last == token);
            (ok, g.seq)
        };
        self.wait_durable(seq);
        if ok {
            (200, json!({}))
        } else {
            conflict()
        }
    }

    fn get_lease(&self, query: &str) -> (u16, Value) {
        let camera = match find_param(query, "camera") {
            Ok(Some(c)) if valid_name(&c) => c,
            _ => return bad(),
        };
        let (resp, seq) = {
            let g = lock(&self.inner);
            let now = now_ms();
            let r = match g.cams.get(&camera).and_then(|c| c.lease.as_ref()) {
                Some(l) if now < l.exp => (200, json!({"holder": l.holder, "token": l.token})),
                _ => (404, json!({"error": "not held"})),
            };
            (r, g.seq)
        };
        self.wait_durable(seq);
        resp
    }
}

// ---------------------------------------------------------------- persistence

fn apply(cams: &mut HashMap<String, Cam>, v: &Value) -> Option<()> {
    let o = v.as_object()?;
    let op = o.get("o")?.as_str()?;
    let c = o.get("c")?.as_str()?.to_string();
    match op {
        "a" => {
            let h = o.get("h")?.as_str()?.to_string();
            let t = o.get("t")?.as_u64()?;
            let e = o.get("e")?.as_u64()?;
            let cam = cams.entry(c).or_default();
            if t > cam.last {
                cam.last = t;
            }
            cam.lease = Some(Lease {
                holder: h,
                token: t,
                exp: e,
            });
        }
        "r" => {
            let t = o.get("t")?.as_u64()?;
            let e = o.get("e")?.as_u64()?;
            if let Some(cam) = cams.get_mut(&c) {
                if let Some(l) = cam.lease.as_mut() {
                    if l.token == t {
                        l.exp = e;
                    }
                }
            }
        }
        "x" => {
            let t = o.get("t")?.as_u64()?;
            if let Some(cam) = cams.get_mut(&c) {
                if cam.lease.as_ref().map_or(false, |l| l.token == t) {
                    cam.lease = None;
                }
            }
        }
        "s" => {
            let last = o.get("l")?.as_u64()?;
            let lease = match o.get("h") {
                Some(Value::String(h)) => Some(Lease {
                    holder: h.clone(),
                    token: o.get("t")?.as_u64()?,
                    exp: o.get("e")?.as_u64()?,
                }),
                _ => None,
            };
            let cam = cams.entry(c).or_default();
            if last > cam.last {
                cam.last = last;
            }
            cam.lease = lease;
        }
        _ => return None,
    }
    Some(())
}

fn load(dir: &Path) -> io::Result<HashMap<String, Cam>> {
    let data = match fs::read(dir.join(LOG_NAME)) {
        Ok(d) => d,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e),
    };
    let mut cams = HashMap::new();
    let mut start = 0;
    // Only complete lines count; a trailing fragment is an unacknowledged write.
    while let Some(off) = data[start..].iter().position(|&b| b == b'\n') {
        let line = &data[start..start + off];
        start += off + 1;
        if line.is_empty() {
            continue;
        }
        match serde_json::from_slice::<Value>(line) {
            Ok(v) => {
                if apply(&mut cams, &v).is_none() {
                    eprintln!("lease: skipping unrecognised log record");
                }
            }
            Err(_) => eprintln!("lease: skipping corrupt log record"),
        }
    }
    Ok(cams)
}

fn snapshot_bytes(cams: &HashMap<String, Cam>) -> Vec<u8> {
    let mut out = Vec::new();
    for (c, cam) in cams {
        let v = match &cam.lease {
            Some(l) => json!({"o": "s", "c": c, "l": cam.last, "h": l.holder, "t": l.token, "e": l.exp}),
            None => json!({"o": "s", "c": c, "l": cam.last, "h": null}),
        };
        if let Ok(mut line) = serde_json::to_vec(&v) {
            line.push(b'\n');
            out.extend_from_slice(&line);
        }
    }
    out
}

fn sync_dir(dir: &Path) {
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}

/// Atomically replaces the log with `bytes` (write temp, fsync, rename, fsync dir).
fn write_snapshot(dir: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = dir.join(TMP_NAME);
    {
        let mut f = File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, dir.join(LOG_NAME))?;
    sync_dir(dir);
    Ok(())
}

fn open_append(dir: &Path) -> io::Result<File> {
    OpenOptions::new()
        .append(true)
        .create(true)
        .open(dir.join(LOG_NAME))
}

fn flush_batch(
    dir: &Path,
    file: &mut File,
    size: &mut u64,
    bytes: &[u8],
    snap: bool,
) -> io::Result<()> {
    if snap {
        write_snapshot(dir, bytes)?;
        *file = open_append(dir)?;
        *size = bytes.len() as u64;
    } else {
        file.write_all(bytes)?;
        file.sync_data()?;
        *size += bytes.len() as u64;
    }
    Ok(())
}

fn writer(store: Arc<Store>, dir: PathBuf, mut file: File, mut size: u64) {
    loop {
        let (bytes, seq, snap) = {
            let mut g = lock(&store.inner);
            while g.pending.is_empty() {
                g = store.work.wait(g).unwrap_or_else(|e| e.into_inner());
            }
            if size >= COMPACT_AT {
                g.pending.clear();
                (snapshot_bytes(&g.cams), g.seq, true)
            } else {
                (std::mem::take(&mut g.pending), g.seq, false)
            }
        };
        if let Err(e) = flush_batch(&dir, &mut file, &mut size, &bytes, snap) {
            // Durability can no longer be promised; restart recovers from the log.
            eprintln!("lease: cannot write log: {}", e);
            std::process::exit(1);
        }
        {
            let mut d = lock(&store.durable);
            if seq > *d {
                *d = seq;
            }
        }
        store.durable_cv.notify_all();
    }
}

// ---------------------------------------------------------------- http

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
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
                let h = hexval(*b.get(i + 1)?)?;
                let l = hexval(*b.get(i + 2)?)?;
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

fn find_param(q: &str, key: &str) -> Result<Option<String>, ()> {
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if pct_decode(k).as_deref() == Some(key) {
            return pct_decode(v).map(Some).ok_or(());
        }
    }
    Ok(None)
}

fn reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        _ => "Internal Server Error",
    }
}

fn route(store: &Store, method: &str, target: &str, body: &[u8]) -> (u16, Value) {
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };
    match path {
        "/acquire" | "/renew" | "/release" | "/write" => {
            if method != "POST" {
                return (405, json!({"error": "method not allowed"}));
            }
            let obj = match serde_json::from_slice::<Value>(body) {
                Ok(Value::Object(m)) => m,
                _ => return bad(),
            };
            match path {
                "/acquire" => store.acquire(&obj),
                "/renew" => store.renew(&obj),
                "/release" => store.release(&obj),
                _ => store.write_check(&obj),
            }
        }
        "/lease" => {
            if method != "GET" {
                return (405, json!({"error": "method not allowed"}));
            }
            store.get_lease(query)
        }
        _ => (404, json!({"error": "not found"})),
    }
}

struct Conn {
    stream: TcpStream,
    buf: Vec<u8>,
    pos: usize,
}

impl Conn {
    fn avail(&self) -> usize {
        self.buf.len() - self.pos
    }

    fn fill(&mut self) -> io::Result<usize> {
        if self.pos > 0 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        let mut tmp = [0u8; 16384];
        loop {
            match self.stream.read(&mut tmp) {
                Ok(n) => {
                    self.buf.extend_from_slice(&tmp[..n]);
                    return Ok(n);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }

    /// Ok(None) means the client closed cleanly between requests.
    fn read_head(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            while self.avail() >= 2 && &self.buf[self.pos..self.pos + 2] == b"\r\n" {
                self.pos += 2;
            }
            if let Some(i) = find(&self.buf[self.pos..], b"\r\n\r\n") {
                let head = self.buf[self.pos..self.pos + i].to_vec();
                self.pos += i + 4;
                return Ok(Some(head));
            }
            if self.avail() > MAX_HEAD {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "head too large"));
            }
            if self.fill()? == 0 {
                if self.avail() == 0 {
                    return Ok(None);
                }
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof in head"));
            }
        }
    }

    fn read_line(&mut self, max: usize) -> io::Result<Vec<u8>> {
        loop {
            if let Some(i) = find(&self.buf[self.pos..], b"\r\n") {
                let line = self.buf[self.pos..self.pos + i].to_vec();
                self.pos += i + 2;
                return Ok(line);
            }
            if self.avail() > max {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
            }
            if self.fill()? == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof"));
            }
        }
    }

    fn read_n(&mut self, n: usize) -> io::Result<Vec<u8>> {
        while self.avail() < n {
            if self.fill()? == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof in body"));
            }
        }
        let v = self.buf[self.pos..self.pos + n].to_vec();
        self.pos += n;
        Ok(v)
    }

    /// Ok(Err(code)) means the request must be refused with `code`.
    fn read_chunked(&mut self) -> io::Result<Result<Vec<u8>, u16>> {
        let mut body = Vec::new();
        loop {
            let line = self.read_line(1024)?;
            let s = String::from_utf8_lossy(&line).into_owned();
            let size_part = s.split(';').next().unwrap_or("").trim();
            let size = match usize::from_str_radix(size_part, 16) {
                Ok(n) => n,
                Err(_) => return Ok(Err(400)),
            };
            if size == 0 {
                loop {
                    let t = self.read_line(8192)?;
                    if t.is_empty() {
                        break;
                    }
                }
                return Ok(Ok(body));
            }
            if size > MAX_BODY || body.len() + size > MAX_BODY {
                return Ok(Err(413));
            }
            let chunk = self.read_n(size)?;
            body.extend_from_slice(&chunk);
            let end = self.read_line(2)?;
            if !end.is_empty() {
                return Ok(Err(400));
            }
        }
    }

    fn send(&mut self, code: u16, body: &Value, keep_alive: bool) -> io::Result<()> {
        let body = body.to_string();
        let mut out = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
            code,
            reason(code),
            body.len()
        );
        if code == 405 {
            out.push_str("Allow: GET, POST\r\n");
        }
        if !keep_alive {
            out.push_str("Connection: close\r\n");
        }
        out.push_str("\r\n");
        out.push_str(&body);
        self.stream.write_all(out.as_bytes())?;
        self.stream.flush()
    }

    fn refuse(&mut self, code: u16, msg: &str) -> io::Result<bool> {
        self.send(code, &json!({ "error": msg }), false)?;
        Ok(false)
    }

    /// Serves one request. Ok(true) means keep the connection open.
    fn serve_one(&mut self, store: &Store) -> io::Result<bool> {
        let head = match self.read_head() {
            Ok(Some(h)) => h,
            Ok(None) => return Ok(false),
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                return self.refuse(431, "header too large");
            }
            Err(e) => return Err(e),
        };
        let text = String::from_utf8_lossy(&head).into_owned();
        let mut lines = text.split("\r\n");
        let request_line = lines.next().unwrap_or("");
        let parts: Vec<&str> = request_line.split(' ').collect();
        if parts.len() != 3 || !parts[2].starts_with("HTTP/1.") || parts[0].is_empty() {
            return self.refuse(400, "bad request line");
        }
        let method = parts[0].to_string();
        let raw_target: &str = parts[1];
        let target: String = match raw_target
            .strip_prefix("http://")
            .or_else(|| raw_target.strip_prefix("https://"))
        {
            Some(rest) => match rest.find('/') {
                Some(i) => rest[i..].to_string(),
                None => "/".to_string(),
            },
            None => raw_target.to_string(),
        };
        let http10 = parts[2] == "HTTP/1.0";

        let mut content_length: Option<u64> = None;
        let mut chunked = false;
        let mut conn_close = false;
        let mut conn_keep = false;
        let mut expect_continue = false;
        let mut bad_req = false;
        let mut too_big = false;
        for line in lines {
            if line.is_empty() {
                continue;
            }
            let (name, value) = match line.split_once(':') {
                Some(x) => x,
                None => {
                    bad_req = true;
                    continue;
                }
            };
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim();
            match name.as_str() {
                "content-length" => {
                    if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
                        match value.parse::<u64>() {
                            Ok(n) => {
                                if content_length.map_or(false, |c| c != n) {
                                    bad_req = true;
                                }
                                content_length = Some(n);
                            }
                            Err(_) => too_big = true,
                        }
                    } else {
                        bad_req = true;
                    }
                }
                "transfer-encoding" => {
                    let v = value.to_ascii_lowercase();
                    let last = v.split(',').last().map(|s| s.trim().to_string());
                    if last.as_deref() == Some("chunked") {
                        chunked = true;
                    } else if v != "identity" {
                        bad_req = true;
                    }
                }
                "connection" => {
                    for tok in value.split(',') {
                        let t = tok.trim().to_ascii_lowercase();
                        if t == "close" {
                            conn_close = true;
                        } else if t == "keep-alive" {
                            conn_keep = true;
                        }
                    }
                }
                "expect" => {
                    if value.eq_ignore_ascii_case("100-continue") {
                        expect_continue = true;
                    }
                }
                _ => {}
            }
        }
        if chunked && content_length.is_some() {
            bad_req = true;
        }
        if bad_req {
            return self.refuse(400, "bad request");
        }
        let keep_alive = if http10 {
            conn_keep && !conn_close
        } else {
            !conn_close
        };
        if too_big || content_length.map_or(false, |n| n > MAX_BODY as u64) {
            return self.refuse(413, "body too large");
        }

        let body = if chunked {
            if expect_continue {
                self.stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
            }
            match self.read_chunked() {
                Ok(Ok(b)) => b,
                Ok(Err(code)) => return self.refuse(code, "bad body"),
                Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                    return self.refuse(400, "bad chunk");
                }
                Err(e) => return Err(e),
            }
        } else {
            match content_length {
                Some(n) if n > 0 => {
                    if expect_continue {
                        self.stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
                    }
                    self.read_n(n as usize)?
                }
                _ => Vec::new(),
            }
        };

        let (code, resp) = route(store, &method, &target, &body);
        self.send(code, &resp, keep_alive)?;
        Ok(keep_alive)
    }

    /// Half-close and drain so the client sees our last response rather than a reset.
    fn close(&mut self) {
        let _ = self.stream.flush();
        let _ = self.stream.shutdown(Shutdown::Write);
        let _ = self.stream.set_read_timeout(Some(Duration::from_millis(500)));
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut tmp = [0u8; 16384];
        while Instant::now() < deadline {
            match self.stream.read(&mut tmp) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
    }
}

fn handle_conn(stream: TcpStream, store: Arc<Store>) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let mut c = Conn {
        stream,
        buf: Vec::new(),
        pos: 0,
    };
    loop {
        match c.serve_one(&store) {
            Ok(true) => {}
            _ => break,
        }
    }
    c.close();
}

// ---------------------------------------------------------------- main

fn main() {
    let port: u16 = env::var("PORT")
        .ok()
        .and_then(|p| p.trim().parse().ok())
        .unwrap_or(8080);
    let dir = PathBuf::from(env::var("DATA_DIR").unwrap_or_else(|_| "data".to_string()));
    if let Err(e) = fs::create_dir_all(&dir) {
        eprintln!("lease: cannot create {}: {}", dir.display(), e);
        std::process::exit(1);
    }

    let listener = match TcpListener::bind(("127.0.0.1", port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("lease: cannot listen on 127.0.0.1:{}: {}", port, e);
            std::process::exit(1);
        }
    };

    let cams = match load(&dir) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("lease: cannot read log: {}", e);
            std::process::exit(1);
        }
    };
    // Rewrite the log compactly; this also drops any torn tail from a crash.
    let snap = snapshot_bytes(&cams);
    if let Err(e) = write_snapshot(&dir, &snap) {
        eprintln!("lease: cannot write log: {}", e);
        std::process::exit(1);
    }
    let file = match open_append(&dir) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("lease: cannot open log: {}", e);
            std::process::exit(1);
        }
    };

    let store = Arc::new(Store {
        inner: Mutex::new(Inner {
            cams,
            pending: Vec::new(),
            seq: 0,
        }),
        work: Condvar::new(),
        durable: Mutex::new(0),
        durable_cv: Condvar::new(),
    });

    {
        let st = store.clone();
        let d = dir.clone();
        let size = snap.len() as u64;
        let spawned = thread::Builder::new()
            .name("log-writer".to_string())
            .spawn(move || writer(st, d, file, size));
        if let Err(e) = spawned {
            eprintln!("lease: cannot start writer: {}", e);
            std::process::exit(1);
        }
    }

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
