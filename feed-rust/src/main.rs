use std::collections::hash_map::RandomState;
use std::collections::{HashMap, HashSet};
use std::env;
use std::fs::{File, OpenOptions};
use std::hash::{BuildHasher, Hash, Hasher};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::sync::{Condvar, Mutex, MutexGuard};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;

const OP_PUT: u8 = 1;
const OP_REMOVE: u8 = 2;
const MAX_NAME: usize = 200;
const MAX_DATA: usize = 32768;
const MAX_BODY: u64 = 1 << 20;
const MAX_REC: u64 = 1 << 20;
const BATCH_BYTES: usize = 4 << 20;
const BATCH_MAX: usize = 4096;
const STREAM_THRESHOLD: usize = 1 << 20;

// ---------------------------------------------------------------- crc32

const fn make_crc_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}

static CRC_TABLE: [u32; 256] = make_crc_table();

fn crc32(b: &[u8]) -> u32 {
    let mut c = !0u32;
    for &x in b {
        c = CRC_TABLE[((c ^ x as u32) & 0xff) as usize] ^ (c >> 8);
    }
    !c
}

// ---------------------------------------------------------------- hashing

struct Hashers {
    rs: RandomState,
}

impl Hashers {
    fn name(&self, s: &[u8]) -> u128 {
        let mut a = self.rs.build_hasher();
        1u8.hash(&mut a);
        s.hash(&mut a);
        let mut b = self.rs.build_hasher();
        2u8.hash(&mut b);
        s.hash(&mut b);
        ((a.finish() as u128) << 64) | (b.finish() as u128)
    }
    fn fp(&self, op: u8, id: &[u8], data: &[u8]) -> u64 {
        let mut a = self.rs.build_hasher();
        3u8.hash(&mut a);
        op.hash(&mut a);
        id.hash(&mut a);
        data.hash(&mut a);
        a.finish()
    }
}

// ---------------------------------------------------------------- records
// Record on disk: [u32 payload_len][u32 crc32(payload)][payload]
// payload: u64 n, u8 op, u16 key_len, key, u16 id_len, id, u32 data_len, data

struct Rec<'a> {
    n: u64,
    op: u8,
    key: &'a [u8],
    id: &'a [u8],
    data: &'a [u8],
}

fn encode(buf: &mut Vec<u8>, n: u64, op: u8, key: &[u8], id: &[u8], data: &[u8]) {
    let start = buf.len();
    buf.extend_from_slice(&[0u8; 8]);
    buf.extend_from_slice(&n.to_le_bytes());
    buf.push(op);
    buf.extend_from_slice(&(key.len() as u16).to_le_bytes());
    buf.extend_from_slice(key);
    buf.extend_from_slice(&(id.len() as u16).to_le_bytes());
    buf.extend_from_slice(id);
    buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
    buf.extend_from_slice(data);
    let plen = (buf.len() - start - 8) as u32;
    let crc = crc32(&buf[start + 8..]);
    buf[start..start + 4].copy_from_slice(&plen.to_le_bytes());
    buf[start + 4..start + 8].copy_from_slice(&crc.to_le_bytes());
}

fn take<'a>(p: &'a [u8], i: &mut usize, n: usize) -> Option<&'a [u8]> {
    let end = i.checked_add(n)?;
    let s = p.get(*i..end)?;
    *i = end;
    Some(s)
}

fn decode(p: &[u8]) -> Option<Rec<'_>> {
    let mut i = 0usize;
    let n = u64::from_le_bytes(take(p, &mut i, 8)?.try_into().ok()?);
    let op = take(p, &mut i, 1)?[0];
    if op != OP_PUT && op != OP_REMOVE {
        return None;
    }
    let kl = u16::from_le_bytes(take(p, &mut i, 2)?.try_into().ok()?) as usize;
    let key = take(p, &mut i, kl)?;
    let il = u16::from_le_bytes(take(p, &mut i, 2)?.try_into().ok()?) as usize;
    let id = take(p, &mut i, il)?;
    let dl = u32::from_le_bytes(take(p, &mut i, 4)?.try_into().ok()?) as usize;
    let data = take(p, &mut i, dl)?;
    if i != p.len() {
        return None;
    }
    Some(Rec { n, op, key, id, data })
}

struct Recovered {
    index: Vec<u64>,
    valid_len: u64,
    file_len: u64,
    keys: HashMap<u128, (u64, u64)>,
    live: HashSet<u128>,
}

fn recover(path: &Path, hs: &Hashers) -> io::Result<Recovered> {
    let f = File::open(path)?;
    let file_len = f.metadata()?.len();
    let mut r = BufReader::with_capacity(1 << 20, f);
    let mut index: Vec<u64> = Vec::new();
    let mut keys: HashMap<u128, (u64, u64)> = HashMap::new();
    let mut live: HashSet<u128> = HashSet::new();
    let mut pos = 0u64;
    let mut hdr = [0u8; 8];
    let mut payload: Vec<u8> = Vec::new();
    loop {
        if pos + 8 > file_len {
            break;
        }
        match r.read_exact(&mut hdr) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e),
        }
        let len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as u64;
        let crc = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
        if len > MAX_REC || pos + 8 + len > file_len {
            break;
        }
        payload.resize(len as usize, 0);
        match r.read_exact(&mut payload) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e),
        }
        if crc32(&payload) != crc {
            break;
        }
        let rec = match decode(&payload) {
            Some(r) => r,
            None => break,
        };
        if rec.n != index.len() as u64 + 1 {
            break;
        }
        index.push(pos);
        keys.insert(hs.name(rec.key), (rec.n, hs.fp(rec.op, rec.id, rec.data)));
        let ih = hs.name(rec.id);
        if rec.op == OP_PUT {
            live.insert(ih);
        } else {
            live.remove(&ih);
        }
        pos += 8 + len;
    }
    Ok(Recovered { index, valid_len: pos, file_len, keys, live })
}

// ---------------------------------------------------------------- shared state

struct Feed {
    // index[k-1] = file offset of record number k
    index: Vec<u64>,
}

struct Shared {
    feed: Mutex<Feed>,
    cond: Condvar,
    file: File,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

// ---------------------------------------------------------------- writer

enum Op {
    Put { id: String, key: String, data: String },
    Remove { id: String, key: String },
}

#[derive(Clone, Copy)]
enum Reply {
    Ok(u64),
    Status(u16),
}

struct WReq {
    op: Op,
    reply: SyncSender<Reply>,
}

enum Undo {
    Key(u128),
    LiveAdded(u128),
    LiveRemoved(u128),
}

struct Writer {
    file: File,
    committed: u64,
    next: u64,
    need_truncate: bool,
    keys: HashMap<u128, (u64, u64)>,
    live: HashSet<u128>,
    hs: Hashers,
    shared: Arc<Shared>,
}

fn est(r: &WReq) -> usize {
    match &r.op {
        Op::Put { id, key, data } => id.len() + key.len() + data.len() + 32,
        Op::Remove { id, key } => id.len() + key.len() + 32,
    }
}

impl Writer {
    fn run(mut self, rx: Receiver<WReq>) {
        let mut buf: Vec<u8> = Vec::with_capacity(1 << 20);
        loop {
            let first = match rx.recv() {
                Ok(r) => r,
                Err(_) => return,
            };
            let mut size = est(&first);
            let mut batch = vec![first];
            while size < BATCH_BYTES && batch.len() < BATCH_MAX {
                match rx.try_recv() {
                    Ok(r) => {
                        size += est(&r);
                        batch.push(r);
                    }
                    Err(_) => break,
                }
            }
            self.process(batch, &mut buf);
            if buf.capacity() > 16 << 20 {
                buf = Vec::with_capacity(1 << 20);
            }
        }
    }

    fn flush(&mut self, buf: &[u8]) -> bool {
        if self.need_truncate {
            if self.file.set_len(self.committed).is_err() || self.file.sync_data().is_err() {
                return false;
            }
            self.need_truncate = false;
        }
        if self.file.write_all_at(buf, self.committed).is_err() || self.file.sync_data().is_err() {
            self.need_truncate = true;
            let _ = self.file.set_len(self.committed);
            return false;
        }
        true
    }

    fn process(&mut self, batch: Vec<WReq>, buf: &mut Vec<u8>) {
        buf.clear();
        let start_next = self.next;
        let mut rel: Vec<u64> = Vec::new();
        let mut undo: Vec<Undo> = Vec::new();
        let mut tkeys: HashSet<u128> = HashSet::new();
        let mut tids: HashSet<u128> = HashSet::new();
        // (reply, valid only if the batch commits)
        let mut results: Vec<(Reply, bool)> = Vec::with_capacity(batch.len());
        for req in &batch {
            let (opc, id, key, data): (u8, &str, &str, &str) = match &req.op {
                Op::Put { id, key, data } => (OP_PUT, id.as_str(), key.as_str(), data.as_str()),
                Op::Remove { id, key } => (OP_REMOVE, id.as_str(), key.as_str(), ""),
            };
            let kh = self.hs.name(key.as_bytes());
            let fp = self.hs.fp(opc, id.as_bytes(), data.as_bytes());
            if let Some(&(n, f)) = self.keys.get(&kh) {
                let dep = tkeys.contains(&kh);
                let r = if f == fp { Reply::Ok(n) } else { Reply::Status(409) };
                results.push((r, dep));
                continue;
            }
            let ih = self.hs.name(id.as_bytes());
            if opc == OP_REMOVE && !self.live.contains(&ih) {
                results.push((Reply::Status(404), tids.contains(&ih)));
                continue;
            }
            let n = self.next;
            self.next += 1;
            rel.push(buf.len() as u64);
            encode(buf, n, opc, key.as_bytes(), id.as_bytes(), data.as_bytes());
            self.keys.insert(kh, (n, fp));
            undo.push(Undo::Key(kh));
            tkeys.insert(kh);
            tids.insert(ih);
            if opc == OP_PUT {
                if self.live.insert(ih) {
                    undo.push(Undo::LiveAdded(ih));
                }
            } else if self.live.remove(&ih) {
                undo.push(Undo::LiveRemoved(ih));
            }
            results.push((Reply::Ok(n), true));
        }

        let ok = if rel.is_empty() { true } else { self.flush(buf) };
        if ok {
            if !rel.is_empty() {
                let base = self.committed;
                self.committed += buf.len() as u64;
                {
                    let mut g = lock(&self.shared.feed);
                    for r in &rel {
                        g.index.push(base + r);
                    }
                }
                self.shared.cond.notify_all();
            }
        } else {
            for u in undo.into_iter().rev() {
                match u {
                    Undo::Key(h) => {
                        self.keys.remove(&h);
                    }
                    Undo::LiveAdded(h) => {
                        self.live.remove(&h);
                    }
                    Undo::LiveRemoved(h) => {
                        self.live.insert(h);
                    }
                }
            }
            self.next = start_next;
        }
        for (req, (reply, dep)) in batch.into_iter().zip(results) {
            let r = if !ok && dep { Reply::Status(507) } else { reply };
            let _ = req.reply.send(r);
        }
    }
}

// ---------------------------------------------------------------- http

fn reason(s: u16) -> &'static str {
    match s {
        100 => "Continue",
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        410 => "Gone",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        507 => "Insufficient Storage",
        _ => "Error",
    }
}

fn err_body(s: u16) -> Vec<u8> {
    format!("{{\"error\":\"{}\"}}", reason(s)).into_bytes()
}

fn send(w: &mut TcpStream, status: u16, body: &[u8], keep: bool) -> io::Result<()> {
    let mut out: Vec<u8> = Vec::with_capacity(body.len() + 160);
    write!(
        out,
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        status,
        reason(status),
        body.len()
    )?;
    if !keep {
        out.extend_from_slice(b"Connection: close\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    w.write_all(&out)?;
    w.flush()
}

struct Head {
    method: String,
    target: String,
    content_length: u64,
    chunked: bool,
    keep_alive: bool,
    expect_continue: bool,
}

enum HeadErr {
    Io,
    Status(u16),
}

type Reader = BufReader<TcpStream>;

// Ok(false) = clean EOF before any byte.
fn read_line(r: &mut Reader, buf: &mut Vec<u8>, limit: u64) -> Result<bool, HeadErr> {
    buf.clear();
    let n = r
        .by_ref()
        .take(limit)
        .read_until(b'\n', buf)
        .map_err(|_| HeadErr::Io)?;
    if n == 0 {
        return Ok(false);
    }
    if buf.last() != Some(&b'\n') {
        if n as u64 >= limit {
            return Err(HeadErr::Status(400));
        }
        return Err(HeadErr::Io);
    }
    buf.pop();
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    Ok(true)
}

fn read_head(r: &mut Reader) -> Result<Option<Head>, HeadErr> {
    let mut line: Vec<u8> = Vec::new();
    let mut empties = 0;
    loop {
        if !read_line(r, &mut line, 16384)? {
            return Ok(None);
        }
        if !line.is_empty() {
            break;
        }
        empties += 1;
        if empties > 4 {
            return Err(HeadErr::Status(400));
        }
    }
    let reqline = match std::str::from_utf8(&line) {
        Ok(s) => s.to_string(),
        Err(_) => return Err(HeadErr::Status(400)),
    };
    let parts: Vec<&str> = reqline.split(' ').collect();
    if parts.len() != 3 || parts[0].is_empty() || parts[1].is_empty() {
        return Err(HeadErr::Status(400));
    }
    let method = parts[0].to_string();
    let target = parts[1].to_string();
    let version = parts[2];
    if !version.starts_with("HTTP/1.") {
        return Err(HeadErr::Status(400));
    }
    let mut keep = version != "HTTP/1.0";
    let mut cl: Option<u64> = None;
    let mut chunked = false;
    let mut expect = false;
    let mut count = 0;
    loop {
        if !read_line(r, &mut line, 16384)? {
            return Err(HeadErr::Io);
        }
        if line.is_empty() {
            break;
        }
        count += 1;
        if count > 100 {
            return Err(HeadErr::Status(400));
        }
        let s = String::from_utf8_lossy(&line);
        let (name, value) = match s.split_once(':') {
            Some(x) => x,
            None => return Err(HeadErr::Status(400)),
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        match name.as_str() {
            "content-length" => {
                if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(HeadErr::Status(400));
                }
                let v: u64 = match value.parse() {
                    Ok(v) => v,
                    Err(_) => u64::MAX,
                };
                if cl.is_some() && cl != Some(v) {
                    return Err(HeadErr::Status(400));
                }
                cl = Some(v);
            }
            "transfer-encoding" => {
                if value.to_ascii_lowercase().contains("chunked") {
                    chunked = true;
                }
            }
            "connection" => {
                for tok in value.split(',') {
                    let t = tok.trim().to_ascii_lowercase();
                    if t == "close" {
                        keep = false;
                    } else if t == "keep-alive" {
                        keep = true;
                    }
                }
            }
            "expect" => {
                if value.eq_ignore_ascii_case("100-continue") {
                    expect = true;
                }
            }
            _ => {}
        }
    }
    Ok(Some(Head {
        method,
        target,
        content_length: if chunked { 0 } else { cl.unwrap_or(0) },
        chunked,
        keep_alive: keep,
        expect_continue: expect,
    }))
}

enum BodyErr {
    Io,
    TooLarge,
    Bad,
}

fn body_line(r: &mut Reader, line: &mut Vec<u8>) -> Result<(), BodyErr> {
    match read_line(r, line, 4096) {
        Ok(true) => Ok(()),
        Ok(false) => Err(BodyErr::Io),
        Err(HeadErr::Io) => Err(BodyErr::Io),
        Err(HeadErr::Status(_)) => Err(BodyErr::Bad),
    }
}

fn read_body(r: &mut Reader, h: &Head) -> Result<Vec<u8>, BodyErr> {
    if h.chunked {
        let mut body: Vec<u8> = Vec::new();
        let mut line: Vec<u8> = Vec::new();
        loop {
            body_line(r, &mut line)?;
            let s = std::str::from_utf8(&line).map_err(|_| BodyErr::Bad)?;
            let hex = s.split(';').next().unwrap_or("").trim();
            if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(BodyErr::Bad);
            }
            let size = match u64::from_str_radix(hex, 16) {
                Ok(v) => v,
                Err(_) => return Err(BodyErr::TooLarge),
            };
            if size == 0 {
                loop {
                    body_line(r, &mut line)?;
                    if line.is_empty() {
                        break;
                    }
                }
                return Ok(body);
            }
            if body.len() as u64 + size > MAX_BODY {
                return Err(BodyErr::TooLarge);
            }
            let old = body.len();
            body.resize(old + size as usize, 0);
            r.read_exact(&mut body[old..]).map_err(|_| BodyErr::Io)?;
            body_line(r, &mut line)?;
            if !line.is_empty() {
                return Err(BodyErr::Bad);
            }
        }
    } else {
        let len = h.content_length;
        if len > MAX_BODY {
            return Err(BodyErr::TooLarge);
        }
        let mut b = vec![0u8; len as usize];
        r.read_exact(&mut b).map_err(|_| BodyErr::Io)?;
        Ok(b)
    }
}

#[derive(Clone, Copy)]
enum Route {
    Put,
    Remove,
    Since,
}

fn handle(stream: TcpStream, sh: Arc<Shared>, tx: Sender<WReq>) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(120)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));
    let mut w = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut r = BufReader::with_capacity(16 * 1024, stream);
    while serve_one(&mut r, &mut w, &sh, &tx) {}
}

fn serve_one(r: &mut Reader, w: &mut TcpStream, sh: &Shared, tx: &Sender<WReq>) -> bool {
    let head = match read_head(r) {
        Ok(Some(h)) => h,
        Ok(None) => return false,
        Err(HeadErr::Io) => return false,
        Err(HeadErr::Status(s)) => {
            let _ = send(w, s, &err_body(s), false);
            return false;
        }
    };
    let keep = head.keep_alive;
    let (path, query) = match head.target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (head.target.clone(), String::new()),
    };
    let route: Result<Route, u16> = match path.as_str() {
        "/put" => {
            if head.method == "POST" {
                Ok(Route::Put)
            } else {
                Err(405)
            }
        }
        "/remove" => {
            if head.method == "POST" {
                Ok(Route::Remove)
            } else {
                Err(405)
            }
        }
        "/since" => {
            if head.method == "GET" {
                Ok(Route::Since)
            } else {
                Err(405)
            }
        }
        _ => Err(404),
    };
    let has_body = head.chunked || head.content_length > 0;
    if let Err(s) = route {
        if has_body && (head.expect_continue || head.content_length > MAX_BODY) {
            let _ = send(w, s, &err_body(s), false);
            return false;
        }
    }
    if head.content_length > MAX_BODY {
        let _ = send(w, 413, &err_body(413), false);
        return false;
    }
    if has_body && head.expect_continue && route.is_ok() {
        if w.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").is_err() {
            return false;
        }
    }
    let body = match read_body(r, &head) {
        Ok(b) => b,
        Err(BodyErr::TooLarge) => {
            let s = match route {
                Err(s) => s,
                Ok(_) => 413,
            };
            let _ = send(w, s, &err_body(s), false);
            return false;
        }
        Err(BodyErr::Bad) => {
            let _ = send(w, 400, &err_body(400), false);
            return false;
        }
        Err(BodyErr::Io) => return false,
    };
    let route = match route {
        Ok(r) => r,
        Err(s) => return send(w, s, &err_body(s), keep).is_ok() && keep,
    };
    match route {
        Route::Put => {
            let (s, b) = do_put(&body, tx);
            send(w, s, &b, keep).is_ok() && keep
        }
        Route::Remove => {
            let (s, b) = do_remove(&body, tx);
            send(w, s, &b, keep).is_ok() && keep
        }
        Route::Since => match parse_since(&query) {
            None => send(w, 400, &err_body(400), keep).is_ok() && keep,
            Some((n, limit, wait_ms)) => serve_since(w, sh, n, limit, wait_ms, keep).is_ok() && keep,
        },
    }
}

// ---------------------------------------------------------------- handlers

fn parse_obj(body: &[u8]) -> Option<serde_json::Map<String, Value>> {
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(m)) => Some(m),
        _ => None,
    }
}

fn take_str(m: &mut serde_json::Map<String, Value>, k: &str) -> Option<String> {
    match m.remove(k) {
        Some(Value::String(s)) => Some(s),
        _ => None,
    }
}

fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.chars().count() <= MAX_NAME
}

fn err(s: u16) -> (u16, Vec<u8>) {
    (s, err_body(s))
}

fn do_put(body: &[u8], tx: &Sender<WReq>) -> (u16, Vec<u8>) {
    let mut m = match parse_obj(body) {
        Some(m) => m,
        None => return err(400),
    };
    let id = take_str(&mut m, "id");
    let key = take_str(&mut m, "key");
    let data = take_str(&mut m, "data");
    let (id, key, data) = match (id, key, data) {
        (Some(a), Some(b), Some(c)) => (a, b, c),
        _ => return err(400),
    };
    if !valid_name(&id) || !valid_name(&key) {
        return err(400);
    }
    if data.chars().count() > MAX_DATA {
        return err(413);
    }
    submit(tx, Op::Put { id, key, data })
}

fn do_remove(body: &[u8], tx: &Sender<WReq>) -> (u16, Vec<u8>) {
    let mut m = match parse_obj(body) {
        Some(m) => m,
        None => return err(400),
    };
    let id = take_str(&mut m, "id");
    let key = take_str(&mut m, "key");
    let (id, key) = match (id, key) {
        (Some(a), Some(b)) => (a, b),
        _ => return err(400),
    };
    if !valid_name(&id) || !valid_name(&key) {
        return err(400);
    }
    submit(tx, Op::Remove { id, key })
}

fn submit(tx: &Sender<WReq>, op: Op) -> (u16, Vec<u8>) {
    let (rtx, rrx) = mpsc::sync_channel::<Reply>(1);
    if tx.send(WReq { op, reply: rtx }).is_err() {
        return err(500);
    }
    match rrx.recv() {
        Ok(Reply::Ok(n)) => (200, format!("{{\"n\":{}}}", n).into_bytes()),
        Ok(Reply::Status(s)) => err(s),
        Err(_) => err(500),
    }
}

fn num(v: &str) -> Option<u64> {
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(v.parse::<u64>().unwrap_or(u64::MAX))
}

fn parse_since(q: &str) -> Option<(u64, u64, u64)> {
    let mut n: Option<u64> = None;
    let mut limit = 100u64;
    let mut wait = 0u64;
    for part in q.split('&') {
        if part.is_empty() {
            continue;
        }
        let (k, v) = match part.split_once('=') {
            Some(x) => x,
            None => (part, ""),
        };
        match k {
            "n" => n = Some(num(v)?),
            "limit" => {
                let l = num(v)?;
                if !(1..=1000).contains(&l) {
                    return None;
                }
                limit = l;
            }
            "wait_ms" => {
                let x = num(v)?;
                if x > 30000 {
                    return None;
                }
                wait = x;
            }
            _ => {}
        }
    }
    Some((n?, limit, wait))
}

fn json_str(out: &mut Vec<u8>, b: &[u8]) {
    let s = String::from_utf8_lossy(b);
    let _ = serde_json::to_writer(&mut *out, &*s);
}

fn write_change(out: &mut Vec<u8>, r: &Rec<'_>) {
    out.extend_from_slice(b"{\"n\":");
    out.extend_from_slice(r.n.to_string().as_bytes());
    out.extend_from_slice(b",\"id\":");
    json_str(out, r.id);
    if r.op == OP_PUT {
        out.extend_from_slice(b",\"op\":\"put\",\"data\":");
        json_str(out, r.data);
    } else {
        out.extend_from_slice(b",\"op\":\"remove\"");
    }
    out.push(b'}');
}

fn write_chunk(w: &mut TcpStream, data: &[u8]) -> io::Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    let mut out: Vec<u8> = Vec::with_capacity(data.len() + 16);
    out.extend_from_slice(format!("{:x}\r\n", data.len()).as_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(b"\r\n");
    w.write_all(&out)
}

fn read_record(f: &File, pos: u64, payload: &mut Vec<u8>) -> io::Result<u64> {
    let mut hdr = [0u8; 8];
    f.read_exact_at(&mut hdr, pos)?;
    let len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as u64;
    if len > MAX_REC {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad record"));
    }
    payload.resize(len as usize, 0);
    f.read_exact_at(payload, pos + 8)?;
    Ok(len)
}

fn serve_since(
    w: &mut TcpStream,
    sh: &Shared,
    n: u64,
    limit: u64,
    wait_ms: u64,
    keep: bool,
) -> io::Result<()> {
    let (last, count, start) = {
        let mut g = lock(&sh.feed);
        if n > g.index.len() as u64 {
            drop(g);
            return send(w, 410, &err_body(410), keep);
        }
        if n == g.index.len() as u64 && wait_ms > 0 {
            let deadline = Instant::now() + Duration::from_millis(wait_ms);
            loop {
                if g.index.len() as u64 > n {
                    break;
                }
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                g = match sh.cond.wait_timeout(g, deadline - now) {
                    Ok((g2, _)) => g2,
                    Err(e) => e.into_inner().0,
                };
            }
        }
        let last = g.index.len() as u64;
        let count = std::cmp::min(limit, last - n);
        let start = if count > 0 { g.index[n as usize] } else { 0 };
        (last, count, start)
    };

    let mut out: Vec<u8> = Vec::with_capacity(8192);
    out.extend_from_slice(b"{\"changes\":[");
    let mut chunked = false;
    let mut pos = start;
    let mut payload: Vec<u8> = Vec::new();
    for i in 0..count {
        let len = match read_record(&sh.file, pos, &mut payload) {
            Ok(l) => l,
            Err(e) => {
                if !chunked {
                    let _ = send(w, 500, &err_body(500), false);
                }
                return Err(e);
            }
        };
        let rec = match decode(&payload) {
            Some(r) => r,
            None => {
                if !chunked {
                    let _ = send(w, 500, &err_body(500), false);
                }
                return Err(io::Error::new(io::ErrorKind::InvalidData, "bad record"));
            }
        };
        if i > 0 {
            out.push(b',');
        }
        write_change(&mut out, &rec);
        pos += 8 + len;
        if out.len() >= STREAM_THRESHOLD {
            if !chunked {
                let mut h: Vec<u8> = Vec::new();
                h.extend_from_slice(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n",
                );
                if !keep {
                    h.extend_from_slice(b"Connection: close\r\n");
                }
                h.extend_from_slice(b"\r\n");
                w.write_all(&h)?;
                chunked = true;
            }
            write_chunk(w, &out)?;
            out.clear();
        }
    }
    out.extend_from_slice(b"],\"last\":");
    out.extend_from_slice(last.to_string().as_bytes());
    out.push(b'}');
    if chunked {
        write_chunk(w, &out)?;
        w.write_all(b"0\r\n\r\n")?;
        w.flush()
    } else {
        send(w, 200, &out, keep)
    }
}

// ---------------------------------------------------------------- main

fn main() {
    let port: u16 = env::var("PORT")
        .ok()
        .and_then(|p| p.trim().parse().ok())
        .unwrap_or(8080);
    let dir = PathBuf::from(env::var("DATA_DIR").unwrap_or_else(|_| ".".to_string()));
    let listener = TcpListener::bind(("127.0.0.1", port)).expect("bind");

    let path = dir.join("feed.log");
    let existed = path.exists();
    let wfile = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .open(&path)
        .expect("open log");
    if !existed {
        let _ = wfile.sync_all();
        if let Ok(d) = File::open(&dir) {
            let _ = d.sync_all();
        }
    }

    let hs = Hashers { rs: RandomState::new() };
    let rec = recover(&path, &hs).expect("recover log");
    let mut need_truncate = false;
    if rec.file_len > rec.valid_len {
        need_truncate = !(wfile.set_len(rec.valid_len).is_ok() && wfile.sync_data().is_ok());
    }
    let rfile = File::open(&path).expect("open log for reading");
    let next = rec.index.len() as u64 + 1;
    let shared = Arc::new(Shared {
        feed: Mutex::new(Feed { index: rec.index }),
        cond: Condvar::new(),
        file: rfile,
    });

    let (tx, rx) = mpsc::channel::<WReq>();
    let writer = Writer {
        file: wfile,
        committed: rec.valid_len,
        next,
        need_truncate,
        keys: rec.keys,
        live: rec.live,
        hs,
        shared: shared.clone(),
    };
    thread::Builder::new()
        .name("writer".to_string())
        .spawn(move || writer.run(rx))
        .expect("spawn writer");

    for conn in listener.incoming() {
        match conn {
            Ok(s) => {
                let sh = shared.clone();
                let tx = tx.clone();
                let _ = thread::Builder::new()
                    .stack_size(512 * 1024)
                    .spawn(move || handle(s, sh, tx));
            }
            Err(_) => thread::sleep(Duration::from_millis(10)),
        }
    }
}
