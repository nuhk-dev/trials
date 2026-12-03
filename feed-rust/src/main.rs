//! Change feed: an append-only, fsynced log with an in-memory offset index.

use std::collections::hash_map::DefaultHasher;
use std::collections::HashMap;
use std::fmt::Write as FmtWrite;
use std::fs::{File, OpenOptions};
use std::hash::{BuildHasherDefault, Hasher};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------- constants

const MAGIC: u32 = 0x4E48_464B;
const HDR: usize = 12;
const MAX_PAYLOAD: usize = 4 * 1024 * 1024;
const MAX_BODY: usize = 1024 * 1024;
const MAX_LINE: usize = 16 * 1024;
const MAX_HEADERS: usize = 100;
const MAX_FIELD_CHARS: usize = 200;
const MAX_DATA_CHARS: usize = 32768;
const RESPONSE_DATA_CAP: usize = 1024 * 1024;
const BATCH_MAX: usize = 512;
const BATCH_BYTES: usize = 4 * 1024 * 1024;

const OP_PUT: u8 = 1;
const OP_REMOVE: u8 = 2;

// ---------------------------------------------------------------- helpers

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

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

fn crc32(d: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in d {
        c = CRC_TABLE[((c ^ b as u32) & 0xFF) as usize] ^ (c >> 8);
    }
    !c
}

fn hash_str(tag: u8, s: &str) -> u64 {
    let mut h = DefaultHasher::new();
    h.write_u8(tag);
    h.write(s.as_bytes());
    h.finish()
}

/// Hasher for keys that are already well-mixed 64-bit hashes.
#[derive(Default)]
struct IdHasher(u64);

impl Hasher for IdHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = self.0.rotate_left(8) ^ (b as u64);
        }
    }
    fn write_u64(&mut self, v: u64) {
        self.0 = v;
    }
}

type HMap = HashMap<u64, u64, BuildHasherDefault<IdHasher>>;

fn json_str(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
}

// ---------------------------------------------------------------- records

struct Rec {
    n: u64,
    op: u8,
    key: String,
    id: String,
    data: String,
}

fn encode_into(buf: &mut Vec<u8>, n: u64, op: u8, key: &str, id: &str, data: &str) {
    let plen = 8 + 1 + 4 + key.len() + 4 + id.len() + 4 + data.len();
    let start = buf.len();
    buf.extend_from_slice(&MAGIC.to_le_bytes());
    buf.extend_from_slice(&(plen as u32).to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes()); // crc placeholder
    let pstart = buf.len();
    buf.extend_from_slice(&n.to_le_bytes());
    buf.push(op);
    buf.extend_from_slice(&(key.len() as u32).to_le_bytes());
    buf.extend_from_slice(key.as_bytes());
    buf.extend_from_slice(&(id.len() as u32).to_le_bytes());
    buf.extend_from_slice(id.as_bytes());
    buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
    buf.extend_from_slice(data.as_bytes());
    let crc = crc32(&buf[pstart..]);
    buf[start + 8..start + 12].copy_from_slice(&crc.to_le_bytes());
}

fn take<'a>(p: &'a [u8], i: &mut usize, n: usize) -> Option<&'a [u8]> {
    if p.len() - *i < n {
        return None;
    }
    let s = &p[*i..*i + n];
    *i += n;
    Some(s)
}

fn take_u32(p: &[u8], i: &mut usize) -> Option<u32> {
    let s = take(p, i, 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn take_str(p: &[u8], i: &mut usize) -> Option<String> {
    let len = take_u32(p, i)? as usize;
    let s = take(p, i, len)?;
    String::from_utf8(s.to_vec()).ok()
}

fn decode_payload(p: &[u8]) -> Option<Rec> {
    let mut i = 0usize;
    let nb = take(p, &mut i, 8)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(nb);
    let n = u64::from_le_bytes(a);
    let op = take(p, &mut i, 1)?[0];
    if op != OP_PUT && op != OP_REMOVE {
        return None;
    }
    let key = take_str(p, &mut i)?;
    let id = take_str(p, &mut i)?;
    let data = take_str(p, &mut i)?;
    if i != p.len() {
        return None;
    }
    Some(Rec { n, op, key, id, data })
}

fn parse_header(h: &[u8; HDR]) -> Option<(usize, u32)> {
    let magic = u32::from_le_bytes([h[0], h[1], h[2], h[3]]);
    let len = u32::from_le_bytes([h[4], h[5], h[6], h[7]]) as usize;
    let crc = u32::from_le_bytes([h[8], h[9], h[10], h[11]]);
    if magic != MAGIC || len > MAX_PAYLOAD {
        return None;
    }
    Some((len, crc))
}

fn bad_data() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "corrupt record")
}

fn read_record_at(file: &File, off: u64) -> io::Result<Rec> {
    let mut h = [0u8; HDR];
    file.read_exact_at(&mut h, off)?;
    let (len, crc) = parse_header(&h).ok_or_else(bad_data)?;
    let mut p = vec![0u8; len];
    file.read_exact_at(&mut p, off + HDR as u64)?;
    if crc32(&p) != crc {
        return Err(bad_data());
    }
    decode_payload(&p).ok_or_else(bad_data)
}

// ---------------------------------------------------------------- core state

struct Feed {
    /// offsets[n-1] = file offset of committed (durable) record n.
    offsets: Vec<u64>,
}

struct Core {
    file: File,
    state: Mutex<Feed>,
    cv: Condvar,
}

fn read_record_n(core: &Core, n: u64) -> io::Result<Rec> {
    let off = {
        let g = lock(&core.state);
        if n == 0 {
            None
        } else {
            g.offsets.get((n - 1) as usize).copied()
        }
    };
    match off {
        Some(o) => read_record_at(&core.file, o),
        None => Err(bad_data()),
    }
}

struct WriterState {
    keys: HMap, // key hash -> n of the change that used the key
    live: HMap, // id hash -> n of the put that made it exist
    count: u64, // number of committed changes
    end: u64,   // file offset after the last committed record
}

#[derive(Clone, Copy)]
enum Reply {
    Ok(u64),
    NotFound,
    Conflict,
    Full,
    Error,
}

struct WriteReq {
    op: u8,
    id: String,
    key: String,
    data: String,
    reply: mpsc::Sender<Reply>,
}

struct App {
    core: Arc<Core>,
    tx: SyncSender<WriteReq>,
}

// ---------------------------------------------------------------- open / recover

fn open_store(dir: &PathBuf) -> io::Result<(Core, WriterState)> {
    let path = dir.join("feed.log");
    let existed = path.exists();
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .open(&path)?;
    if !existed {
        let _ = file.sync_all();
        if let Ok(d) = File::open(dir) {
            let _ = d.sync_all();
        }
    }
    let file_len = file.metadata()?.len();

    let mut offsets: Vec<u64> = Vec::new();
    let mut keys: HMap = HMap::default();
    let mut live: HMap = HMap::default();
    let mut off: u64 = 0;
    {
        let mut r = BufReader::with_capacity(1 << 20, &file);
        let mut payload: Vec<u8> = Vec::new();
        loop {
            if off + HDR as u64 > file_len {
                break;
            }
            let mut h = [0u8; HDR];
            if r.read_exact(&mut h).is_err() {
                break;
            }
            let (len, crc) = match parse_header(&h) {
                Some(x) => x,
                None => break,
            };
            if off + (HDR + len) as u64 > file_len {
                break;
            }
            payload.clear();
            payload.resize(len, 0);
            if r.read_exact(&mut payload).is_err() {
                break;
            }
            if crc32(&payload) != crc {
                break;
            }
            let rec = match decode_payload(&payload) {
                Some(x) => x,
                None => break,
            };
            if rec.n != offsets.len() as u64 + 1 {
                break;
            }
            keys.insert(hash_str(1, &rec.key), rec.n);
            let ih = hash_str(2, &rec.id);
            if rec.op == OP_PUT {
                live.insert(ih, rec.n);
            } else {
                live.remove(&ih);
            }
            offsets.push(off);
            off += (HDR + len) as u64;
        }
    }
    if off < file_len {
        // Torn or never-acknowledged tail: drop it. Failure here is harmless,
        // since new records are written at `off` regardless.
        if file.set_len(off).is_ok() {
            let _ = file.sync_all();
        }
    }
    offsets.shrink_to_fit();
    let count = offsets.len() as u64;
    let core = Core {
        file,
        state: Mutex::new(Feed { offsets }),
        cv: Condvar::new(),
    };
    let st = WriterState {
        keys,
        live,
        count,
        end: off,
    };
    Ok((core, st))
}

// ---------------------------------------------------------------- writer (group commit)

struct NewRec {
    req_idx: usize,
    n: u64,
    kh: u64,
    ih: u64,
    rel_off: u64,
}

enum Out {
    Done(Reply),
    Wait(u64),
}

fn writer_loop(core: Arc<Core>, mut st: WriterState, rx: Receiver<WriteReq>) {
    loop {
        let first = match rx.recv() {
            Ok(r) => r,
            Err(_) => return,
        };
        let mut bytes = first.data.len();
        let mut batch = vec![first];
        while batch.len() < BATCH_MAX && bytes < BATCH_BYTES {
            match rx.try_recv() {
                Ok(r) => {
                    bytes += r.data.len();
                    batch.push(r);
                }
                Err(_) => break,
            }
        }
        process_batch(&core, &mut st, batch);
    }
}

fn process_batch(core: &Core, st: &mut WriterState, batch: Vec<WriteReq>) {
    let mut news: Vec<NewRec> = Vec::new();
    let mut buf: Vec<u8> = Vec::new();
    let mut ov_keys: HashMap<u64, usize> = HashMap::new();
    let mut ov_live: HashMap<u64, Option<usize>> = HashMap::new();
    let mut outs: Vec<Out> = Vec::with_capacity(batch.len());

    for (idx, req) in batch.iter().enumerate() {
        let kh = hash_str(1, &req.key);
        let mut resolved: Option<Out> = None;

        if let Some(&i) = ov_keys.get(&kh) {
            let prev = &batch[news[i].req_idx];
            if prev.key == req.key {
                let same = prev.op == req.op && prev.id == req.id && prev.data == req.data;
                resolved = Some(if same {
                    Out::Wait(news[i].n)
                } else {
                    Out::Done(Reply::Conflict)
                });
            }
        } else if let Some(&n) = st.keys.get(&kh) {
            match read_record_n(core, n) {
                Ok(r) => {
                    if r.key == req.key {
                        let same = r.op == req.op && r.id == req.id && r.data == req.data;
                        resolved = Some(if same {
                            Out::Done(Reply::Ok(n))
                        } else {
                            Out::Done(Reply::Conflict)
                        });
                    }
                }
                Err(_) => resolved = Some(Out::Done(Reply::Error)),
            }
        }

        if let Some(o) = resolved {
            outs.push(o);
            continue;
        }

        let ih = hash_str(2, &req.id);
        if req.op == OP_REMOVE {
            let exists: Result<bool, ()> = match ov_live.get(&ih) {
                Some(Some(i)) => Ok(batch[news[*i].req_idx].id == req.id),
                Some(None) => Ok(false),
                None => match st.live.get(&ih) {
                    Some(&n) => match read_record_n(core, n) {
                        Ok(r) => Ok(r.id == req.id),
                        Err(_) => Err(()),
                    },
                    None => Ok(false),
                },
            };
            match exists {
                Ok(true) => {}
                Ok(false) => {
                    outs.push(Out::Done(Reply::NotFound));
                    continue;
                }
                Err(()) => {
                    outs.push(Out::Done(Reply::Error));
                    continue;
                }
            }
        }

        let n = st.count + news.len() as u64 + 1;
        let rel_off = buf.len() as u64;
        encode_into(&mut buf, n, req.op, &req.key, &req.id, &req.data);
        let ni = news.len();
        news.push(NewRec {
            req_idx: idx,
            n,
            kh,
            ih,
            rel_off,
        });
        ov_keys.insert(kh, ni);
        if req.op == OP_PUT {
            ov_live.insert(ih, Some(ni));
        } else {
            ov_live.insert(ih, None);
        }
        outs.push(Out::Wait(n));
    }

    let mut committed = false;
    if !news.is_empty() {
        let res = core
            .file
            .write_all_at(&buf, st.end)
            .and_then(|_| core.file.sync_data());
        match res {
            Ok(()) => {
                for r in &news {
                    st.keys.insert(r.kh, r.n);
                    if batch[r.req_idx].op == OP_PUT {
                        st.live.insert(r.ih, r.n);
                    } else {
                        st.live.remove(&r.ih);
                    }
                }
                {
                    let mut g = lock(&core.state);
                    for r in &news {
                        g.offsets.push(st.end + r.rel_off);
                    }
                }
                st.end += buf.len() as u64;
                st.count += news.len() as u64;
                core.cv.notify_all();
                committed = true;
            }
            Err(_) => {
                // Nothing of this batch counts: cut the file back so no partial
                // record can resurface after a restart.
                if core.file.set_len(st.end).is_ok() {
                    let _ = core.file.sync_all();
                }
            }
        }
    }

    for (req, out) in batch.iter().zip(outs.into_iter()) {
        let reply = match out {
            Out::Done(r) => r,
            Out::Wait(n) => {
                if committed {
                    Reply::Ok(n)
                } else {
                    Reply::Full
                }
            }
        };
        let _ = req.reply.send(reply);
    }
}

// ---------------------------------------------------------------- HTTP

struct HttpReq {
    method: String,
    target: String,
    keep_alive: bool,
    body: Vec<u8>,
}

enum ReadErr {
    Eof,
    Io,
    Bad,
    TooLarge,
}

fn read_line(r: &mut BufReader<TcpStream>, out: &mut Vec<u8>) -> Result<(), ReadErr> {
    out.clear();
    let n = {
        let mut t = Read::take(&mut *r, MAX_LINE as u64);
        t.read_until(b'\n', out).map_err(|_| ReadErr::Io)?
    };
    if n == 0 {
        return Err(ReadErr::Eof);
    }
    if out.last() != Some(&b'\n') {
        return Err(if n >= MAX_LINE { ReadErr::Bad } else { ReadErr::Io });
    }
    out.pop();
    if out.last() == Some(&b'\r') {
        out.pop();
    }
    Ok(())
}

fn mid(e: ReadErr) -> ReadErr {
    match e {
        ReadErr::Eof => ReadErr::Io,
        other => other,
    }
}

fn read_request(r: &mut BufReader<TcpStream>, w: &mut TcpStream) -> Result<HttpReq, ReadErr> {
    let mut line: Vec<u8> = Vec::new();
    // Request line (tolerate a few stray blank lines between requests).
    let mut blanks = 0;
    loop {
        read_line(r, &mut line)?;
        if !line.is_empty() {
            break;
        }
        blanks += 1;
        if blanks > 4 {
            return Err(ReadErr::Bad);
        }
    }
    let rl = String::from_utf8(line.clone()).map_err(|_| ReadErr::Bad)?;
    let mut parts = rl.split(' ');
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    let version = parts.next().unwrap_or("").to_string();
    if parts.next().is_some() || method.is_empty() || target.is_empty() {
        return Err(ReadErr::Bad);
    }
    let http10 = match version.as_str() {
        "HTTP/1.1" => false,
        "HTTP/1.0" => true,
        _ => return Err(ReadErr::Bad),
    };

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut conn_close = false;
    let mut conn_keep = false;
    let mut expect_continue = false;
    let mut count = 0;
    loop {
        read_line(r, &mut line).map_err(mid)?;
        if line.is_empty() {
            break;
        }
        count += 1;
        if count > MAX_HEADERS {
            return Err(ReadErr::Bad);
        }
        let hl = String::from_utf8_lossy(&line);
        let (name, value) = match hl.split_once(':') {
            Some(x) => x,
            None => return Err(ReadErr::Bad),
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        match name.as_str() {
            "content-length" => {
                if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(ReadErr::Bad);
                }
                let v: usize = match value.parse() {
                    Ok(v) => v,
                    Err(_) => return Err(ReadErr::TooLarge),
                };
                if let Some(prev) = content_length {
                    if prev != v {
                        return Err(ReadErr::Bad);
                    }
                }
                content_length = Some(v);
            }
            "transfer-encoding" => {
                let v = value.to_ascii_lowercase();
                if v.split(',').any(|p| p.trim() == "chunked") {
                    chunked = true;
                } else if v != "identity" {
                    return Err(ReadErr::Bad);
                }
            }
            "connection" => {
                let v = value.to_ascii_lowercase();
                for p in v.split(',') {
                    match p.trim() {
                        "close" => conn_close = true,
                        "keep-alive" => conn_keep = true,
                        _ => {}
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
    let keep_alive = if http10 { conn_keep && !conn_close } else { !conn_close };

    let mut body: Vec<u8> = Vec::new();
    if chunked {
        if expect_continue && !http10 {
            w.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                .map_err(|_| ReadErr::Io)?;
        }
        loop {
            read_line(r, &mut line).map_err(mid)?;
            let s = String::from_utf8_lossy(&line);
            let size_str = s.split(';').next().unwrap_or("").trim();
            if size_str.is_empty() {
                return Err(ReadErr::Bad);
            }
            let size = match usize::from_str_radix(size_str, 16) {
                Ok(v) => v,
                Err(_) => return Err(ReadErr::Bad),
            };
            if size == 0 {
                // trailers
                let mut t = 0;
                loop {
                    read_line(r, &mut line).map_err(mid)?;
                    if line.is_empty() {
                        break;
                    }
                    t += 1;
                    if t > MAX_HEADERS {
                        return Err(ReadErr::Bad);
                    }
                }
                break;
            }
            if body.len() + size > MAX_BODY {
                return Err(ReadErr::TooLarge);
            }
            let start = body.len();
            body.resize(start + size, 0);
            r.read_exact(&mut body[start..]).map_err(|_| ReadErr::Io)?;
            read_line(r, &mut line).map_err(mid)?;
            if !line.is_empty() {
                return Err(ReadErr::Bad);
            }
        }
    } else {
        let len = content_length.unwrap_or(0);
        if len > MAX_BODY {
            return Err(ReadErr::TooLarge);
        }
        if len > 0 {
            if expect_continue && !http10 {
                w.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                    .map_err(|_| ReadErr::Io)?;
            }
            body.resize(len, 0);
            r.read_exact(&mut body).map_err(|_| ReadErr::Io)?;
        }
    }

    Ok(HttpReq {
        method,
        target,
        keep_alive,
        body,
    })
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        410 => "Gone",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        507 => "Insufficient Storage",
        _ => "Unknown",
    }
}

fn write_response(w: &mut TcpStream, status: u16, body: &str, keep_alive: bool) -> io::Result<()> {
    let mut out = String::with_capacity(body.len() + 160);
    let _ = write!(
        out,
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {}\r\n",
        status,
        reason(status),
        body.len(),
        if keep_alive { "keep-alive" } else { "close" }
    );
    if status == 405 {
        out.push_str("Allow: GET, POST\r\n");
    }
    out.push_str("\r\n");
    out.push_str(body);
    w.write_all(out.as_bytes())?;
    w.flush()
}

fn err_body(status: u16, msg: &str) -> (u16, String) {
    (status, format!("{{\"error\":{}}}", json_str(msg)))
}

fn serve_conn(app: Arc<App>, stream: TcpStream) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(120)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));
    let mut out = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut rd = BufReader::with_capacity(16 * 1024, stream);
    loop {
        match read_request(&mut rd, &mut out) {
            Ok(req) => {
                let (status, body) = route(&app, &req);
                if write_response(&mut out, status, &body, req.keep_alive).is_err() || !req.keep_alive {
                    return;
                }
            }
            Err(ReadErr::Bad) => {
                let (s, b) = err_body(400, "malformed request");
                let _ = write_response(&mut out, s, &b, false);
                return;
            }
            Err(ReadErr::TooLarge) => {
                let (s, b) = err_body(413, "body too large");
                let _ = write_response(&mut out, s, &b, false);
                return;
            }
            Err(ReadErr::Eof) | Err(ReadErr::Io) => return,
        }
    }
}

// ---------------------------------------------------------------- routing

fn route(app: &App, req: &HttpReq) -> (u16, String) {
    let (path, query) = match req.target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (req.target.as_str(), ""),
    };
    match path {
        "/put" => {
            if req.method != "POST" {
                return err_body(405, "method not allowed");
            }
            handle_write(app, &req.body, OP_PUT)
        }
        "/remove" => {
            if req.method != "POST" {
                return err_body(405, "method not allowed");
            }
            handle_write(app, &req.body, OP_REMOVE)
        }
        "/since" => {
            if req.method != "GET" {
                return err_body(405, "method not allowed");
            }
            handle_since(app, query)
        }
        _ => err_body(404, "not found"),
    }
}

fn valid_field(s: &str) -> bool {
    !s.is_empty() && s.chars().count() <= MAX_FIELD_CHARS
}

fn handle_write(app: &App, body: &[u8], op: u8) -> (u16, String) {
    let v: serde_json::Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => return err_body(400, "invalid json"),
    };
    let obj = match v.as_object() {
        Some(o) => o,
        None => return err_body(400, "body must be an object"),
    };
    let id = match obj.get("id").and_then(|x| x.as_str()) {
        Some(s) if valid_field(s) => s,
        _ => return err_body(400, "invalid id"),
    };
    let key = match obj.get("key").and_then(|x| x.as_str()) {
        Some(s) if valid_field(s) => s,
        _ => return err_body(400, "invalid key"),
    };
    let data = if op == OP_PUT {
        match obj.get("data").and_then(|x| x.as_str()) {
            Some(s) => s,
            None => return err_body(400, "invalid data"),
        }
    } else {
        ""
    };
    if op == OP_PUT && data.chars().count() > MAX_DATA_CHARS {
        return err_body(413, "data too long");
    }

    let (rtx, rrx) = mpsc::channel::<Reply>();
    let wr = WriteReq {
        op,
        id: id.to_string(),
        key: key.to_string(),
        data: data.to_string(),
        reply: rtx,
    };
    if app.tx.send(wr).is_err() {
        return err_body(500, "writer unavailable");
    }
    match rrx.recv() {
        Ok(Reply::Ok(n)) => (200, format!("{{\"n\":{}}}", n)),
        Ok(Reply::NotFound) => err_body(404, "id does not exist"),
        Ok(Reply::Conflict) => err_body(409, "key already used for a different request"),
        Ok(Reply::Full) => err_body(507, "insufficient storage"),
        Ok(Reply::Error) | Err(_) => err_body(500, "internal error"),
    }
}

fn parse_num(v: &str) -> Option<u64> {
    if v.is_empty() || v.len() > 20 || !v.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    v.parse::<u64>().ok()
}

fn handle_since(app: &App, query: &str) -> (u16, String) {
    let mut n: Option<u64> = None;
    let mut limit: u64 = 100;
    let mut wait_ms: u64 = 0;
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some(x) => x,
            None => (pair, ""),
        };
        match k {
            "n" => match parse_num(v) {
                Some(x) => n = Some(x),
                None => return err_body(400, "invalid n"),
            },
            "limit" => match parse_num(v) {
                Some(x) if (1..=1000).contains(&x) => limit = x,
                _ => return err_body(400, "invalid limit"),
            },
            "wait_ms" => match parse_num(v) {
                Some(x) if x <= 30000 => wait_ms = x,
                _ => return err_body(400, "invalid wait_ms"),
            },
            _ => {}
        }
    }
    let n = match n {
        Some(x) => x,
        None => return err_body(400, "n is required"),
    };

    let core = &app.core;
    let (offs, last) = {
        let mut g = lock(&core.state);
        let len = g.offsets.len() as u64;
        if n > len {
            return err_body(410, "n is beyond the end of the feed");
        }
        if n == len && wait_ms > 0 {
            let deadline = Instant::now() + Duration::from_millis(wait_ms);
            loop {
                if g.offsets.len() as u64 > n {
                    break;
                }
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                let (g2, _) = core
                    .cv
                    .wait_timeout(g, deadline - now)
                    .unwrap_or_else(|e| e.into_inner());
                g = g2;
            }
        }
        let len = g.offsets.len() as u64;
        let end = std::cmp::min(len, n.saturating_add(limit));
        let offs: Vec<u64> = g.offsets[n as usize..end as usize].to_vec();
        (offs, len)
    };

    let mut out = String::from("{\"changes\":[");
    let mut total = 0usize;
    for (i, off) in offs.iter().enumerate() {
        let rec = match read_record_at(&core.file, *off) {
            Ok(r) => r,
            Err(_) => return err_body(500, "read failed"),
        };
        if i > 0 {
            out.push(',');
        }
        if rec.op == OP_PUT {
            let _ = write!(
                out,
                "{{\"n\":{},\"id\":{},\"op\":\"put\",\"data\":{}}}",
                rec.n,
                json_str(&rec.id),
                json_str(&rec.data)
            );
        } else {
            let _ = write!(
                out,
                "{{\"n\":{},\"id\":{},\"op\":\"remove\"}}",
                rec.n,
                json_str(&rec.id)
            );
        }
        total += rec.data.len() + rec.id.len();
        if total >= RESPONSE_DATA_CAP {
            break;
        }
    }
    let _ = write!(out, "],\"last\":{}}}", last);
    (200, out)
}

// ---------------------------------------------------------------- main

fn main() {
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.trim().parse().ok())
        .unwrap_or(8080);
    let dir = PathBuf::from(std::env::var("DATA_DIR").unwrap_or_else(|_| ".".to_string()));

    let (core, st) = match open_store(&dir) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("cannot open data in {}: {}", dir.display(), e);
            std::process::exit(1);
        }
    };
    let core = Arc::new(core);
    let (tx, rx) = mpsc::sync_channel::<WriteReq>(1024);
    {
        let c = core.clone();
        thread::Builder::new()
            .name("writer".to_string())
            .spawn(move || writer_loop(c, st, rx))
            .expect("spawn writer");
    }
    let app = Arc::new(App { core, tx });

    let listener = match TcpListener::bind(("127.0.0.1", port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("cannot listen on 127.0.0.1:{}: {}", port, e);
            std::process::exit(1);
        }
    };

    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                let a = app.clone();
                let res = thread::Builder::new()
                    .stack_size(256 * 1024)
                    .spawn(move || serve_conn(a, stream));
                if res.is_err() {
                    // Out of threads: the stream was dropped (closed) with the closure.
                    thread::sleep(Duration::from_millis(5));
                }
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(5));
            }
        }
    }
}
