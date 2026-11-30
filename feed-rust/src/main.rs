use std::collections::{HashMap, HashSet};
use std::env;
use std::fs::{File, OpenOptions};
use std::io::{BufReader, Read};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::json;
use tiny_http::{Header, Method, Request, Response, Server, StatusCode};

const MAGIC: u32 = 0x4645_4544;
const HEADER_LEN: u64 = 16;
const MAX_PAYLOAD: u32 = 1 << 20;
const MAX_BODY: usize = 1 << 20;
const MAX_NAME_CHARS: usize = 200;
const MAX_DATA_CHARS: usize = 32768;

const OP_PUT: u8 = 0;
const OP_REMOVE: u8 = 1;

/// Index entry for one change. The bytes themselves stay on disk.
#[derive(Clone, Copy)]
struct Meta {
    off: u64,
    len: u32,
}

#[derive(Clone, Copy)]
struct KeyEntry {
    n: u64,
    req: u64,
}

struct State {
    /// End of the last fully committed record.
    log_len: u64,
    /// Highest change number in the feed (0 when empty).
    last: u64,
    meta: Vec<Meta>,
    /// key hash -> (first n, request fingerprint)
    keys: HashMap<u128, KeyEntry>,
    /// id hash of every id that currently exists
    live: HashSet<u128>,
}

struct Shared {
    file: Arc<File>,
    /// Serialises writers (including their fsync); readers never take it.
    write: Mutex<()>,
    state: Mutex<State>,
    cond: Condvar,
}

enum Outcome {
    Done(u64),
    Conflict,
    NotFound,
    Full,
}

enum BodyErr {
    TooLarge,
    Io,
}

fn checksum(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// Deterministic 128-bit hash of a sequence of length-prefixed parts.
fn hash_parts(parts: &[&[u8]]) -> u128 {
    const P1: u64 = 0x0000_0100_0000_01b3;
    const P2: u64 = 0x9e37_79b1_85eb_ca87;
    let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
    let mut h2: u64 = 0x8422_2325_cbf2_9ce4;
    for part in parts {
        let len = (part.len() as u64).to_le_bytes();
        for &b in len.iter() {
            h1 ^= b as u64;
            h1 = h1.wrapping_mul(P1);
            h2 ^= b as u64;
            h2 = h2.wrapping_mul(P2);
        }
        for &b in part.iter() {
            h1 ^= b as u64;
            h1 = h1.wrapping_mul(P1);
            h2 ^= b as u64;
            h2 = h2.wrapping_mul(P2);
        }
    }
    ((h1 as u128) << 64) | (h2 as u128)
}

fn key_hash(key: &str) -> u128 {
    hash_parts(&[&b"key"[..], key.as_bytes()])
}

fn id_hash_bytes(bytes: &[u8]) -> u128 {
    hash_parts(&[&b"id"[..], bytes])
}

fn id_hash(id: &str) -> u128 {
    id_hash_bytes(id.as_bytes())
}

fn req_hash_put(id: &str, data: &str) -> u64 {
    hash_parts(&[&b"put"[..], id.as_bytes(), data.as_bytes()]) as u64
}

fn req_hash_remove(id: &str) -> u64 {
    hash_parts(&[&b"remove"[..], id.as_bytes()]) as u64
}

fn encode_record(op: u8, n: u64, kh: u128, rh: u64, id: &str, data: &str) -> Vec<u8> {
    let data_len = if op == OP_PUT { data.len() } else { 0 };
    let mut p = Vec::with_capacity(1 + 8 + 16 + 8 + 4 + id.len() + 4 + data_len);
    p.push(op);
    p.extend_from_slice(&n.to_le_bytes());
    p.extend_from_slice(&kh.to_le_bytes());
    p.extend_from_slice(&rh.to_le_bytes());
    p.extend_from_slice(&(id.len() as u32).to_le_bytes());
    p.extend_from_slice(id.as_bytes());
    p.extend_from_slice(&(data_len as u32).to_le_bytes());
    if op == OP_PUT {
        p.extend_from_slice(data.as_bytes());
    }
    p
}

struct Rec {
    op: u8,
    n: u64,
    key: u128,
    req: u64,
    id: String,
    data: String,
}

/// Allocation-free parse used while replaying the log at startup.
struct Scan<'a> {
    op: u8,
    n: u64,
    key: u128,
    req: u64,
    id: &'a [u8],
}

fn take<'a>(p: &'a [u8], i: &mut usize, n: usize) -> Option<&'a [u8]> {
    let start = *i;
    let end = start.checked_add(n)?;
    if end > p.len() {
        return None;
    }
    *i = end;
    Some(&p[start..end])
}

fn scan_record(p: &[u8]) -> Option<Scan<'_>> {
    let mut i = 0usize;
    let op = take(p, &mut i, 1)?[0];
    if op != OP_PUT && op != OP_REMOVE {
        return None;
    }
    let n = u64::from_le_bytes(take(p, &mut i, 8)?.try_into().ok()?);
    let key = u128::from_le_bytes(take(p, &mut i, 16)?.try_into().ok()?);
    let req = u64::from_le_bytes(take(p, &mut i, 8)?.try_into().ok()?);
    let il = u32::from_le_bytes(take(p, &mut i, 4)?.try_into().ok()?) as usize;
    let id = take(p, &mut i, il)?;
    let dl = u32::from_le_bytes(take(p, &mut i, 4)?.try_into().ok()?) as usize;
    let _data = take(p, &mut i, dl)?;
    if i != p.len() {
        return None;
    }
    if op == OP_REMOVE && dl != 0 {
        return None;
    }
    Some(Scan { op, n, key, req, id })
}

fn decode_record(p: &[u8]) -> Option<Rec> {
    let mut i = 0usize;
    let op = take(p, &mut i, 1)?[0];
    if op != OP_PUT && op != OP_REMOVE {
        return None;
    }
    let n = u64::from_le_bytes(take(p, &mut i, 8)?.try_into().ok()?);
    let key = u128::from_le_bytes(take(p, &mut i, 16)?.try_into().ok()?);
    let req = u64::from_le_bytes(take(p, &mut i, 8)?.try_into().ok()?);
    let il = u32::from_le_bytes(take(p, &mut i, 4)?.try_into().ok()?) as usize;
    let idb = take(p, &mut i, il)?;
    let dl = u32::from_le_bytes(take(p, &mut i, 4)?.try_into().ok()?) as usize;
    let db = take(p, &mut i, dl)?;
    if i != p.len() {
        return None;
    }
    if op == OP_REMOVE && dl != 0 {
        return None;
    }
    let id = String::from_utf8(idb.to_vec()).ok()?;
    let data = String::from_utf8(db.to_vec()).ok()?;
    Some(Rec { op, n, key, req, id, data })
}

fn open_feed(dir: &str) -> std::io::Result<Arc<Shared>> {
    let path = Path::new(dir).join("feed.log");
    let existed = path.exists();
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .open(&path)?;
    if !existed {
        // Make the new file and its directory entry durable before anything is acknowledged.
        let _ = file.sync_all();
        if let Ok(d) = File::open(dir) {
            let _ = d.sync_all();
        }
    }

    let file_len = file.metadata()?.len();
    let mut reader = BufReader::with_capacity(1 << 20, file.try_clone()?);
    let mut state = State {
        log_len: 0,
        last: 0,
        meta: Vec::new(),
        keys: HashMap::new(),
        live: HashSet::new(),
    };

    let mut off: u64 = 0;
    let mut expected: u64 = 1;
    let mut truncate_to: Option<u64> = None;
    let mut hdr = [0u8; 16];
    let mut payload: Vec<u8> = Vec::new();

    loop {
        if off == file_len {
            break;
        }
        if file_len - off < HEADER_LEN {
            truncate_to = Some(off);
            break;
        }
        if reader.read_exact(&mut hdr).is_err() {
            truncate_to = Some(off);
            break;
        }
        let magic = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
        let plen = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
        let crc = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
        let need = match off
            .checked_add(HEADER_LEN)
            .and_then(|x| x.checked_add(plen as u64))
        {
            Some(x) => x,
            None => {
                truncate_to = Some(off);
                break;
            }
        };
        if magic != MAGIC || plen > MAX_PAYLOAD || need > file_len {
            truncate_to = Some(off);
            break;
        }
        payload.resize(plen as usize, 0);
        if reader.read_exact(&mut payload).is_err() {
            truncate_to = Some(off);
            break;
        }
        if checksum(&payload) != crc {
            truncate_to = Some(off);
            break;
        }
        let rec = match scan_record(&payload) {
            Some(r) => r,
            None => {
                truncate_to = Some(off);
                break;
            }
        };
        if rec.n != expected {
            truncate_to = Some(off);
            break;
        }
        state.meta.push(Meta {
            off: off + HEADER_LEN,
            len: plen,
        });
        state.keys.insert(rec.key, KeyEntry { n: rec.n, req: rec.req });
        if rec.op == OP_PUT {
            state.live.insert(id_hash_bytes(rec.id));
        } else {
            state.live.remove(&id_hash_bytes(rec.id));
        }
        expected += 1;
        off = need;
    }

    if let Some(t) = truncate_to {
        // Discard a torn / partial tail left by a power loss.
        file.set_len(t)?;
        file.sync_data()?;
        off = t;
    }

    state.log_len = off;
    state.last = expected - 1;

    Ok(Arc::new(Shared {
        file: Arc::new(file),
        write: Mutex::new(()),
        state: Mutex::new(state),
        cond: Condvar::new(),
    }))
}

fn lock_state(shared: &Shared) -> MutexGuard<'_, State> {
    shared.state.lock().unwrap_or_else(|e| e.into_inner())
}

fn build_frame(payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(16 + payload.len());
    frame.extend_from_slice(&MAGIC.to_le_bytes());
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(&checksum(payload).to_le_bytes());
    frame.extend_from_slice(payload);
    frame
}

/// Append and force to disk. Called with `shared.write` held, so `off` is stable.
fn write_frame(shared: &Shared, off: u64, frame: &[u8]) -> Result<(), ()> {
    let file = &shared.file;
    let cur = file.metadata().map_err(|_| ())?.len();
    if cur < off {
        return Err(());
    }
    if cur > off && file.set_len(off).is_err() {
        return Err(());
    }
    if file.write_all_at(frame, off).is_err() {
        let _ = file.set_len(off);
        let _ = file.sync_data();
        return Err(());
    }
    if file.sync_data().is_err() {
        let _ = file.set_len(off);
        let _ = file.sync_data();
        return Err(());
    }
    Ok(())
}

fn do_put(shared: &Shared, id: &str, data: &str, kh: u128, rh: u64) -> Outcome {
    let _writer = shared.write.lock().unwrap_or_else(|e| e.into_inner());

    let (n, off) = {
        let st = lock_state(shared);
        if let Some(e) = st.keys.get(&kh).copied() {
            if e.req == rh {
                return Outcome::Done(e.n);
            }
            return Outcome::Conflict;
        }
        (st.last + 1, st.log_len)
    };

    let payload = encode_record(OP_PUT, n, kh, rh, id, data);
    let frame = build_frame(&payload);
    if write_frame(shared, off, &frame).is_err() {
        return Outcome::Full;
    }

    let mut st = lock_state(shared);
    st.log_len = off + frame.len() as u64;
    st.last = n;
    st.meta.push(Meta {
        off: off + HEADER_LEN,
        len: payload.len() as u32,
    });
    st.keys.insert(kh, KeyEntry { n, req: rh });
    st.live.insert(id_hash(id));
    shared.cond.notify_all();
    Outcome::Done(n)
}

fn do_remove(shared: &Shared, id: &str, kh: u128, rh: u64) -> Outcome {
    let _writer = shared.write.lock().unwrap_or_else(|e| e.into_inner());

    let (n, off) = {
        let st = lock_state(shared);
        if let Some(e) = st.keys.get(&kh).copied() {
            if e.req == rh {
                return Outcome::Done(e.n);
            }
            return Outcome::Conflict;
        }
        if !st.live.contains(&id_hash(id)) {
            // A 404 writes nothing, so the key stays unused.
            return Outcome::NotFound;
        }
        (st.last + 1, st.log_len)
    };

    let payload = encode_record(OP_REMOVE, n, kh, rh, id, "");
    let frame = build_frame(&payload);
    if write_frame(shared, off, &frame).is_err() {
        return Outcome::Full;
    }

    let mut st = lock_state(shared);
    st.log_len = off + frame.len() as u64;
    st.last = n;
    st.meta.push(Meta {
        off: off + HEADER_LEN,
        len: payload.len() as u32,
    });
    st.keys.insert(kh, KeyEntry { n, req: rh });
    st.live.remove(&id_hash(id));
    shared.cond.notify_all();
    Outcome::Done(n)
}

fn valid_name(s: &str) -> bool {
    let mut count = 0usize;
    for _ in s.chars() {
        count += 1;
        if count > MAX_NAME_CHARS {
            return false;
        }
    }
    count > 0
}

fn read_body(req: &mut Request) -> Result<Vec<u8>, BodyErr> {
    let mut buf = Vec::new();
    let mut r = req.as_reader().take((MAX_BODY as u64) + 1);
    r.read_to_end(&mut buf).map_err(|_| BodyErr::Io)?;
    if buf.len() > MAX_BODY {
        Err(BodyErr::TooLarge)
    } else {
        Ok(buf)
    }
}

fn outcome_response(out: Outcome) -> (u16, String) {
    match out {
        Outcome::Done(n) => (200, json!({ "n": n }).to_string()),
        Outcome::Conflict => (409, err_body("conflict")),
        Outcome::NotFound => (404, err_body("not found")),
        Outcome::Full => (507, err_body("insufficient storage")),
    }
}

#[derive(Deserialize)]
struct PutBody {
    id: String,
    data: String,
    key: String,
}

#[derive(Deserialize)]
struct RemoveBody {
    id: String,
    key: String,
}

fn handle_put(mut req: Request, shared: Arc<Shared>) {
    let raw = match read_body(&mut req) {
        Ok(b) => b,
        Err(BodyErr::TooLarge) => {
            respond(req, 413, err_body("body too large"));
            return;
        }
        Err(BodyErr::Io) => {
            respond(req, 400, err_body("bad request"));
            return;
        }
    };
    let body: PutBody = match serde_json::from_slice(&raw) {
        Ok(b) => b,
        Err(_) => {
            respond(req, 400, err_body("bad request"));
            return;
        }
    };
    if !valid_name(&body.id) || !valid_name(&body.key) {
        respond(req, 400, err_body("bad request"));
        return;
    }
    if body.data.chars().count() > MAX_DATA_CHARS {
        respond(req, 413, err_body("data too long"));
        return;
    }
    let kh = key_hash(&body.key);
    let rh = req_hash_put(&body.id, &body.data);
    let out = do_put(&shared, &body.id, &body.data, kh, rh);
    let (status, text) = outcome_response(out);
    respond(req, status, text);
}

fn handle_remove(mut req: Request, shared: Arc<Shared>) {
    let raw = match read_body(&mut req) {
        Ok(b) => b,
        Err(BodyErr::TooLarge) => {
            respond(req, 400, err_body("bad request"));
            return;
        }
        Err(BodyErr::Io) => {
            respond(req, 400, err_body("bad request"));
            return;
        }
    };
    let body: RemoveBody = match serde_json::from_slice(&raw) {
        Ok(b) => b,
        Err(_) => {
            respond(req, 400, err_body("bad request"));
            return;
        }
    };
    if !valid_name(&body.id) || !valid_name(&body.key) {
        respond(req, 400, err_body("bad request"));
        return;
    }
    let kh = key_hash(&body.key);
    let rh = req_hash_remove(&body.id);
    let out = do_remove(&shared, &body.id, kh, rh);
    let (status, text) = outcome_response(out);
    respond(req, status, text);
}

fn parse_u64(s: &str) -> Result<u64, ()> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(());
    }
    s.parse::<u64>().map_err(|_| ())
}

fn parse_u128(s: &str) -> Result<u128, ()> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(());
    }
    s.parse::<u128>().map_err(|_| ())
}

fn parse_since_query(q: &str) -> Result<(u128, u64, u64), ()> {
    let mut n: Option<u128> = None;
    let mut limit: Option<u64> = None;
    let mut wait: Option<u64> = None;
    if !q.is_empty() {
        for part in q.split('&') {
            if part.is_empty() {
                return Err(());
            }
            let (k, v) = part.split_once('=').ok_or(())?;
            match k {
                "n" => {
                    if n.is_some() {
                        return Err(());
                    }
                    n = Some(parse_u128(v)?);
                }
                "limit" => {
                    if limit.is_some() {
                        return Err(());
                    }
                    limit = Some(parse_u64(v)?);
                }
                "wait_ms" => {
                    if wait.is_some() {
                        return Err(());
                    }
                    wait = Some(parse_u64(v)?);
                }
                _ => {}
            }
        }
    }
    let n = n.ok_or(())?;
    let limit = limit.unwrap_or(100);
    if !(1..=1000).contains(&limit) {
        return Err(());
    }
    let wait = wait.unwrap_or(0);
    if wait > 30000 {
        return Err(());
    }
    Ok((n, limit, wait))
}

fn handle_since(req: Request, shared: Arc<Shared>, query: &str) {
    let (n, limit, wait_ms) = match parse_since_query(query) {
        Ok(v) => v,
        Err(()) => {
            respond(req, 400, err_body("bad request"));
            return;
        }
    };

    let deadline = Instant::now() + Duration::from_millis(wait_ms);
    let mut st = lock_state(&shared);

    if n > st.last as u128 {
        drop(st);
        respond(req, 410, err_body("gone"));
        return;
    }
    let n = n as u64;

    loop {
        if st.last > n {
            break;
        }
        if wait_ms == 0 {
            break;
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let left = deadline - now;
        match shared.cond.wait_timeout(st, left) {
            Ok((guard, _)) => st = guard,
            Err(e) => st = e.into_inner().0,
        }
    }

    let last = st.last;
    let end = if last > n {
        std::cmp::min(last, n.saturating_add(limit))
    } else {
        n
    };
    let metas: Vec<Meta> = if end > n {
        st.meta[(n as usize)..(end as usize)].to_vec()
    } else {
        Vec::new()
    };
    drop(st);

    let mut out = String::with_capacity(32 + metas.len() * 64);
    out.push_str("{\"changes\":[");
    let mut first = true;
    for m in metas {
        let mut buf = vec![0u8; m.len as usize];
        if shared.file.read_exact_at(&mut buf, m.off).is_err() {
            respond(req, 500, err_body("internal error"));
            return;
        }
        let rec = match decode_record(&buf) {
            Some(r) => r,
            None => {
                respond(req, 500, err_body("internal error"));
                return;
            }
        };
        let v = if rec.op == OP_PUT {
            json!({ "n": rec.n, "id": rec.id, "op": "put", "data": rec.data })
        } else {
            json!({ "n": rec.n, "id": rec.id, "op": "remove" })
        };
        if !first {
            out.push(',');
        }
        first = false;
        out.push_str(&v.to_string());
    }
    out.push_str("],\"last\":");
    out.push_str(&last.to_string());
    out.push('}');
    respond(req, 200, out);
}

fn err_body(msg: &str) -> String {
    json!({ "error": msg }).to_string()
}

fn respond(req: Request, status: u16, body: String) {
    let content_type = match Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]) {
        Ok(h) => h,
        Err(_) => return,
    };
    let response = Response::from_string(body)
        .with_status_code(StatusCode::from(status))
        .with_header(content_type);
    let _ = req.respond(response);
}

fn handle(req: Request, shared: Arc<Shared>) {
    let url = req.url().to_string();
    let (path, query) = match url.split_once('?') {
        Some((p, q)) => (p, q),
        None => (url.as_str(), ""),
    };
    match path {
        "/put" => {
            if req.method() != &Method::Post {
                respond(req, 405, err_body("method not allowed"));
                return;
            }
            handle_put(req, shared);
        }
        "/remove" => {
            if req.method() != &Method::Post {
                respond(req, 405, err_body("method not allowed"));
                return;
            }
            handle_remove(req, shared);
        }
        "/since" => {
            if req.method() != &Method::Get {
                respond(req, 405, err_body("method not allowed"));
                return;
            }
            handle_since(req, shared, query);
        }
        _ => respond(req, 404, err_body("not found")),
    }
}

fn main() {
    let port = match env::var("PORT") {
        Ok(v) => v,
        Err(_) => {
            eprintln!("PORT is required");
            std::process::exit(2);
        }
    };
    let data_dir = match env::var("DATA_DIR") {
        Ok(v) => v,
        Err(_) => {
            eprintln!("DATA_DIR is required");
            std::process::exit(2);
        }
    };
    let shared = match open_feed(&data_dir) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("failed to open feed: {}", e);
            std::process::exit(1);
        }
    };
    let addr = format!("127.0.0.1:{}", port);
    let mut server = match Server::http(addr.as_str()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("failed to listen on {}: {}", addr, e);
            std::process::exit(1);
        }
    };
    loop {
        match server.recv() {
            Ok(req) => {
                let sh = shared.clone();
                let _ = thread::Builder::new()
                    .stack_size(256 * 1024)
                    .spawn(move || handle(req, sh));
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(10));
            }
        }
    }
}
