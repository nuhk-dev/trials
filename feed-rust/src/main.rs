// Change feed: one ordered log of changes, readable since any number.
// std only: append-only CRC-checked log + in-memory hash indexes, long-poll via Condvar.
use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

const MAX_ID_KEY: usize = 200;
const MAX_DATA: usize = 32768;
const MAX_PUT_BODY: u64 = 1 << 20;
const MAX_RM_BODY: u64 = 64 * 1024;
const MAX_PAYLOAD: u64 = 140_000;
const MAX_HDR: usize = 64 * 1024;
const INDEX_EVERY: u64 = 32;
const LOGNAME: &str = "feed.log";

// ---------- crc32 ----------
const CRC_TABLE: [u32; 256] = build_crc_table();
const fn build_crc_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut j = 0;
        while j < 8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
            j += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}

fn crc32(buf: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in buf {
        c = CRC_TABLE[((c ^ (b as u32)) & 0xFF) as usize] ^ (c >> 8);
    }
    !c
}

// ---------- 128-bit FNV-1a over concatenated parts ----------
fn h128(parts: &[&[u8]]) -> u128 {
    let mut h: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58du128;
    for p in parts {
        for &b in *p {
            h ^= b as u128;
            h = h.wrapping_mul(1099511628211u128);
        }
    }
    h
}

fn reqhash(op: u8, id: &[u8], data: &[u8]) -> u128 {
    h128(&[&[op], id, b"\xff", data])
}

// ---------- records ----------
// log record: [u32 payload_len][u32 crc32(payload)][payload]
// payload: [u8 op][u64 n][u16 idlen][id][u16 keylen][key][u32 datalen][data] (data only for put)
struct Rec {
    n: u64,
    op: u8,
    id: Vec<u8>,
    #[allow(dead_code)]
    key: Vec<u8>,
    data: Vec<u8>,
}

fn enc_record(n: u64, op: u8, id: &[u8], key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(24 + id.len() + key.len() + data.len());
    p.push(op);
    p.extend_from_slice(&n.to_le_bytes());
    p.extend_from_slice(&(id.len() as u16).to_le_bytes());
    p.extend_from_slice(id);
    p.extend_from_slice(&(key.len() as u16).to_le_bytes());
    p.extend_from_slice(key);
    if op == 0 {
        p.extend_from_slice(&(data.len() as u32).to_le_bytes());
        p.extend_from_slice(data);
    }
    let mut out = Vec::with_capacity(8 + p.len());
    out.extend_from_slice(&(p.len() as u32).to_le_bytes());
    out.extend_from_slice(&crc32(&p).to_le_bytes());
    out.extend_from_slice(&p);
    out
}

fn dec_payload(p: &[u8]) -> Option<Rec> {
    if p.len() < 9 {
        return None;
    }
    let op = p[0];
    if op > 1 {
        return None;
    }
    let n = u64::from_le_bytes(p[1..9].try_into().ok()?);
    let mut i = 9usize;
    if i + 2 > p.len() {
        return None;
    }
    let il = u16::from_le_bytes(p[i..i + 2].try_into().ok()?) as usize;
    i += 2;
    if i + il > p.len() {
        return None;
    }
    let id = p[i..i + il].to_vec();
    i += il;
    if i + 2 > p.len() {
        return None;
    }
    let kl = u16::from_le_bytes(p[i..i + 2].try_into().ok()?) as usize;
    i += 2;
    if i + kl > p.len() {
        return None;
    }
    let key = p[i..i + kl].to_vec();
    i += kl;
    let mut data = Vec::new();
    if op == 0 {
        if i + 4 > p.len() {
            return None;
        }
        let dl = u32::from_le_bytes(p[i..i + 4].try_into().ok()?) as usize;
        i += 4;
        if i + dl != p.len() {
            return None;
        }
        data = p[i..].to_vec();
    } else if i != p.len() {
        return None;
    }
    if id.is_empty() || key.is_empty() {
        return None;
    }
    Some(Rec { n, op, id, key, data })
}

// ---------- state ----------
struct State {
    file: File,      // write+append handle
    good_len: u64,   // bytes of verified records; anything past is torn and gets truncated
    last: u64,
    key_map: HashMap<u128, (u64, u128)>, // key hash -> (n, request hash)
    live: HashSet<u128>,                 // hashes of ids that exist now
    index: Vec<(u64, u64)>,              // (n, file offset) every INDEX_EVERY records
}

struct App {
    st: Mutex<State>,
    cv: Condvar,
    rf: File, // read-only handle; read_at is position-independent
}

fn lock(app: &App) -> MutexGuard<'_, State> {
    app.st.lock().unwrap_or_else(|e| e.into_inner())
}

fn read_at_exact(f: &File, buf: &mut [u8], off: u64) -> Option<()> {
    let mut done = 0usize;
    while done < buf.len() {
        match f.read_at(&mut buf[done..], off + done as u64) {
            Ok(0) => return None,
            Ok(n) => done += n,
            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    Some(())
}

fn apply(st: &mut State, r: &Rec, off: u64) {
    let kh = h128(&[&r.key]);
    let rh = reqhash(r.op, &r.id, &r.data);
    st.key_map.insert(kh, (r.n, rh));
    let idh = h128(&[&r.id]);
    if r.op == 0 {
        st.live.insert(idh);
    } else {
        st.live.remove(&idh);
    }
    st.last = r.n;
    if r.n % INDEX_EVERY == 1 {
        st.index.push((r.n, off));
    }
}

fn replay(st: &mut State) -> std::io::Result<()> {
    let flen = st.file.metadata()?.len();
    loop {
        if st.good_len + 8 > flen {
            break;
        }
        let mut hdr = [0u8; 8];
        if read_at_exact(&st.file, &mut hdr, st.good_len).is_none() {
            break;
        }
        let plen = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as u64;
        if plen < 9 || plen > MAX_PAYLOAD || st.good_len + 8 + plen > flen {
            break;
        }
        let mut pay = vec![0u8; plen as usize];
        if read_at_exact(&st.file, &mut pay, st.good_len + 8).is_none() {
            break;
        }
        if crc32(&pay) != u32::from_le_bytes(hdr[4..8].try_into().unwrap()) {
            break;
        }
        let rec = match dec_payload(&pay) {
            Some(r) => r,
            None => break,
        };
        if rec.n != st.last + 1 {
            break;
        }
        apply(st, &rec, st.good_len);
        st.good_len += 8 + plen;
    }
    if flen != st.good_len {
        st.file.set_len(st.good_len)?;
        st.file.sync_all()?;
    }
    Ok(())
}

fn boot(dir: &Path) -> std::io::Result<Arc<App>> {
    let path = dir.join(LOGNAME);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .append(true)
        .open(&path)?;
    let mut st = State {
        file,
        good_len: 0,
        last: 0,
        key_map: HashMap::new(),
        live: HashSet::new(),
        index: Vec::new(),
    };
    replay(&mut st)?;
    // best effort: persist the directory entry of a freshly created log
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    let rf = OpenOptions::new().read(true).open(&path)?;
    Ok(Arc::new(App {
        st: Mutex::new(st),
        cv: Condvar::new(),
        rf,
    }))
}

// ---------- HTTP ----------
fn resp(w: &mut TcpStream, code: u16, reason: &str, body: Option<Vec<u8>>) {
    let mut out =
        format!("HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nConnection: close\r\n", code, reason)
            .into_bytes();
    if let Some(b) = &body {
        out.extend_from_slice(format!("Content-Length: {}\r\n", b.len()).as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    if let Some(b) = body {
        out.extend_from_slice(&b);
    }
    let _ = w.write_all(&out);
    let _ = w.flush();
}

fn esc(w: &mut Vec<u8>, s: &str) {
    w.push(b'"');
    for c in s.chars() {
        match c {
            '"' => w.extend_from_slice(b"\\\""),
            '\\' => w.extend_from_slice(b"\\\\"),
            '\n' => w.extend_from_slice(b"\\n"),
            '\r' => w.extend_from_slice(b"\\r"),
            '\t' => w.extend_from_slice(b"\\t"),
            _ => {
                let u = c as u32;
                if u < 0x20 {
                    w.extend_from_slice(format!("\\u{:04x}", u).as_bytes());
                } else {
                    let mut t = [0u8; 4];
                    w.extend_from_slice(c.encode_utf8(&mut t).as_bytes());
                }
            }
        }
    }
    w.push(b'"');
}

fn since_body(changes: &[Rec], last: u64) -> Vec<u8> {
    let mut v = Vec::from(&b"{\"changes\":[".as_slice()[..]);
    for (i, r) in changes.iter().enumerate() {
        if i > 0 {
            v.push(b',');
        }
        v.extend_from_slice(b"{\"n\":");
        v.extend_from_slice(r.n.to_string().as_bytes());
        v.extend_from_slice(b",\"id\":");
        esc(&mut v, &String::from_utf8_lossy(&r.id));
        v.extend_from_slice(b",\"op\":");
        v.extend_from_slice(if r.op == 0 { b"\"put\"" } else { b"\"remove\"" });
        if r.op == 0 {
            v.extend_from_slice(b",\"data\":");
            esc(&mut v, &String::from_utf8_lossy(&r.data));
        }
        v.push(b'}');
    }
    v.extend_from_slice(b"],\"last\":");
    v.extend_from_slice(last.to_string().as_bytes());
    v.push(b'}');
    v
}

// ---------- write path ----------
fn do_add(app: &App, w: &mut TcpStream, op: u8, id: Vec<u8>, key: Vec<u8>, data: Vec<u8>) {
    let kh = h128(&[&key]);
    let rh = reqhash(op, &id, &data);
    let mut st = lock(app);
    if let Some((n, crh)) = st.key_map.get(&kh).copied() {
        drop(st);
        if crh == rh {
            resp(w, 200, "OK", Some(format!("{{\"n\":{}}}", n).into_bytes()));
        } else {
            resp(w, 409, "Conflict", Some(b"{\"error\":\"key conflict\"}".to_vec()));
        }
        return;
    }
    if op == 1 && !st.live.contains(&h128(&[&id])) {
        drop(st);
        resp(w, 404, "Not Found", Some(b"{\"error\":\"no such id\"}".to_vec()));
        return;
    }
    let n = st.last + 1;
    let off = st.good_len;
    let rec = enc_record(n, op, &id, &key, &data);
    let res = st.file.write_all(&rec).and_then(|_| st.file.sync_all());
    if res.is_err() {
        // disk full (or other write error): roll back the torn tail, keep old state.
        let _ = st.file.set_len(st.good_len);
        let _ = st.file.sync_all();
        drop(st);
        resp(w, 507, "Insufficient Storage", Some(b"{\"error\":\"disk full\"}".to_vec()));
        return;
    }
    st.good_len = off + rec.len() as u64;
    st.last = n;
    st.key_map.insert(kh, (n, rh));
    let idh = h128(&[&id]);
    if op == 0 {
        st.live.insert(idh);
    } else {
        st.live.remove(&idh);
    }
    if n % INDEX_EVERY == 1 {
        st.index.push((n, off));
    }
    app.cv.notify_all();
    drop(st);
    resp(w, 200, "OK", Some(format!("{{\"n\":{}}}", n).into_bytes()));
}

// ---------- read path ----------
fn window(st: &State, n: u64) -> (u64, u64) {
    let pos = st.index.partition_point(|&(rn, _)| rn <= n);
    let start = if pos > 0 { st.index[pos - 1].1 } else { 0 };
    (start, st.good_len)
}

fn scan_file(rf: &File, start: u64, bound: u64, n: u64, limit: usize) -> Vec<Rec> {
    let mut out = Vec::new();
    let mut off = start;
    while out.len() < limit {
        if off + 8 > bound {
            break;
        }
        let mut hdr = [0u8; 8];
        if read_at_exact(rf, &mut hdr, off).is_none() {
            break;
        }
        let plen = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as u64;
        if plen < 9 || plen > MAX_PAYLOAD || off + 8 + plen > bound {
            break;
        }
        let mut pay = vec![0u8; plen as usize];
        if read_at_exact(rf, &mut pay, off + 8).is_none() {
            break;
        }
        if crc32(&pay) != u32::from_le_bytes(hdr[4..8].try_into().unwrap()) {
            break;
        }
        let rec = match dec_payload(&pay) {
            Some(r) => r,
            None => break,
        };
        off += 8 + plen;
        if rec.n <= n {
            continue;
        }
        out.push(rec);
    }
    out
}

fn handle_since(app: Arc<App>, w: &mut TcpStream, query: Option<&str>) {
    let Some(q) = query else {
        resp(w, 400, "Bad Request", Some(b"{\"error\":\"n required\"}".to_vec()));
        return;
    };
    let mut n: Option<u64> = None;
    let mut limit: u64 = 100;
    let mut wait_ms: u64 = 0;
    for part in q.split('&') {
        let (k, v) = match part.split_once('=') {
            Some(kv) => kv,
            None => {
                resp(w, 400, "Bad Request", Some(b"{\"error\":\"bad query\"}".to_vec()));
                return;
            }
        };
        let Ok(num) = parse_u64(v) else {
            resp(w, 400, "Bad Request", Some(b"{\"error\":\"bad number\"}".to_vec()));
            return;
        };
        match k {
            "n" => {
                if n.is_some() {
                    resp(w, 400, "Bad Request", Some(b"{\"error\":\"dup n\"}".to_vec()));
                    return;
                }
                n = Some(num);
            }
            "limit" => limit = num,
            "wait_ms" => wait_ms = num,
            _ => {
                resp(w, 400, "Bad Request", Some(b"{\"error\":\"bad param\"}".to_vec()));
                return;
            }
        }
    }
    let Some(n) = n else {
        resp(w, 400, "Bad Request", Some(b"{\"error\":\"n required\"}".to_vec()));
        return;
    };
    if limit < 1 || limit > 1000 || wait_ms > 30000 {
        resp(w, 400, "Bad Request", Some(b"{\"error\":\"bad limit or wait_ms\"}".to_vec()));
        return;
    }
    let limit = limit as usize;

    // first window + scan
    let (start, bound, last) = {
        let st = lock(&app);
        if n > st.last {
            drop(st);
            resp(w, 410, "Gone", Some(b"{\"error\":\"n above feed\"}".to_vec()));
            return;
        }
        let (s, b) = window(&st, n);
        (s, b, st.last)
    };
    let mut changes = scan_file(&app.rf, start, bound, n, limit);
    if changes.is_empty() && wait_ms > 0 {
        let deadline = Instant::now() + Duration::from_millis(wait_ms);
        let mut st = lock(&app);
        while st.last <= n {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let res = app
                .cv
                .wait_timeout(st, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            st = res.0;
        }
        let last = st.last;
        let (s, b) = window(&st, n);
        drop(st);
        changes = scan_file(&app.rf, s, b, n, limit);
        resp(w, 200, "OK", Some(since_body(&changes, last)));
        return;
    }
    resp(w, 200, "OK", Some(since_body(&changes, last)));
}

fn parse_u64(v: &str) -> Result<u64, ()> {
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
        return Err(());
    }
    v.parse::<u64>().map_err(|_| ())
}

fn parse_fields(body: &[u8], want: &[&str]) -> Result<Vec<(String, String)>, ()> {
    let mut p = JP { b: body, i: 0 };
    let fields = p.parse_obj()?;
    for k in want {
        if !fields.iter().any(|(f, _)| f == k) {
            return Err(());
        }
    }
    Ok(fields)
}

fn handle_put(app: Arc<App>, w: &mut TcpStream, body: Vec<u8>) {
    let fields = match parse_fields(&body, &["id", "data", "key"]) {
        Ok(f) => f,
        Err(_) => {
            resp(w, 400, "Bad Request", Some(b"{\"error\":\"bad json\"}".to_vec()));
            return;
        }
    };
    let mut id: Option<String> = None;
    let mut data: Option<String> = None;
    let mut key: Option<String> = None;
    for (k, v) in fields {
        let slot = match k.as_str() {
            "id" => &mut id,
            "data" => &mut data,
            "key" => &mut key,
            _ => {
                resp(w, 400, "Bad Request", Some(b"{\"error\":\"unknown field\"}".to_vec()));
                return;
            }
        };
        if slot.is_some() {
            resp(w, 400, "Bad Request", Some(b"{\"error\":\"dup field\"}".to_vec()));
            return;
        }
        *slot = Some(v);
    }
    let (Some(id), Some(data), Some(key)) = (id, data, key) else {
        resp(w, 400, "Bad Request", Some(b"{\"error\":\"missing field\"}".to_vec()));
        return;
    };
    if data.chars().count() > MAX_DATA {
        resp(w, 413, "Payload Too Large", Some(b"{\"error\":\"data too long\"}".to_vec()));
        return;
    }
    if id.is_empty()
        || key.is_empty()
        || id.chars().count() > MAX_ID_KEY
        || key.chars().count() > MAX_ID_KEY
    {
        resp(w, 400, "Bad Request", Some(b"{\"error\":\"bad id or key\"}".to_vec()));
        return;
    }
    do_add(&app, w, 0, id.into_bytes(), key.into_bytes(), data.into_bytes());
}

fn handle_remove(app: Arc<App>, w: &mut TcpStream, body: Vec<u8>) {
    let fields = match parse_fields(&body, &["id", "key"]) {
        Ok(f) => f,
        Err(_) => {
            resp(w, 400, "Bad Request", Some(b"{\"error\":\"bad json\"}".to_vec()));
            return;
        }
    };
    let mut id: Option<String> = None;
    let mut key: Option<String> = None;
    for (k, v) in fields {
        let slot = match k.as_str() {
            "id" => &mut id,
            "key" => &mut key,
            _ => {
                resp(w, 400, "Bad Request", Some(b"{\"error\":\"unknown field\"}".to_vec()));
                return;
            }
        };
        if slot.is_some() {
            resp(w, 400, "Bad Request", Some(b"{\"error\":\"dup field\"}".to_vec()));
            return;
        }
        *slot = Some(v);
    }
    let (Some(id), Some(key)) = (id, key) else {
        resp(w, 400, "Bad Request", Some(b"{\"error\":\"missing field\"}".to_vec()));
        return;
    };
    if id.is_empty() || key.is_empty() || id.chars().count() > MAX_ID_KEY || key.chars().count() > MAX_ID_KEY {
        resp(w, 400, "Bad Request", Some(b"{\"error\":\"bad id or key\"}".to_vec()));
        return;
    }
    do_add(&app, w, 1, id.into_bytes(), key.into_bytes(), Vec::new());
}

// ---------- connection ----------
fn read_line<R: Read>(r: &mut BufReader<R>, buf: &mut Vec<u8>, max: usize) -> bool {
    loop {
        match r.read_until(b'\n', buf) {
            Ok(0) => return false,
            Ok(_) => {
                if buf.len() > max {
                    return false;
                }
                return true;
            }
            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
    }
}

fn read_body(
    r: &mut BufReader<TcpStream>,
    w: &mut TcpStream,
    cl: Option<u64>,
    max: u64,
    over_code: u16,
) -> Option<Vec<u8>> {
    let x = match cl {
        None => {
            resp(w, 400, "Bad Request", Some(b"{\"error\":\"need content-length\"}".to_vec()));
            return None;
        }
        Some(x) if x > max => {
            let (code, reason) = if over_code == 413 {
                (413u16, "Payload Too Large")
            } else {
                (400u16, "Bad Request")
            };
            resp(w, code, reason, Some(b"{\"error\":\"body too large\"}".to_vec()));
            return None;
        }
        Some(x) => x,
    };
    let mut v = vec![0u8; x as usize];
    match r.read_exact(&mut v) {
        Ok(()) => Some(v),
        Err(_) => {
            resp(w, 400, "Bad Request", Some(b"{\"error\":\"short body\"}".to_vec()));
            None
        }
    }
}

fn serve(app: Arc<App>, conn: TcpStream) {
    let _ = conn.set_nodelay(true);
    let _ = conn.set_read_timeout(Some(Duration::from_secs(60)));
    let _ = conn.set_write_timeout(Some(Duration::from_secs(30)));
    let mut w = match conn.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut r = BufReader::new(conn);

    let mut line = Vec::with_capacity(256);
    if !read_line(&mut r, &mut line, 8192) {
        return;
    }
    let req = String::from_utf8_lossy(&line).into_owned();
    let mut it = req.split_whitespace();
    let (method, target, proto) = match (it.next(), it.next(), it.next()) {
        (Some(m), Some(t), Some(p)) => (m.to_string(), t.to_string(), p.to_string()),
        _ => {
            resp(&mut w, 400, "Bad Request", Some(b"{\"error\":\"bad request line\"}".to_vec()));
            return;
        }
    };
    if !proto.starts_with("HTTP/") {
        resp(&mut w, 400, "Bad Request", Some(b"{\"error\":\"bad protocol\"}".to_vec()));
        return;
    }

    let mut cl: Option<u64> = None;
    let mut has_te = false;
    let mut hdr_bytes = line.len();
    loop {
        let mut hl = Vec::new();
        if !read_line(&mut r, &mut hl, MAX_HDR) {
            resp(&mut w, 400, "Bad Request", Some(b"{\"error\":\"bad headers\"}".to_vec()));
            return;
        }
        hdr_bytes += hl.len();
        if hdr_bytes > MAX_HDR {
            resp(&mut w, 400, "Bad Request", Some(b"{\"error\":\"headers too big\"}".to_vec()));
            return;
        }
        if hl == b"\r\n" || hl == b"\n" {
            break;
        }
        let lower = String::from_utf8_lossy(&hl).into_owned().to_ascii_lowercase();
        if let Some(v) = lower.strip_prefix("content-length:") {
            if cl.is_some() {
                resp(&mut w, 400, "Bad Request", Some(b"{\"error\":\"dup content-length\"}".to_vec()));
                return;
            }
            match v.trim().parse::<u64>() {
                Ok(x) => cl = Some(x),
                Err(_) => {
                    resp(&mut w, 400, "Bad Request", Some(b"{\"error\":\"bad content-length\"}".to_vec()));
                    return;
                }
            }
        }
        if lower.starts_with("transfer-encoding:") {
            has_te = true;
        }
    }

    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q.to_string())),
        None => (target.as_str(), None),
    };

    let known = path == "/put" || path == "/remove" || path == "/since";
    if !known {
        resp(&mut w, 404, "Not Found", Some(b"{\"error\":\"no such path\"}".to_vec()));
        return;
    }
    let need: &str = if path == "/since" { "GET" } else { "POST" };
    if method != need {
        resp(&mut w, 405, "Method Not Allowed", Some(b"{\"error\":\"wrong method\"}".to_vec()));
        return;
    }

    match path {
        "/put" => {
            if has_te {
                resp(&mut w, 400, "Bad Request", Some(b"{\"error\":\"no chunked\"}".to_vec()));
                return;
            }
            let body = match read_body(&mut r, &mut w, cl, MAX_PUT_BODY, 413) {
                Some(b) => b,
                None => return,
            };
            handle_put(app, &mut w, body);
        }
        "/remove" => {
            if has_te {
                resp(&mut w, 400, "Bad Request", Some(b"{\"error\":\"no chunked\"}".to_vec()));
                return;
            }
            let body = match read_body(&mut r, &mut w, cl, MAX_RM_BODY, 400) {
                Some(b) => b,
                None => return,
            };
            handle_remove(app, &mut w, body);
        }
        _ => handle_since(app, &mut w, query.as_deref()),
    }
}

fn main() {
    let port: u16 = std::env::var("PORT").ok().and_then(|s| s.parse().ok()).unwrap_or(8080);
    let dir = std::env::var("DATA_DIR").unwrap_or_else(|_| ".".to_string());
    let dpath = PathBuf::from(&dir);
    if let Err(e) = std::fs::create_dir_all(&dpath) {
        eprintln!("data dir: {e}");
        std::process::exit(1);
    }
    let app = match boot(&dpath) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("boot: {e}");
            std::process::exit(1);
        }
    };
    let listener = match TcpListener::bind(("127.0.0.1", port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("bind: {e}");
            std::process::exit(1);
        }
    };
    eprintln!("feed-rust on 127.0.0.1:{} dir {}", port, dir);
    for c in listener.incoming() {
        match c {
            Ok(c) => {
                let a = app.clone();
                if thread::Builder::new()
                    .stack_size(256 * 1024)
                    .spawn(move || serve(a, c))
                    .is_err()
                {
                    thread::sleep(Duration::from_millis(10));
                }
            }
            Err(_) => thread::sleep(Duration::from_millis(10)),
        }
    }
}

// ---------- minimal strict JSON (flat objects, string values) ----------
struct JP<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> JP<'a> {
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }
    fn get(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }
    fn parse_obj(&mut self) -> Result<Vec<(String, String)>, ()> {
        self.ws();
        if self.get() != Some(b'{') {
            return Err(());
        }
        self.i += 1;
        self.ws();
        let mut out = Vec::new();
        if self.get() == Some(b'}') {
            self.i += 1;
            self.ws();
            if self.i != self.b.len() {
                return Err(());
            }
            return Ok(out);
        }
        loop {
            self.ws();
            if self.get() != Some(b'"') {
                return Err(());
            }
            let k = self.pstr()?;
            self.ws();
            if self.get() != Some(b':') {
                return Err(());
            }
            self.i += 1;
            self.ws();
            let v = self.pstr()?;
            out.push((k, v));
            self.ws();
            match self.get() {
                Some(b',') => {
                    self.i += 1;
                }
                Some(b'}') => {
                    self.i += 1;
                    break;
                }
                _ => return Err(()),
            }
        }
        self.ws();
        if self.i != self.b.len() {
            return Err(());
        }
        Ok(out)
    }
    fn pstr(&mut self) -> Result<String, ()> {
        // self.b[self.i] == b'"'
        self.i += 1;
        let mut buf: Vec<u8> = Vec::new();
        loop {
            if self.i >= self.b.len() {
                return Err(());
            }
            let c = self.b[self.i];
            self.i += 1;
            match c {
                b'"' => break,
                b'\\' => {
                    if self.i >= self.b.len() {
                        return Err(());
                    }
                    let e = self.b[self.i];
                    self.i += 1;
                    match e {
                        b'"' => buf.push(b'"'),
                        b'\\' => buf.push(b'\\'),
                        b'/' => buf.push(b'/'),
                        b'b' => buf.push(8u8),
                        b'f' => buf.push(12u8),
                        b'n' => buf.push(b'\n'),
                        b'r' => buf.push(b'\r'),
                        b't' => buf.push(b'\t'),
                        b'u' => {
                            let cp = self.hex4()?;
                            if (0xD800..0xDC00).contains(&cp) {
                                if self.get() != Some(b'\\') {
                                    return Err(());
                                }
                                self.i += 1;
                                if self.get() != Some(b'u') {
                                    return Err(());
                                }
                                self.i += 1;
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return Err(());
                                }
                                let cp2 = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                                push_utf8(&mut buf, cp2)?;
                            } else {
                                if (0xDC00..0xE000).contains(&cp) {
                                    return Err(());
                                }
                                push_utf8(&mut buf, cp)?;
                            }
                        }
                        _ => return Err(()),
                    }
                }
                _ => {
                    if c < 0x20 {
                        return Err(());
                    }
                    buf.push(c);
                }
            }
        }
        String::from_utf8(buf).map_err(|_| ())
    }
    fn hex4(&mut self) -> Result<u32, ()> {
        if self.i + 4 > self.b.len() {
            return Err(());
        }
        let mut v = 0u32;
        for _ in 0..4 {
            let c = self.b[self.i];
            self.i += 1;
            let d = match c {
                b'0'..=b'9' => (c - b'0') as u32,
                b'a'..=b'f' => (c - b'a' + 10) as u32,
                b'A'..=b'F' => (c - b'A' + 10) as u32,
                _ => return Err(()),
            };
            v = v * 16 + d;
        }
        Ok(v)
    }
}

fn push_utf8(buf: &mut Vec<u8>, cp: u32) -> Result<(), ()> {
    let c = char::from_u32(cp).ok_or(())?;
    let mut t = [0u8; 4];
    buf.extend_from_slice(c.encode_utf8(&mut t).as_bytes());
    Ok(())
}

#[cfg(test)]
mod unit {
    use super::*;

    #[test]
    fn crc_known() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn rec_roundtrip() {
        let rec = enc_record(7, 0, b"abc", b"k1", b"hello");
        let p = &rec[8..];
        let d = dec_payload(p).unwrap();
        assert_eq!(d.n, 7);
        assert_eq!(d.id, b"abc");
        assert_eq!(d.key, b"k1");
        assert_eq!(d.data, b"hello");
        let rec = enc_record(8, 1, b"abc", b"k1", b"");
        let p = &rec[8..];
        let d = dec_payload(p).unwrap();
        assert_eq!(d.op, 1);
        assert!(d.data.is_empty());
    }

    #[test]
    fn json_strict() {
        let f = JP { b: b"{\"id\":\"a\",\"data\":\"b\",\"key\":\"c\"}", i: 0 }
            .parse_obj()
            .unwrap();
        assert_eq!(f.len(), 3);
        assert!(JP { b: b"{\"id\":1}", i: 0 }.parse_obj().is_err());
        assert!(JP { b: b"{\"id\":\"a\",}", i: 0 }.parse_obj().is_err());
        // empty object parses (no fields) but fails the required-field check later
        assert!(JP { b: b"{}", i: 0 }.parse_obj().unwrap().is_empty());
        let f = JP { b: b"  { \"id\" : \"a\" } ", i: 0 }.parse_obj().unwrap();
        assert_eq!(f[0], ("id".to_string(), "a".to_string()));
        // escapes
        let f = JP { b: b"{\"id\":\"a\\\"b\\\\c\\nd\"}", i: 0 }.parse_obj().unwrap();
        assert_eq!(f[0].1, "a\"b\\c\nd");
        // surrogate pair -> emoji
        let f = JP { b: b"{\"id\":\"\\ud83d\\ude00\"}", i: 0 }.parse_obj().unwrap();
        assert_eq!(f[0].1, "😀");
        assert!(JP { b: b"{\"id\":\"\\ud800\"}", i: 0 }.parse_obj().is_err());
        assert!(JP { b: b"{\"id\":\"x\"} ", i: 0 }.parse_obj().is_ok()); // trailing ws allowed
        assert!(JP { b: b"{\"id\":\"x\"} y", i: 0 }.parse_obj().is_err()); // trailing garbage not
    }

    #[test]
    fn parse_num() {
        assert_eq!(parse_u64("0"), Ok(0));
        assert_eq!(parse_u64("123"), Ok(123));
        assert!(parse_u64("").is_err());
        assert!(parse_u64("1a").is_err());
        assert!(parse_u64("-1").is_err());
        assert!(parse_u64("99999999999999999999999999").is_err());
    }
}
