// Fan-out WebSocket pub/sub service. Pure std, no external crates.
//
// Design (see NOTES.md):
// - One hub lock serializes publishes, sub/unsub, closes and stats.
// - Each client owns a bounded FIFO outbox; a per-client writer thread drains it.
//   Publishes only push into outboxes (never block), so a slow client cannot
//   delay a publisher or another client. Overflow => close(1013) + kill.
// - A per-client watchdog pings (<=3s), closes idle clients (10s + 3s), and
//   force-shuts-down sockets when a close cannot be flushed (kills the writer's
//   blocked write).

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// ------------------------------------------------------------------ globals

static SHUTDOWN: AtomicBool = AtomicBool::new(false);
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

extern "C" {
    fn signal(signum: i32, handler: usize) -> usize;
}
extern "C" fn on_signal(_sig: i32) {
    SHUTDOWN.store(true, Relaxed);
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

// ------------------------------------------------------------------ sha1

fn sha1(input: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let ml = (input.len() as u64).wrapping_mul(8);
    let mut msg = input.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&ml.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for i in 0..80 {
            let (f, k) = if i < 20 {
                ((b & c) | ((!b) & d), 0x5A827999u32)
            } else if i < 40 {
                (b ^ c ^ d, 0x6ED9EBA1)
            } else if i < 60 {
                ((b & c) | (b & d) | (c & d), 0x8F1BBCDC)
            } else {
                (b ^ c ^ d, 0xCA62C1D6)
            };
            let tmp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(w[i]);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for i in 0..5 {
        out[4 * i..4 * i + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

fn b64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for ch in data.chunks(3) {
        let b = [ch[0], *ch.get(1).unwrap_or(&0), *ch.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        s.push(T[(n >> 18 & 63) as usize] as char);
        s.push(T[(n >> 12 & 63) as usize] as char);
        s.push(if ch.len() > 1 { T[(n >> 6 & 63) as usize] as char } else { '=' });
        s.push(if ch.len() > 2 { T[(n & 63) as usize] as char } else { '=' });
    }
    s
}

fn random_token() -> String {
    let mut buf = [0u8; 16];
    if std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut buf)).is_err() {
        let t = now_ms();
        for i in 0..16 {
            buf[i] = (t >> ((i % 8) * 8)) as u8 ^ (i as u8 * 31 + 7);
        }
    }
    buf.iter().map(|b| format!("{:02x}", b)).collect()
}

// ------------------------------------------------------------------ json

#[derive(Debug, PartialEq)]
enum Jv {
    Nul,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<Jv>),
    Obj(Vec<(String, Jv)>),
}

fn jv_ws(b: &[u8], i: &mut usize) {
    while *i < b.len() && matches!(b[*i], b' ' | b'\t' | b'\n' | b'\r') {
        *i += 1;
    }
}

fn jv_hex4(b: &[u8], i: &mut usize) -> Result<u32, ()> {
    if *i + 4 > b.len() {
        return Err(());
    }
    let mut v: u32 = 0;
    for k in 0..4 {
        let c = b[*i + k];
        let d = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => return Err(()),
        };
        v = v * 16 + d as u32;
    }
    *i += 4;
    Ok(v)
}

fn utf8_push(v: &mut Vec<u8>, cp: u32) -> Result<(), ()> {
    let c = char::from_u32(cp).ok_or(())?;
    let mut tmp = [0u8; 4];
    v.extend_from_slice(c.encode_utf8(&mut tmp).as_bytes());
    Ok(())
}

fn jv_value(b: &[u8], i: &mut usize, depth: u32) -> Result<Jv, ()> {
    if depth > 50 {
        return Err(());
    }
    jv_ws(b, i);
    if *i >= b.len() {
        return Err(());
    }
    match b[*i] {
        b'{' => {
            *i += 1;
            let mut ps: Vec<(String, Jv)> = Vec::new();
            jv_ws(b, i);
            if *i < b.len() && b[*i] == b'}' {
                *i += 1;
                return Ok(Jv::Obj(ps));
            }
            loop {
                jv_ws(b, i);
                let k = match jv_value(b, i, depth + 1)? {
                    Jv::Str(s) => s,
                    _ => return Err(()),
                };
                jv_ws(b, i);
                if *i >= b.len() || b[*i] != b':' {
                    return Err(());
                }
                *i += 1;
                let v = jv_value(b, i, depth + 1)?;
                ps.push((k, v));
                jv_ws(b, i);
                if *i < b.len() && b[*i] == b',' {
                    *i += 1;
                    continue;
                }
                if *i < b.len() && b[*i] == b'}' {
                    *i += 1;
                    break;
                }
                return Err(());
            }
            Ok(Jv::Obj(ps))
        }
        b'[' => {
            *i += 1;
            let mut vs = Vec::new();
            jv_ws(b, i);
            if *i < b.len() && b[*i] == b']' {
                *i += 1;
                return Ok(Jv::Arr(vs));
            }
            loop {
                let v = jv_value(b, i, depth + 1)?;
                vs.push(v);
                jv_ws(b, i);
                if *i < b.len() && b[*i] == b',' {
                    *i += 1;
                    continue;
                }
                if *i < b.len() && b[*i] == b']' {
                    *i += 1;
                    break;
                }
                return Err(());
            }
            Ok(Jv::Arr(vs))
        }
        b'"' => {
            *i += 1;
            let mut s: Vec<u8> = Vec::new();
            loop {
                if *i >= b.len() {
                    return Err(());
                }
                let ch = b[*i];
                if ch == b'"' {
                    *i += 1;
                    break;
                }
                if ch < 0x20 {
                    return Err(());
                }
                if ch != b'\\' {
                    s.push(ch);
                    *i += 1;
                    continue;
                }
                *i += 1;
                if *i >= b.len() {
                    return Err(());
                }
                let e = b[*i];
                *i += 1;
                match e {
                    b'"' => s.push(b'"'),
                    b'\\' => s.push(b'\\'),
                    b'/' => s.push(b'/'),
                    b'b' => s.push(0x08),
                    b'f' => s.push(0x0c),
                    b'n' => s.push(b'\n'),
                    b'r' => s.push(b'\r'),
                    b't' => s.push(b'\t'),
                    b'u' => {
                        let cp = jv_hex4(b, i)?;
                        if (0xD800..0xDC00).contains(&cp) {
                            if *i + 1 < b.len() && b[*i] == b'\\' && b[*i + 1] == b'u' {
                                *i += 2;
                                let c2 = jv_hex4(b, i)?;
                                if (0xDC00..0xE000).contains(&c2) {
                                    utf8_push(&mut s, 0x10000 + ((cp - 0xD800) << 10) + (c2 - 0xDC00))?;
                                } else {
                                    return Err(());
                                }
                            } else {
                                return Err(());
                            }
                        } else if (0xDC00..0xE000).contains(&cp) {
                            return Err(());
                        } else {
                            utf8_push(&mut s, cp)?;
                        }
                    }
                    _ => return Err(()),
                }
            }
            Ok(Jv::Str(String::from_utf8(s).map_err(|_| ())?))
        }
        b't' => {
            if b[*i..].starts_with(b"true") {
                *i += 4;
                Ok(Jv::Bool(true))
            } else {
                Err(())
            }
        }
        b'f' => {
            if b[*i..].starts_with(b"false") {
                *i += 5;
                Ok(Jv::Bool(false))
            } else {
                Err(())
            }
        }
        b'n' => {
            if b[*i..].starts_with(b"null") {
                *i += 4;
                Ok(Jv::Nul)
            } else {
                Err(())
            }
        }
        b'-' | b'0'..=b'9' => {
            let st = *i;
            if b[*i] == b'-' {
                *i += 1;
            }
            let ds = *i;
            while *i < b.len() && b[*i].is_ascii_digit() {
                *i += 1;
            }
            if *i == ds {
                return Err(());
            }
            if b[ds] == b'0' && *i - ds > 1 {
                return Err(()); // no leading zeros
            }
            if *i < b.len() && b[*i] == b'.' {
                *i += 1;
                let fs = *i;
                while *i < b.len() && b[*i].is_ascii_digit() {
                    *i += 1;
                }
                if *i == fs {
                    return Err(());
                }
            }
            if *i < b.len() && (b[*i] == b'e' || b[*i] == b'E') {
                *i += 1;
                if *i < b.len() && (b[*i] == b'+' || b[*i] == b'-') {
                    *i += 1;
                }
                let es = *i;
                while *i < b.len() && b[*i].is_ascii_digit() {
                    *i += 1;
                }
                if *i == es {
                    return Err(());
                }
            }
            Ok(Jv::Num(String::from_utf8_lossy(&b[st..*i]).into_owned()))
        }
        _ => Err(()),
    }
}

fn jv_parse(b: &[u8]) -> Result<Jv, ()> {
    let mut i = 0usize;
    let v = jv_value(b, &mut i, 0)?;
    jv_ws(b, &mut i);
    if i != b.len() {
        return Err(());
    }
    Ok(v)
}

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o
}

fn topic_ok(t: &str) -> bool {
    !t.is_empty()
        && t.len() <= 60
        && t.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-')
}

// ------------------------------------------------------------------ hub

struct Frame {
    bytes: Vec<u8>,
    topic: Option<String>,
    n: u64,
    dlen: usize,
    is_close: bool,
}

struct Client {
    id: u64,
    sock: Arc<TcpStream>,
    out: Mutex<VecDeque<Frame>>,
    cv: Condvar,
    qmsgs: AtomicUsize,
    qbytes: AtomicUsize,
    last_activity: AtomicU64,
    dying_at: AtomicU64, // 0 = alive; else ms when a server close began
    closing: AtomicBool, // reader thread has finished
}

impl Client {
    fn new(id: u64, sock: TcpStream) -> Client {
        Client {
            id,
            sock: Arc::new(sock),
            out: Mutex::new(VecDeque::new()),
            cv: Condvar::new(),
            qmsgs: AtomicUsize::new(0),
            qbytes: AtomicUsize::new(0),
            last_activity: AtomicU64::new(now_ms()),
            dying_at: AtomicU64::new(0),
            closing: AtomicBool::new(false),
        }
    }
}

#[derive(Default)]
struct Hub {
    topics: HashMap<String, u64>,        // topic -> last seq
    subs: HashMap<String, HashSet<u64>>, // topic -> client ids
    clients: HashMap<u64, Arc<Client>>,
    client_topics: HashMap<u64, HashSet<String>>,
    dropped: usize,
}

fn deregister(h: &mut Hub, id: u64) {
    h.clients.remove(&id);
    if let Some(ts) = h.client_topics.remove(&id) {
        for t in ts {
            if let Some(s) = h.subs.get_mut(&t) {
                s.remove(&id);
            }
        }
    }
}

// Push one already-encoded frame. Returns (queued_msgs, queued_bytes) after push.
fn sub_usize(a: &AtomicUsize, v: usize) {
    let mut cur = a.load(Relaxed);
    while let Err(x) = a.compare_exchange_weak(cur, cur.saturating_sub(v), Relaxed, Relaxed) {
        cur = x;
    }
}

fn push_frame(q: &mut VecDeque<Frame>, c: &Client, bytes: Vec<u8>, topic: Option<String>, dlen: usize) -> (usize, usize) {
    let is_close = bytes.len() >= 2 && (bytes[0] & 0x0f) == 8;
    if topic.is_some() {
        c.qmsgs.fetch_add(1, Relaxed);
        c.qbytes.fetch_add(dlen, Relaxed);
    }
    let ql = c.qmsgs.load(Relaxed);
    let qb = c.qbytes.load(Relaxed);
    q.push_back(Frame { bytes, topic, n: 0, dlen, is_close });
    c.cv.notify_all();
    (ql, qb)
}

fn close_locked(h: &mut Hub, c: &Arc<Client>, code: u16, slow: bool) {
    if c.dying_at.load(Relaxed) != 0 {
        return;
    }
    if slow {
        h.dropped += 1;
    }
    deregister(h, c.id);
    c.dying_at.store(now_ms(), Relaxed);
    let cb = code.to_be_bytes();
    let mut q = c.out.lock().unwrap();
    if slow {
        // a slow client must not wait on its backlog to learn why it died
        q.clear();
        c.qmsgs.store(0, Relaxed);
        c.qbytes.store(0, Relaxed);
    }
    push_frame(&mut q, c, ws_frame(8, &cb), None, 0);
}

fn server_close(hub: &Mutex<Hub>, id: u64, code: u16, slow: bool) {
    let mut h = hub.lock().unwrap();
    if let Some(c) = h.clients.get(&id).cloned() {
        close_locked(&mut h, &c, code, slow);
    }
}

fn ws_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(payload.len() + 10);
    v.push(0x80 | opcode);
    let l = payload.len();
    if l < 126 {
        v.push(l as u8);
    } else if l <= 0xFFFF {
        v.push(126);
        v.extend_from_slice(&(l as u16).to_be_bytes());
    } else {
        v.push(127);
        v.extend_from_slice(&(l as u64).to_be_bytes());
    }
    v.extend_from_slice(payload);
    v
}

fn unmask(p: &mut [u8], key: &[u8; 4]) {
    for (i, b) in p.iter_mut().enumerate() {
        *b ^= key[i & 3];
    }
}

// ------------------------------------------------------------------ http

fn http_res(sock: &mut TcpStream, code: u16, msg: &str, body: &str) {
    let r = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        code,
        msg,
        body.as_bytes().len(),
        body
    );
    let _ = sock.set_write_timeout(Some(Duration::from_secs(2)));
    let _ = sock.write_all(r.as_bytes());
    let _ = sock.flush();
}

struct Req {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
}

enum ReqErr {
    Close,
    Code(u16),
}

fn read_http(sock: &mut TcpStream) -> Result<(Req, Vec<u8>), ReqErr> {
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 4096];
    let end;
    loop {
        let n = match sock.read(&mut tmp) {
            Ok(0) => return Err(ReqErr::Close),
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => return Err(ReqErr::Close),
            Err(_) => return Err(ReqErr::Close),
        };
        buf.extend_from_slice(&tmp[..n]);
        if let Some(p) = find_hdr_end(&buf) {
            end = p;
            break;
        }
        if buf.len() > 65536 {
            return Err(ReqErr::Code(400));
        }
    }
    let head = String::from_utf8_lossy(&buf[..end]).into_owned();
    let mut lines = head.split("\r\n");
    let rl = lines.next().ok_or(ReqErr::Code(400))?;
    let mut it = rl.split(' ');
    let method = it.next().ok_or(ReqErr::Code(400))?.to_string();
    let target = it.next().ok_or(ReqErr::Code(400))?.to_string();
    let ver = it.next().ok_or(ReqErr::Code(400))?;
    if !ver.starts_with("HTTP/1") || method.is_empty() {
        return Err(ReqErr::Code(400));
    }
    let path = target.split('?').next().unwrap_or("/").to_string();
    let mut headers = Vec::new();
    for l in lines {
        if l.is_empty() {
            continue;
        }
        if let Some((k, v)) = l.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        } else {
            return Err(ReqErr::Code(400));
        }
    }
    let cl: usize = headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .and_then(|(_, v)| v.trim().parse().ok())
        .unwrap_or(0);
    let is_publish = path == "/publish";
    if cl > 70000 {
        return Err(ReqErr::Code(if is_publish { 413 } else { 400 }));
    }
    let mut body: Vec<u8> = Vec::new();
    body.extend_from_slice(&buf[end + 4..]);
    while body.len() < cl {
        let mut t2 = [0u8; 8192];
        match sock.read(&mut t2) {
            Ok(0) | Err(_) => return Err(ReqErr::Close),
            Ok(n) => body.extend_from_slice(&t2[..n]),
        }
    }
    body.truncate(cl);
    Ok((Req { method, path, headers }, body))
}

fn find_hdr_end(b: &[u8]) -> Option<usize> {
    b.windows(4).position(|w| w == b"\r\n\r\n")
}

fn hdr<'a>(req: &'a Req, name: &str) -> &'a str {
    req.headers
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
        .unwrap_or("")
}

// ------------------------------------------------------------------ publish

fn publish(hub: &Mutex<Hub>, topic: &str, data: &str) -> u64 {
    let mut h = hub.lock().unwrap();
    let nval = {
        let n = h.topics.entry(topic.to_string()).or_insert(0);
        *n += 1;
        *n
    };
    let payload = format!("{{\"topic\":\"{}\",\"n\":{},\"data\":\"{}\"}}", esc(topic), nval, esc(data));
    let dlen = data.len();
    let fb = ws_frame(1, payload.as_bytes());
    let ids: Vec<u64> = match h.subs.get(topic) {
        Some(s) => s.iter().copied().collect(),
        None => return nval,
    };
    for id in ids {
        let cc = match h.clients.get(&id) {
            Some(c) => c.clone(),
            None => continue,
        };
        if cc.dying_at.load(Relaxed) != 0 {
            continue;
        }
        let (ql, qb) = {
            let mut q = cc.out.lock().unwrap();
            push_frame(&mut q, &cc, fb.clone(), Some(topic.to_string()), dlen)
        };
        if ql > 1000 || qb > 1_048_576 {
            close_locked(&mut h, &cc, 1013, true);
        }
    }
    nval
}

// ------------------------------------------------------------------ ws

fn handle_text(c: &Arc<Client>, hub: &Mutex<Hub>, txt: &str) -> Option<u16> {
    let v = match jv_parse(txt.as_bytes()) {
        Ok(v) => v,
        Err(_) => return Some(1008),
    };
    let (k, t) = match &v {
        Jv::Obj(ps) if ps.len() == 1 => match &ps[0].1 {
            Jv::Str(s) => (ps[0].0.clone(), s.clone()),
            _ => return Some(1008),
        },
        _ => return Some(1008),
    };
    if !topic_ok(&t) {
        return Some(1008);
    }
    let mut h = hub.lock().unwrap();
    if h.clients.get(&c.id).is_none() {
        return None;
    }
    if k == "sub" {
        let ids = h.client_topics.entry(c.id).or_default();
        if !ids.contains(&t) && ids.len() >= 200 {
            return Some(1008);
        }
        ids.insert(t.clone());
        let last = h.topics.get(&t).copied().unwrap_or(0);
        h.subs.entry(t.clone()).or_default().insert(c.id);
        if let Some(cc) = h.clients.get(&c.id) {
            let mut q = cc.out.lock().unwrap();
            let mut rm = 0usize;
            let mut rb = 0usize;
            q.retain(|f| match &f.topic {
                Some(x) if x == &t && f.n <= last => {
                    rm += 1;
                    rb += f.dlen;
                    false
                }
                _ => true,
            });
            sub_usize(&cc.qmsgs, rm);
            sub_usize(&cc.qbytes, rb);
            let ack = format!("{{\"sub\":\"{}\",\"last\":{}}}", esc(&t), last);
            push_frame(&mut q, cc, ws_frame(1, ack.as_bytes()), None, 0);
        }
        None
    } else if k == "unsub" {
        if let Some(s) = h.client_topics.get_mut(&c.id) {
            s.remove(&t);
        }
        if let Some(set) = h.subs.get_mut(&t) {
            set.remove(&c.id);
        }
        if let Some(cc) = h.clients.get(&c.id) {
            let mut q = cc.out.lock().unwrap();
            let mut rm = 0usize;
            let mut rb = 0usize;
            q.retain(|f| match &f.topic {
                Some(x) if x == &t => {
                    rm += 1;
                    rb += f.dlen;
                    false
                }
                _ => true,
            });
            sub_usize(&cc.qmsgs, rm);
            sub_usize(&cc.qbytes, rb);
            let ack = format!("{{\"unsub\":\"{}\"}}", esc(&t));
            push_frame(&mut q, cc, ws_frame(1, ack.as_bytes()), None, 0);
        }
        None
    } else {
        Some(1008)
    }
}

fn writer_thread(c: Arc<Client>) {
    let mut wr = match c.sock.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let _ = wr.set_nodelay(true);
    loop {
        let f: Frame;
        {
            let mut q = c.out.lock().unwrap();
            loop {
                if let Some(fr) = q.pop_front() {
                    f = fr;
                    break;
                }
                if c.closing.load(Relaxed) && c.dying_at.load(Relaxed) == 0 {
                    return;
                }
                let (g, _) = c.cv.wait_timeout(q, Duration::from_millis(100)).unwrap();
                q = g;
            }
        }
        if wr.write_all(&f.bytes).is_err() {
            return;
        }
        if f.is_close {
            let _ = wr.shutdown(std::net::Shutdown::Write);
            return;
        }
    }
}

fn watchdog_thread(c: Arc<Client>, hub: Arc<Mutex<Hub>>) {
    let mut last_ping = now_ms();
    loop {
        thread::sleep(Duration::from_millis(250));
        let t = now_ms();
        if SHUTDOWN.load(Relaxed) {
            break;
        }
        if c.closing.load(Relaxed) && c.dying_at.load(Relaxed) == 0 {
            break;
        }
        let d = c.dying_at.load(Relaxed);
        if d != 0 {
            if t - d >= 1500 {
                let _ = c.sock.shutdown(std::net::Shutdown::Both); // break blocked writes/reads
                break;
            }
            continue;
        }
        if t - c.last_activity.load(Relaxed) >= 10_000 {
            server_close(&hub, c.id, 1001, false);
            continue;
        }
        if t - last_ping >= 2500 {
            let mut q = c.out.lock().unwrap();
            push_frame(&mut q, &c, ws_frame(9, b"hb"), None, 0);
            last_ping = t;
        }
    }
}

fn ws_read_loop(c: &Arc<Client>, hub: &Mutex<Hub>) {
    let mut sock = match c.sock.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut frag: Option<(u8, Vec<u8>)> = None;
    let mut hdrb = [0u8; 2];
    loop {
        if sock.read_exact(&mut hdrb).is_err() {
            return;
        }
        c.last_activity.store(now_ms(), Relaxed);
        let fin = hdrb[0] & 0x80 != 0;
        if hdrb[0] & 0x70 != 0 {
            server_close(hub, c.id, 1002, false);
            return;
        }
        let op = hdrb[0] & 0x0f;
        let masked = hdrb[1] & 0x80 != 0;
        let mut len = (hdrb[1] & 0x7f) as u64;
        if len == 126 {
            let mut b2 = [0u8; 2];
            if sock.read_exact(&mut b2).is_err() {
                return;
            }
            len = u16::from_be_bytes(b2) as u64;
        } else if len == 127 {
            let mut b8 = [0u8; 8];
            if sock.read_exact(&mut b8).is_err() {
                return;
            }
            len = u64::from_be_bytes(b8);
            if len >> 63 != 0 {
                server_close(hub, c.id, 1002, false);
                return;
            }
        }
        if op >= 8 && (len > 125 || !fin) {
            server_close(hub, c.id, 1002, false);
            return;
        }
        if !masked {
            server_close(hub, c.id, 1002, false);
            return;
        }
        let mut key = [0u8; 4];
        if sock.read_exact(&mut key).is_err() {
            return;
        }
        if len as usize > 4096 && op < 8 {
            // "without waiting for the rest"
            server_close(hub, c.id, 1009, false);
            return;
        }
        if op >= 8 {
            let mut p = vec![0u8; len as usize];
            if sock.read_exact(&mut p).is_err() {
                return;
            }
            unmask(&mut p, &key);
            match op {
                8 => {
                    if len == 1 {
                        server_close(hub, c.id, 1002, false);
                        return;
                    }
                    let code = if len >= 2 { u16::from_be_bytes([p[0], p[1]]) } else { 1000 };
                    let valid = code >= 1000
                        && code <= 4999
                        && !matches!(code, 1004 | 1005 | 1006 | 1015);
                    if !valid || (len > 2 && std::str::from_utf8(&p[2..]).is_err()) {
                        server_close(hub, c.id, 1002, false);
                        return;
                    }
                    server_close(hub, c.id, code, false);
                    return;
                }
                9 => {
                    let mut q = c.out.lock().unwrap();
                    push_frame(&mut q, c, ws_frame(10, &p), None, 0);
                }
                10 => {}
                _ => {
                    server_close(hub, c.id, 1002, false);
                    return;
                }
            }
            continue;
        }
        // data frame
        if op == 2 {
            server_close(hub, c.id, 1003, false);
            return;
        }
        if op != 0 && op != 1 {
            server_close(hub, c.id, 1002, false); // unknown opcode
            return;
        }
        let base = frag.as_ref().map(|f| f.1.len()).unwrap_or(0) as u64;
        if len + base > 4096 {
            server_close(hub, c.id, 1009, false);
            return;
        }
        if op == 0 {
            if frag.is_none() {
                server_close(hub, c.id, 1002, false);
                return;
            }
        } else if frag.is_some() {
            server_close(hub, c.id, 1002, false);
            return;
        }
        let mut p = vec![0u8; len as usize];
        if len > 0 && sock.read_exact(&mut p).is_err() {
            return;
        }
        unmask(&mut p, &key);
        if op == 0 {
            let f = frag.as_mut().unwrap();
            f.1.extend_from_slice(&p);
            if !fin {
                continue;
            }
            let (op0, buf) = frag.take().unwrap();
            if deliver_text(c, hub, op0, &buf) {
                return;
            }
        } else if fin {
            if deliver_text(c, hub, op, &p) {
                return;
            }
        } else {
            frag = Some((op, p));
        }
    }
}

// returns true => stop reading loop
fn deliver_text(c: &Arc<Client>, hub: &Mutex<Hub>, op: u8, payload: &[u8]) -> bool {
    let txt = match std::str::from_utf8(payload) {
        Ok(t) => t,
        Err(_) => {
            server_close(hub, c.id, 1007, false);
            return true;
        }
    };
    let _ = op; // only text reaches here (binary rejected at opcode)
    if let Some(code) = handle_text(c, hub, txt) {
        server_close(hub, c.id, code, false);
        return true;
    }
    false
}

fn ws_run(sock: TcpStream, hub: Arc<Mutex<Hub>>, token: Arc<String>) {
    let c: Arc<Client>;
    {
        let mut h = hub.lock().unwrap();
        let id = NEXT_ID.fetch_add(1, Relaxed);
        c = Arc::new(Client::new(id, sock));
        h.clients.insert(id, c.clone());
        let hello = format!("{{\"hello\":\"{}\"}}", token.as_str());
        let mut q = c.out.lock().unwrap();
        push_frame(&mut q, &c, ws_frame(1, hello.as_bytes()), None, 0);
    }
    let wt = thread::spawn({
        let c2 = c.clone();
        move || writer_thread(c2)
    });
    let wd = thread::spawn({
        let c3 = c.clone();
        let hub3 = hub.clone();
        move || watchdog_thread(c3, hub3)
    });
    ws_read_loop(&c, &hub);
    c.closing.store(true, Relaxed);
    {
        let mut h = hub.lock().unwrap();
        deregister(&mut h, c.id);
    }
    if c.dying_at.load(Relaxed) == 0 {
        let _ = c.sock.shutdown(std::net::Shutdown::Write);
    }
    let _ = wt.join();
    let _ = wd.join();
}

// ------------------------------------------------------------------ conn

fn conn(mut sock: TcpStream, hub: Arc<Mutex<Hub>>, token: Arc<String>) {
    let _ = sock.set_nodelay(true);
    let _ = sock.set_read_timeout(Some(Duration::from_secs(10)));
    let (req, body) = match read_http(&mut sock) {
        Ok(v) => v,
        Err(ReqErr::Close) => return,
        Err(ReqErr::Code(code)) => {
            let m = if code == 413 { "Payload Too Large" } else { "Bad Request" };
            http_res(&mut sock, code, m, "{}");
            return;
        }
    };
    if req.path == "/publish" {
        if req.method != "POST" {
            return http_res(&mut sock, 405, "Method Not Allowed", "{}");
        }
        let v = match jv_parse(&body) {
            Ok(v) => v,
            Err(_) => return http_res(&mut sock, 400, "Bad Request", "{}"),
        };
        let ps = match &v {
            Jv::Obj(ps) if ps.len() == 2 => ps,
            _ => return http_res(&mut sock, 400, "Bad Request", "{}"),
        };
        let mut topic: Option<&str> = None;
        let mut data: Option<&str> = None;
        for (k, val) in ps {
            match (k.as_str(), val) {
                ("topic", Jv::Str(s)) if topic.is_none() => topic = Some(s),
                ("data", Jv::Str(s)) if data.is_none() => data = Some(s),
                _ => return http_res(&mut sock, 400, "Bad Request", "{}"),
            }
        }
        let (topic, data) = match (topic, data) {
            (Some(t), Some(d)) => (t, d),
            _ => return http_res(&mut sock, 400, "Bad Request", "{}"),
        };
        if !topic_ok(topic) {
            return http_res(&mut sock, 400, "Bad Request", "{}");
        }
        if data.chars().count() > 16384 {
            return http_res(&mut sock, 413, "Payload Too Large", "{}");
        }
        let n = publish(&hub, topic, data);
        return http_res(&mut sock, 200, "OK", &format!("{{\"n\":{}}}", n));
    }
    if req.path == "/stats" {
        if req.method != "GET" {
            return http_res(&mut sock, 405, "Method Not Allowed", "{}");
        }
        let (clients, dropped) = {
            let h = hub.lock().unwrap();
            (h.clients.values().filter(|c| c.dying_at.load(Relaxed) == 0).count(), h.dropped)
        };
        return http_res(
            &mut sock,
            200,
            "OK",
            &format!("{{\"clients\":{},\"dropped\":{}}}", clients, dropped),
        );
    }
    if req.path == "/ws" {
        let key = hdr(&req, "sec-websocket-key");
        let ok = req.method == "GET"
            && !key.is_empty()
            && hdr(&req, "sec-websocket-version") == "13"
            && hdr(&req, "upgrade").eq_ignore_ascii_case("websocket")
            && hdr(&req, "connection").to_ascii_lowercase().contains("upgrade");
        if !ok {
            return http_res(&mut sock, 400, "Bad Request", "{}");
        }
        let accept = b64(&sha1(format!("{}258EAFA5-E914-47DA-95CA-C5AB0DC85B11", key).as_bytes()));
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
            accept
        );
        if sock.write_all(resp.as_bytes()).is_err() {
            return;
        }
        let _ = sock.set_read_timeout(None);
        return ws_run(sock, hub, token);
    }
    http_res(&mut sock, 404, "Not Found", "{}");
}

// ------------------------------------------------------------------ server

fn serve(listener: TcpListener, hub: Arc<Mutex<Hub>>, token: Arc<String>) {
    listener.set_nonblocking(true).unwrap();
    loop {
        match listener.accept() {
            Ok((sock, _)) => {
                let hub = hub.clone();
                let tok = token.clone();
                thread::spawn(move || conn(sock, hub, tok));
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => break,
        }
        if SHUTDOWN.load(Relaxed) {
            break;
        }
    }
}

#[allow(dead_code)]
fn start_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || serve(listener, Arc::new(Mutex::new(Hub::default())), Arc::new(random_token())));
    addr
}

fn main() {
    unsafe {
        signal(15, on_signal as *const () as usize); // SIGTERM
        signal(2, on_signal as *const () as usize); // SIGINT
    }
    let port: u16 = std::env::var("PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(8080);
    let listener = TcpListener::bind(("127.0.0.1", port)).expect("bind");
    let hub = Arc::new(Mutex::new(Hub::default()));
    let token = Arc::new(random_token());
    serve(listener, hub.clone(), token);
    // graceful shutdown: close every ws with 1001, then break the rest
    {
        let h = hub.lock().unwrap();
        for c in h.clients.values() {
            if c.dying_at.load(Relaxed) == 0 {
                c.dying_at.store(now_ms(), Relaxed);
                let mut q = c.out.lock().unwrap();
                push_frame(&mut q, c, ws_frame(8, &1001u16.to_be_bytes()), None, 0);
            }
        }
    }
    thread::sleep(Duration::from_millis(300));
    {
        let h = hub.lock().unwrap();
        for c in h.clients.values() {
            let _ = c.sock.shutdown(std::net::Shutdown::Both);
        }
    }
    std::process::exit(0);
}

// ================================================================== tests

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn tconn(addr: SocketAddr) -> TcpStream {
        let s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(6))).unwrap();
        s
    }

    fn http(addr: SocketAddr, method: &str, path: &str, body: &str) -> (u16, String) {
        let mut s = tconn(addr);
        let req = format!(
            "{} {} HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            method,
            path,
            body.len(),
            body
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).unwrap();
        let t = String::from_utf8_lossy(&buf).into_owned();
        let status: u16 = t.split(' ').nth(1).unwrap().parse().unwrap();
        let body = t.split_once("\r\n\r\n").map(|x| x.1.to_string()).unwrap_or_default();
        (status, body)
    }

    fn mask_key() -> [u8; 4] {
        [0x11, 0x22, 0x33, 0x44]
    }

    fn frame(op: u8, payload: &[u8]) -> Vec<u8> {
        frame_full(op, payload, true, true)
    }

    fn frame_full(op: u8, payload: &[u8], masked: bool, fin: bool) -> Vec<u8> {
        let mut v = Vec::new();
        v.push(if fin { 0x80 } else { 0 } | op);
        let l = payload.len();
        let ml = if masked { 0x80 } else { 0 };
        if l < 126 {
            v.push(ml | l as u8);
        } else if l <= 0xFFFF {
            v.push(ml | 126);
            v.extend_from_slice(&(l as u16).to_be_bytes());
        } else {
            v.push(ml | 127);
            v.extend_from_slice(&(l as u64).to_be_bytes());
        }
        if masked {
            v.extend_from_slice(&mask_key());
            for (i, b) in payload.iter().enumerate() {
                v.push(b ^ mask_key()[i & 3]);
            }
        } else {
            v.extend_from_slice(payload);
        }
        v
    }

    struct W {
        s: TcpStream,
    }

    fn ws_open(addr: SocketAddr) -> W {
        let mut s = tconn(addr);
        let req = "GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
                   Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
        s.write_all(req.as_bytes()).unwrap();
        let mut buf = Vec::new();
        loop {
            let mut t = [0u8; 1024];
            let n = s.read(&mut t).unwrap();
            buf.extend_from_slice(&t[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let head = String::from_utf8_lossy(&buf).into_owned();
        assert!(head.starts_with("HTTP/1.1 101"), "bad handshake: {}", head);
        // RFC 6455 example key -> accept
        assert!(head.contains("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="), "bad accept: {}", head);
        W { s }
    }

    impl W {
        fn send(&mut self, b: &[u8]) {
            self.s.write_all(b).unwrap();
        }
        fn text(&mut self, s: &str) {
            self.send(&frame(1, s.as_bytes()));
        }
        fn read_frame(&mut self) -> (u8, Vec<u8>) {
            let mut h = [0u8; 2];
            self.s.read_exact(&mut h).unwrap();
            let op = h[0] & 0x0f;
            let mut len = (h[1] & 0x7f) as usize;
            if len == 126 {
                let mut b = [0u8; 2];
                self.s.read_exact(&mut b).unwrap();
                len = u16::from_be_bytes(b) as usize;
            } else if len == 127 {
                let mut b = [0u8; 8];
                self.s.read_exact(&mut b).unwrap();
                len = u64::from_be_bytes(b) as usize;
            }
            let mut p = vec![0u8; len];
            if len > 0 {
                self.s.read_exact(&mut p).unwrap();
            }
            (op, p)
        }
        // next text frame, skipping pings/pongs
        fn text_msg(&mut self) -> String {
            loop {
                let (op, p) = self.read_frame();
                match op {
                    1 => return String::from_utf8(p).unwrap(),
                    8 => panic!("unexpected close {:?}", p.get(..2).map(|c| u16::from_be_bytes([c[0], c[1]]))),
                    _ => continue,
                }
            }
        }
        fn expect_close(&mut self) -> u16 {
            loop {
                let (op, p) = self.read_frame();
                if op == 8 {
                    return u16::from_be_bytes([p[0], p[1]]);
                }
            }
        }
    }

    fn pub1(addr: SocketAddr, topic: &str, data: &str) -> u64 {
        let body = format!("{{\"topic\":\"{}\",\"data\":\"{}\"}}", topic, data);
        let (st, resp) = http(addr, "POST", "/publish", &body);
        assert_eq!(st, 200, "publish failed: {}", resp);
        resp.split(':').nth(1).unwrap().trim_end_matches('}').parse().unwrap()
    }

    // keeps the client from looking idle while the test is busy publishing
    fn keepalive(w: &W) -> (Arc<AtomicBool>, thread::JoinHandle<()>) {
        let stop = Arc::new(AtomicBool::new(false));
        let st = stop.clone();
        let mut s = w.s.try_clone().unwrap();
        let h = thread::spawn(move || loop {
            for _ in 0..30 {
                if st.load(Relaxed) {
                    return;
                }
                thread::sleep(Duration::from_millis(100));
            }
            let _ = s.write_all(&frame(10, b"k"));
        });
        (stop, h)
    }

    fn hello(w: &mut W) -> String {
        let t = w.text_msg();
        let v = jv_parse(t.as_bytes()).unwrap();
        match v {
            Jv::Obj(ps) if ps.len() == 1 => match &ps[0].1 {
                Jv::Str(s) => {
                    assert_eq!(ps[0].0, "hello");
                    s.clone()
                }
                _ => panic!("bad hello"),
            },
            _ => panic!("bad hello"),
        }
    }

    #[test]
    fn http_basics() {
        let a = start_server();
        assert_eq!(http(a, "GET", "/nope", "").0, 404);
        assert_eq!(http(a, "POST", "/nope", "{}").0, 404);
        assert_eq!(http(a, "GET", "/publish", "{}").0, 405);
        assert_eq!(http(a, "POST", "/stats", "").0, 405);
        assert_eq!(http(a, "GET", "/ws", "").0, 400); // not a ws upgrade
        assert_eq!(http(a, "POST", "/publish", "not json").0, 400);
        assert_eq!(http(a, "POST", "/publish", "{\"topic\":\"a\"}").0, 400);
        assert_eq!(http(a, "POST", "/publish", "{\"topic\":\"A\",\"data\":\"\"}").0, 400);
        assert_eq!(http(a, "POST", "/publish", "{\"topic\":\"\",\"data\":\"\"}").0, 400);
        assert_eq!(http(a, "POST", "/publish", "{\"topic\":\"a\",\"data\":\"\",\"x\":1}").0, 400);
        let big = "x".repeat(16385);
        assert_eq!(http(a, "POST", "/publish", &format!("{{\"topic\":\"t\",\"data\":\"{}\"}}", big)).0, 413);
        let ok = "x".repeat(16384);
        assert_eq!(http(a, "POST", "/publish", &format!("{{\"topic\":\"t\",\"data\":\"{}\"}}", ok)).0, 200);
    }

    #[test]
    fn seq_no_gaps() {
        let a = start_server();
        assert_eq!(pub1(a, "t", ""), 1);
        assert_eq!(pub1(a, "t", "x"), 2);
        assert_eq!(pub1(a, "u", ""), 1);
        // bad publishes must not consume numbers
        assert_eq!(http(a, "POST", "/publish", "{\"topic\":\"t\",\"data\":\"").0, 400);
        assert_eq!(pub1(a, "t", "y"), 3);
    }

    #[test]
    fn stats_endpoint() {
        let a = start_server();
        let (st, b) = http(a, "GET", "/stats", "");
        assert_eq!(st, 200);
        assert!(b.contains("\"clients\":0"));
        assert!(b.contains("\"dropped\":0"));
        let mut w = ws_open(a);
        hello(&mut w);
        let (_, b) = http(a, "GET", "/stats", "");
        assert!(b.contains("\"clients\":1"), "{}", b);
        drop(w.s);
        thread::sleep(Duration::from_millis(400));
        let (_, b) = http(a, "GET", "/stats", "");
        assert!(b.contains("\"clients\":0"), "{}", b);
    }

    #[test]
    fn hello_same_per_process() {
        let a = start_server();
        let mut w1 = ws_open(a);
        let mut w2 = ws_open(a);
        assert_eq!(hello(&mut w1), hello(&mut w2));
    }

    #[test]
    fn sub_from_last_in_order() {
        let a = start_server();
        pub1(a, "t", "before1");
        let n2 = pub1(a, "t", "before2");
        let mut w = ws_open(a);
        hello(&mut w);
        w.text("{\"sub\":\"t\"}");
        let ack = w.text_msg();
        assert_eq!(ack, format!("{{\"sub\":\"t\",\"last\":{}}}", n2));
        let n3 = pub1(a, "t", "m3");
        let n4 = pub1(a, "t", "m4");
        let m = w.text_msg();
        assert!(m.contains(&format!("\"n\":{}", n3)) && m.contains("\"data\":\"m3\""), "{}", m);
        let m = w.text_msg();
        assert!(m.contains(&format!("\"n\":{}", n4)) && m.contains("\"data\":\"m4\""), "{}", m);
    }

    #[test]
    fn resub_no_dup_no_miss() {
        let a = start_server();
        let mut w = ws_open(a);
        hello(&mut w);
        w.text("{\"sub\":\"t\"}");
        assert_eq!(w.text_msg(), "{\"sub\":\"t\",\"last\":0}");
        for i in 1..=5 {
            pub1(a, "t", &format!("m{}", i));
        }
        for i in 1..=5 {
            let m = w.text_msg();
            assert!(m.contains(&format!("\"n\":{},", i)) && m.contains(&format!("m{}", i)), "{}", m);
        }
        // re-subscribe: acked with the current last, nothing sent twice...
        w.text("{\"sub\":\"t\"}");
        assert_eq!(w.text_msg(), "{\"sub\":\"t\",\"last\":5}");
        pub1(a, "t", "m6");
        let m = w.text_msg();
        assert!(m.contains("\"n\":6") && m.contains("m6"), "{}", m);
        // ...and nothing missed
        pub1(a, "t", "m7");
        let m = w.text_msg();
        assert!(m.contains("\"n\":7") && m.contains("m7"), "{}", m);
        w.s.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
        assert!(w.s.read(&mut [0u8; 8]).is_err()); // nothing else pending
    }

    #[test]
    fn unsub() {
        let a = start_server();
        let mut w = ws_open(a);
        hello(&mut w);
        w.text("{\"sub\":\"t\"}");
        w.text_msg();
        pub1(a, "t", "g");
        w.text_msg();
        w.text("{\"unsub\":\"other\"}");
        assert_eq!(w.text_msg(), "{\"unsub\":\"other\"}");
        w.text("{\"unsub\":\"t\"}");
        assert_eq!(w.text_msg(), "{\"unsub\":\"t\"}");
        pub1(a, "t", "z");
        w.s.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
        assert!(w.s.read(&mut [0u8; 8]).is_err());
    }

    #[test]
    fn too_many_topics() {
        let a = start_server();
        let mut w = ws_open(a);
        hello(&mut w);
        for i in 0..200 {
            w.text(&format!("{{\"sub\":\"t{}\"}}", i));
            w.text_msg();
        }
        w.text("{\"sub\":\"t200\"}");
        assert_eq!(w.expect_close(), 1008);
    }

    #[test]
    fn malformed_json_1008() {
        let a = start_server();
        let mut w = ws_open(a);
        hello(&mut w);
        w.text("{\"sub\":\"t\",\"x\":1}");
        assert_eq!(w.expect_close(), 1008);
        let mut w = ws_open(a);
        hello(&mut w);
        w.text("{\"subscribe\":\"t\"}");
        assert_eq!(w.expect_close(), 1008);
        let mut w = ws_open(a);
        hello(&mut w);
        w.text("[1,2]");
        assert_eq!(w.expect_close(), 1008);
        let mut w = ws_open(a);
        hello(&mut w);
        w.text("{\"sub\":5}");
        assert_eq!(w.expect_close(), 1008);
        let mut w = ws_open(a);
        hello(&mut w);
        w.text("{\"sub\":\"BAD TOPIC!\"}");
        assert_eq!(w.expect_close(), 1008);
    }

    #[test]
    fn slow_client_closed_1013() {
        let a = start_server();
        let mut w = ws_open(a);
        hello(&mut w);
        w.text("{\"sub\":\"t\"}");
        // never read: publish far more than the TCP buffers + the 1 MiB / 1000-msg cap
        for _ in 0..2500 {
            let body = format!("{{\"topic\":\"t\",\"data\":\"{}\"}}", "d".repeat(10000));
            let mut s = tconn(a);
            let req = format!(
                "POST /publish HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            s.write_all(req.as_bytes()).unwrap();
            let mut b = [0u8; 256];
            let _ = s.read(&mut b);
        }
        w.s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let c = w.expect_close();
        assert_eq!(c, 1013);
        let (_, st) = http(a, "GET", "/stats", "");
        assert!(st.contains("\"dropped\":1"), "{}", st);
    }

    #[test]
    fn burst_survives() {
        let a = start_server();
        let mut w = ws_open(a);
        hello(&mut w);
        w.text("{\"sub\":\"t\"}");
        w.text_msg();
        let (stop, ka) = keepalive(&w);
        // 500 x 1KB while the client drains after the burst
        for _ in 0..500 {
            let body = format!("{{\"topic\":\"t\",\"data\":\"{}\"}}", "d".repeat(1000));
            let mut s = tconn(a);
            let req = format!(
                "POST /publish HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            s.write_all(req.as_bytes()).unwrap();
            let mut b = [0u8; 256];
            let _ = s.read(&mut b);
        }
        for i in 1..=500 {
            let m = w.text_msg();
            assert!(m.contains(&format!("\"n\":{},", i)), "{}", m);
        }
        stop.store(true, Relaxed);
        let _ = ka.join();
        let (_, st) = http(a, "GET", "/stats", "");
        assert!(st.contains("\"dropped\":0"), "{}", st);
    }

    #[test]
    fn protocol_errors() {
        let a = start_server();
        // unmasked
        let mut w = ws_open(a);
        hello(&mut w);
        w.send(&frame_full(1, b"{\"sub\":\"t\"}", false, true));
        assert_eq!(w.expect_close(), 1002);
        // reserved bit
        let mut w = ws_open(a);
        hello(&mut w);
        let mut f = frame(1, b"x");
        f[0] |= 0x40;
        w.send(&f);
        assert_eq!(w.expect_close(), 1002);
        // unknown opcode
        let mut w = ws_open(a);
        hello(&mut w);
        w.send(&frame(3, b"x"));
        assert_eq!(w.expect_close(), 1002);
        // control fragmented
        let mut w = ws_open(a);
        hello(&mut w);
        w.send(&frame_full(9, b"p", true, false));
        assert_eq!(w.expect_close(), 1002);
        // control > 125
        let mut w = ws_open(a);
        hello(&mut w);
        w.send(&frame(9, &[0u8; 126]));
        assert_eq!(w.expect_close(), 1002);
        // binary
        let mut w = ws_open(a);
        hello(&mut w);
        w.send(&frame(2, b"bin"));
        assert_eq!(w.expect_close(), 1003);
        // invalid utf8 text
        let mut w = ws_open(a);
        hello(&mut w);
        w.send(&frame(1, &[0xff, 0xfe]));
        assert_eq!(w.expect_close(), 1007);
        // oversized message answered without reading the rest
        let mut w = ws_open(a);
        hello(&mut w);
        w.send(&frame_full(1, &[], true, false)); // start fragmented text, 0 bytes
        // now a continuation declaring 5000 bytes: header only, no payload sent
        let mut h = vec![0x00u8, 0x80 | 126];
        h.extend_from_slice(&5000u16.to_be_bytes());
        h.extend_from_slice(&mask_key());
        w.send(&h);
        assert_eq!(w.expect_close(), 1009);
    }

    #[test]
    fn fragmented_ok_and_control_between() {
        let a = start_server();
        let mut w = ws_open(a);
        hello(&mut w);
        let p1 = b"{\"sub\":\"";
        let p2 = b"t\"}";
        w.send(&frame_full(1, p1, true, false));
        w.send(&frame(9, b"qq")); // control between fragments
        w.send(&frame_full(0, p2, true, true));
        // pong first
        let (op, p) = w.read_frame();
        assert_eq!(op, 10);
        assert_eq!(&p, b"qq");
        assert_eq!(w.text_msg(), "{\"sub\":\"t\",\"last\":0}");
    }

    #[test]
    fn ping_pong_close_echo() {
        let a = start_server();
        let mut w = ws_open(a);
        hello(&mut w);
        w.send(&frame(9, b"hi"));
        let (op, p) = w.read_frame();
        assert_eq!(op, 10);
        assert_eq!(&p, b"hi");
        w.send(&frame(8, &1000u16.to_be_bytes()));
        assert_eq!(w.expect_close(), 1000);
    }

    #[test]
    fn server_pings_within_3s() {
        let a = start_server();
        let mut w = ws_open(a);
        hello(&mut w);
        w.s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        loop {
            let (op, _) = w.read_frame();
            if op == 9 {
                break;
            }
        }
    }

    #[test]
    fn idle_client_closed() {
        let a = start_server();
        let mut w = ws_open(a);
        hello(&mut w);
        // send nothing; read pings so TCP is fine. Expect close within ~13.5s.
        w.s.set_read_timeout(Some(Duration::from_secs(14))).unwrap();
        let t0 = Instant::now();
        let c = w.expect_close();
        let el = t0.elapsed();
        assert!(c >= 1000 && c <= 1015, "code {}", c);
        assert!(el.as_secs() >= 9 && el.as_secs() <= 13, "elapsed {:?}", el);
    }

    #[test]
    fn concurrent_publish_sub_ordering() {
        let a = start_server();
        let stop = Arc::new(AtomicBool::new(false));
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let stop = stop.clone();
                thread::spawn(move || {
                    let mut i = 0u64;
                    while !stop.load(Relaxed) {
                        let body = format!("{{\"topic\":\"race\",\"data\":\"p{}\"}}", i);
                        let _ = http(a, "POST", "/publish", &body);
                        i += 1;
                    }
                    i
                })
            })
            .collect();
        thread::sleep(Duration::from_millis(200));
        let mut w = ws_open(a);
        hello(&mut w);
        w.text("{\"sub\":\"race\"}");
        let ack = w.text_msg();
        let last: u64 = ack
            .rsplit(':')
            .next()
            .unwrap()
            .trim_end_matches('}')
            .parse()
            .unwrap();
        // read a run of messages and assert contiguous L+1..
        let mut expect = last + 1;
        for _ in 0..50 {
            let m = w.text_msg();
            let n: u64 = m
                .split("\"n\":")
                .nth(1)
                .unwrap()
                .split(|c: char| !c.is_ascii_digit())
                .next()
                .unwrap()
                .parse()
                .unwrap();
            assert_eq!(n, expect, "gap/dup at {}", n);
            expect += 1;
        }
        stop.store(true, Relaxed);
        for h in handles {
            h.join().unwrap();
        }
    }

    #[test]
    fn dead_client_does_not_delay_others() {
        let a = start_server();
        let mut dead = Vec::new();
        for _ in 0..10 {
            let mut w = ws_open(a);
            hello(&mut w);
            w.text("{\"sub\":\"t\"}");
            dead.push(w); // never read again
        }
        let mut w = ws_open(a);
        hello(&mut w);
        w.text("{\"sub\":\"t\"}");
        w.text_msg();
        let (stop, ka) = keepalive(&w);
        let t0 = Instant::now();
        for i in 0..200 {
            pub1(a, "t", &format!("m{}", i));
        }
        let t_pub = t0.elapsed();
        assert!(t_pub < Duration::from_secs(20), "publish slowed by dead clients: {:?}", t_pub);
        let t1 = Instant::now();
        for i in 1..=200 {
            let m = w.text_msg();
            assert!(m.contains(&format!("\"n\":{},", i)), "{}", m);
        }
        let t_read = t1.elapsed();
        assert!(t_read < Duration::from_millis(2000), "delivery slowed: {:?}", t_read);
        stop.store(true, Relaxed);
        let _ = ka.join();
    }

    #[test]
    fn upgrade_rejects() {
        let a = start_server();
        // missing key
        let mut s = tconn(a);
        s.write_all(b"GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\r\n")
            .unwrap();
        let mut b = [0u8; 64];
        let n = s.read(&mut b).unwrap();
        assert!(String::from_utf8_lossy(&b[..n]).contains("400"));
        // wrong version
        let mut s = tconn(a);
        s.write_all(b"GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: abc\r\nSec-WebSocket-Version: 8\r\n\r\n")
            .unwrap();
        let n = s.read(&mut b).unwrap();
        assert!(String::from_utf8_lossy(&b[..n]).contains("400"));
    }

    #[test]
    fn json_sha1_vectors() {
        // known sha1 of "abc"
        assert_eq!(
            hex(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(b64(b"hello"), "aGVsbG8=");
        assert_eq!(
            b64(&sha1(b"dGhlIHNhbXBsZSBub25jZQ==258EAFA5-E914-47DA-95CA-C5AB0DC85B11")),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
        assert!(jv_parse(b"{\"a\":1,\"b\":[true,null,\"x\\u00e9\"]}").is_ok());
        assert!(jv_parse(b"{\"a\":1}x").is_err());
        assert!(jv_parse(b"{\"a\":01}").is_err());
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{:02x}", x)).collect()
    }
}
