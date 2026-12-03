use std::collections::hash_map::RandomState;
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, Hasher};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::{watch, Notify};
use tokio::time::{interval_at, sleep, sleep_until, timeout, Instant, MissedTickBehavior};

const MAX_QUEUE_MSGS: usize = 1000;
const MAX_QUEUE_BYTES: usize = 1 << 20;
const MAX_TOPICS: usize = 200;
const MAX_DATA_CHARS: usize = 16384;
const MAX_WS_MSG: u64 = 4096;
const MAX_HEAD: usize = 32 * 1024;
const MAX_BODY: usize = 1 << 20;
const GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

// ---------------------------------------------------------------- state

#[derive(Default)]
struct Topic {
    last: u64,
    subs: HashMap<u64, Arc<Client>>,
}

struct App {
    topics: Mutex<HashMap<String, Topic>>,
    clients: AtomicU64,
    dropped: AtomicU64,
    next_id: AtomicU64,
    hello: Arc<Vec<u8>>,
    shutdown: watch::Sender<bool>,
}

#[derive(Default)]
struct CState {
    queue: VecDeque<(Arc<Vec<u8>>, usize)>,
    count: usize,
    bytes: usize,
    closed: bool,
    kill: Option<u16>,
    topics: HashSet<String>,
}

struct Client {
    id: u64,
    st: Mutex<CState>,
    notify: Notify,
}

fn lk<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Append a frame to a client's outbound queue. Never blocks. If the client
/// falls too far behind it is marked for closing (1013) and its queue freed.
/// Returns true if the client should be woken.
fn enqueue(app: &App, st: &mut CState, f: Arc<Vec<u8>>, size: usize) -> bool {
    if st.closed {
        return false;
    }
    st.queue.push_back((f, size));
    st.count += 1;
    st.bytes += size;
    if st.count > MAX_QUEUE_MSGS || st.bytes > MAX_QUEUE_BYTES {
        st.closed = true;
        st.queue.clear();
        st.count = 0;
        st.bytes = 0;
        st.kill = Some(1013);
        app.dropped.fetch_add(1, Ordering::SeqCst);
    }
    true
}

fn publish(app: &App, topic: &str, data: &str) -> u64 {
    let data_json = serde_json::to_string(data).unwrap_or_else(|_| "\"\"".to_string());
    let mut wake: Vec<Arc<Client>> = Vec::new();
    let n;
    {
        let mut g = lk(&app.topics);
        let t = g.entry(topic.to_string()).or_default();
        t.last += 1;
        n = t.last;
        if !t.subs.is_empty() {
            let payload = format!(
                "{{\"topic\":\"{}\",\"n\":{},\"data\":{}}}",
                topic, n, data_json
            );
            let f = Arc::new(frame(0x1, payload.as_bytes()));
            for c in t.subs.values() {
                let mut st = lk(&c.st);
                if enqueue(app, &mut st, f.clone(), data.len()) {
                    wake.push(c.clone());
                }
            }
        }
    }
    for c in wake {
        c.notify.notify_one();
    }
    n
}

fn do_sub(app: &App, client: &Arc<Client>, topic: String) -> Result<(), u16> {
    let wake;
    {
        let mut g = lk(&app.topics);
        let mut st = lk(&client.st);
        if st.closed {
            return Ok(());
        }
        if !st.topics.contains(&topic) {
            if st.topics.len() >= MAX_TOPICS {
                return Err(1008);
            }
            st.topics.insert(topic.clone());
            g.entry(topic.clone())
                .or_default()
                .subs
                .insert(client.id, client.clone());
        }
        let last = g.get(&topic).map(|t| t.last).unwrap_or(0);
        let reply = format!("{{\"sub\":\"{}\",\"last\":{}}}", topic, last);
        wake = enqueue(app, &mut st, Arc::new(frame(0x1, reply.as_bytes())), 0);
    }
    if wake {
        client.notify.notify_one();
    }
    Ok(())
}

fn do_unsub(app: &App, client: &Arc<Client>, topic: String) {
    let wake;
    {
        let mut g = lk(&app.topics);
        let mut st = lk(&client.st);
        if st.closed {
            return;
        }
        if st.topics.remove(&topic) {
            if let Some(t) = g.get_mut(&topic) {
                t.subs.remove(&client.id);
            }
        }
        let reply = format!("{{\"unsub\":\"{}\"}}", topic);
        wake = enqueue(app, &mut st, Arc::new(frame(0x1, reply.as_bytes())), 0);
    }
    if wake {
        client.notify.notify_one();
    }
}

fn cleanup(app: &App, client: &Arc<Client>) {
    let topics: Vec<String> = {
        let mut st = lk(&client.st);
        st.closed = true;
        st.queue.clear();
        st.count = 0;
        st.bytes = 0;
        st.topics.drain().collect()
    };
    {
        let mut g = lk(&app.topics);
        for t in topics {
            if let Some(tp) = g.get_mut(&t) {
                tp.subs.remove(&client.id);
            }
        }
    }
    app.clients.fetch_sub(1, Ordering::SeqCst);
}

// ---------------------------------------------------------------- helpers

fn valid_topic(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 60
        && s
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
}

fn frame(op: u8, payload: &[u8]) -> Vec<u8> {
    let n = payload.len();
    let mut v = Vec::with_capacity(n + 10);
    v.push(0x80 | op);
    if n < 126 {
        v.push(n as u8);
    } else if n < 65536 {
        v.push(126);
        v.extend_from_slice(&(n as u16).to_be_bytes());
    } else {
        v.push(127);
        v.extend_from_slice(&(n as u64).to_be_bytes());
    }
    v.extend_from_slice(payload);
    v
}

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let mut msg = data.to_vec();
    let bitlen = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, wi) in w.iter().enumerate() {
            let (f, k): (u32, u32) = if i < 20 {
                ((b & c) | ((!b) & d), 0x5A827999)
            } else if i < 40 {
                (b ^ c ^ d, 0x6ED9EBA1)
            } else if i < 60 {
                ((b & c) | (b & d) | (c & d), 0x8F1BBCDC)
            } else {
                (b ^ c ^ d, 0xCA62C1D6)
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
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

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64(data: &[u8]) -> String {
    let mut s = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        s.push(B64[((n >> 18) & 63) as usize] as char);
        s.push(B64[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            s.push(B64[((n >> 6) & 63) as usize] as char);
        } else {
            s.push('=');
        }
        if chunk.len() > 2 {
            s.push(B64[(n & 63) as usize] as char);
        } else {
            s.push('=');
        }
    }
    s
}

fn valid_key(k: &str) -> bool {
    let b = k.as_bytes();
    b.len() == 24 && b[22] == b'=' && b[23] == b'=' && b[..22].iter().all(|c| B64.contains(c))
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    if h.len() < n.len() {
        return None;
    }
    h.windows(n.len()).position(|w| w == n)
}

fn valid_close_code(c: u16) -> bool {
    matches!(c, 1000..=1003 | 1007..=1014 | 3000..=4999)
}

#[allow(deprecated)]
fn break_connection(s: &TcpStream) {
    let _ = s.set_linger(Some(Duration::ZERO));
}

// ---------------------------------------------------------------- HTTP

struct Req {
    method: String,
    path: String,
    version: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

enum ReqErr {
    Closed,
    Bad(u16),
}

fn header<'a>(h: &'a [(String, String)], name: &str) -> Option<&'a str> {
    h.iter()
        .find(|(k, _)| k.as_str() == name)
        .map(|(_, v)| v.as_str())
}

async fn read_more(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Result<(), ReqErr> {
    let mut tmp = [0u8; 8192];
    match stream.read(&mut tmp).await {
        Ok(0) | Err(_) => Err(ReqErr::Closed),
        Ok(n) => {
            buf.extend_from_slice(&tmp[..n]);
            Ok(())
        }
    }
}

async fn read_line(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Result<Vec<u8>, ReqErr> {
    loop {
        if let Some(p) = find(&buf[..], b"\r\n") {
            let line = buf[..p].to_vec();
            buf.drain(..p + 2);
            return Ok(line);
        }
        if buf.len() > 8192 {
            return Err(ReqErr::Bad(400));
        }
        read_more(stream, buf).await?;
    }
}

async fn read_req(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Result<Req, ReqErr> {
    let hend = loop {
        while buf.starts_with(b"\r\n") {
            buf.drain(..2);
        }
        if let Some(p) = find(&buf[..], b"\r\n\r\n") {
            break p;
        }
        if buf.len() > MAX_HEAD {
            return Err(ReqErr::Bad(400));
        }
        read_more(stream, buf).await?;
    };
    let head = String::from_utf8_lossy(&buf[..hend]).into_owned();
    buf.drain(..hend + 4);

    let mut lines = head.split("\r\n");
    let rl = lines.next().unwrap_or("");
    let parts: Vec<&str> = rl.split_whitespace().collect();
    if parts.len() != 3 || !parts[2].starts_with("HTTP/1.") {
        return Err(ReqErr::Bad(400));
    }
    let mut headers = Vec::new();
    for line in lines {
        match line.split_once(':') {
            Some((k, v)) => headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string())),
            None => return Err(ReqErr::Bad(400)),
        }
    }

    let te = header(&headers, "transfer-encoding").map(|s| s.to_ascii_lowercase());
    let expect = header(&headers, "expect")
        .map(|s| s.eq_ignore_ascii_case("100-continue"))
        .unwrap_or(false);
    let cl = match header(&headers, "content-length") {
        Some(v) => Some(v.trim().parse::<usize>().map_err(|_| ReqErr::Bad(400))?),
        None => None,
    };

    let mut body = Vec::new();
    if let Some(te) = te {
        if !te.contains("chunked") {
            return Err(ReqErr::Bad(400));
        }
        if expect {
            stream
                .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                .await
                .map_err(|_| ReqErr::Closed)?;
        }
        loop {
            let line = read_line(stream, buf).await?;
            let line = String::from_utf8_lossy(&line).into_owned();
            let size_str = line.split(';').next().unwrap_or("").trim().to_string();
            let size = usize::from_str_radix(&size_str, 16).map_err(|_| ReqErr::Bad(400))?;
            if size == 0 {
                loop {
                    let t = read_line(stream, buf).await?;
                    if t.is_empty() {
                        break;
                    }
                }
                break;
            }
            if body.len() + size > MAX_BODY {
                return Err(ReqErr::Bad(413));
            }
            while buf.len() < size + 2 {
                read_more(stream, buf).await?;
            }
            body.extend_from_slice(&buf[..size]);
            buf.drain(..size + 2);
        }
    } else if let Some(cl) = cl {
        if cl > MAX_BODY {
            return Err(ReqErr::Bad(413));
        }
        if expect && buf.len() < cl {
            stream
                .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                .await
                .map_err(|_| ReqErr::Closed)?;
        }
        while buf.len() < cl {
            read_more(stream, buf).await?;
        }
        body = buf[..cl].to_vec();
        buf.drain(..cl);
    }

    Ok(Req {
        method: parts[0].to_string(),
        path: parts[1].to_string(),
        version: parts[2].to_string(),
        headers,
        body,
    })
}

fn err_json(msg: &str) -> String {
    format!("{{\"error\":\"{}\"}}", msg)
}

fn http_resp(code: u16, body: &str, close: bool) -> Vec<u8> {
    let reason = match code {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        _ => "Error",
    };
    format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{}\r\n{}",
        code,
        reason,
        body.len(),
        if close { "Connection: close\r\n" } else { "" },
        body
    )
    .into_bytes()
}

fn handle_publish(app: &App, body: &[u8]) -> (u16, String) {
    let bad = || (400u16, err_json("malformed"));
    let v: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => return bad(),
    };
    let obj = match v.as_object() {
        Some(o) => o,
        None => return bad(),
    };
    for k in obj.keys() {
        if k.as_str() != "topic" && k.as_str() != "data" {
            return bad();
        }
    }
    let topic = match obj.get("topic").and_then(|t| t.as_str()) {
        Some(t) if valid_topic(t) => t,
        _ => return bad(),
    };
    let data = match obj.get("data").and_then(|d| d.as_str()) {
        Some(d) => d,
        None => return bad(),
    };
    if data.chars().count() > MAX_DATA_CHARS {
        return (413, err_json("data too long"));
    }
    let n = publish(app, topic, data);
    (200, format!("{{\"n\":{}}}", n))
}

fn ws_accept(req: &Req) -> Option<String> {
    if req.version != "HTTP/1.1" {
        return None;
    }
    let up = header(&req.headers, "upgrade")?;
    if !up
        .split(',')
        .any(|t| t.trim().eq_ignore_ascii_case("websocket"))
    {
        return None;
    }
    let conn = header(&req.headers, "connection")?;
    if !conn
        .split(',')
        .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
    {
        return None;
    }
    if header(&req.headers, "sec-websocket-version")?.trim() != "13" {
        return None;
    }
    let key = header(&req.headers, "sec-websocket-key")?.trim();
    if !valid_key(key) {
        return None;
    }
    let mut s = key.as_bytes().to_vec();
    s.extend_from_slice(GUID);
    Some(b64(&sha1(&s)))
}

async fn handle_http(mut stream: TcpStream, app: Arc<App>) {
    let mut buf: Vec<u8> = Vec::new();
    loop {
        let req = match timeout(Duration::from_secs(10), read_req(&mut stream, &mut buf)).await {
            Err(_) => return,
            Ok(Err(ReqErr::Closed)) => return,
            Ok(Err(ReqErr::Bad(code))) => {
                let msg = if code == 413 { "too large" } else { "malformed" };
                let _ = timeout(
                    Duration::from_secs(5),
                    stream.write_all(&http_resp(code, &err_json(msg), true)),
                )
                .await;
                return;
            }
            Ok(Ok(r)) => r,
        };
        let path = req.path.split('?').next().unwrap_or("").to_string();
        let conn_hdr = header(&req.headers, "connection")
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        let close = conn_hdr.contains("close")
            || (req.version == "HTTP/1.0" && !conn_hdr.contains("keep-alive"));

        let (code, body) = match path.as_str() {
            "/ws" => {
                if req.method != "GET" {
                    (405, err_json("method not allowed"))
                } else {
                    match ws_accept(&req) {
                        Some(acc) => {
                            let resp = format!(
                                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
                                acc
                            );
                            match timeout(Duration::from_secs(10), stream.write_all(resp.as_bytes()))
                                .await
                            {
                                Ok(Ok(())) => {}
                                _ => return,
                            }
                            run_ws(stream, buf, app).await;
                            return;
                        }
                        None => (400, err_json("bad websocket upgrade")),
                    }
                }
            }
            "/publish" => {
                if req.method != "POST" {
                    (405, err_json("method not allowed"))
                } else {
                    handle_publish(&app, &req.body)
                }
            }
            "/stats" => {
                if req.method != "GET" {
                    (405, err_json("method not allowed"))
                } else {
                    (
                        200,
                        format!(
                            "{{\"clients\":{},\"dropped\":{}}}",
                            app.clients.load(Ordering::SeqCst),
                            app.dropped.load(Ordering::SeqCst)
                        ),
                    )
                }
            }
            _ => (404, err_json("not found")),
        };
        let out = http_resp(code, &body, close);
        match timeout(Duration::from_secs(10), stream.write_all(&out)).await {
            Ok(Ok(())) => {}
            _ => return,
        }
        if close {
            let _ = stream.shutdown().await;
            return;
        }
    }
}

// ---------------------------------------------------------------- WebSocket

#[derive(PartialEq, Clone, Copy)]
enum Phase {
    Open,
    Closing,
    Draining,
}

struct Conn {
    app: Arc<App>,
    client: Arc<Client>,
    phase: Phase,
    deadline: Instant,
    ctrl: VecDeque<Arc<Vec<u8>>>,
    close_frame: Option<Arc<Vec<u8>>>,
    out: Option<Arc<Vec<u8>>>,
    opos: usize,
    rbuf: Vec<u8>,
    in_msg: bool,
    msg: Vec<u8>,
    last_recv: Instant,
}

impl Conn {
    /// Start the closing handshake: stop all delivery, send a close frame
    /// after any partly written frame, then end within the deadline.
    fn begin_close(&mut self, code: Option<u16>) {
        if self.phase != Phase::Open {
            return;
        }
        self.phase = Phase::Closing;
        self.deadline = Instant::now() + Duration::from_millis(1500);
        {
            let mut st = lk(&self.client.st);
            st.closed = true;
            st.queue.clear();
            st.count = 0;
            st.bytes = 0;
        }
        self.ctrl.clear();
        if self.opos == 0 {
            self.out = None;
        }
        self.rbuf.clear();
        let payload: Vec<u8> = match code {
            Some(c) => c.to_be_bytes().to_vec(),
            None => Vec::new(),
        };
        self.close_frame = Some(Arc::new(frame(0x8, &payload)));
    }

    fn check_kill(&mut self) {
        let k = {
            let mut st = lk(&self.client.st);
            st.kill.take()
        };
        if let Some(c) = k {
            self.begin_close(Some(c));
        }
    }

    fn fill_out(&mut self) {
        if self.phase == Phase::Open {
            self.check_kill();
        }
        if self.out.is_some() {
            return;
        }
        match self.phase {
            Phase::Open => {
                if let Some(f) = self.ctrl.pop_front() {
                    self.out = Some(f);
                    self.opos = 0;
                    return;
                }
                let mut st = lk(&self.client.st);
                if let Some((f, sz)) = st.queue.pop_front() {
                    st.count = st.count.saturating_sub(1);
                    st.bytes = st.bytes.saturating_sub(sz);
                    self.out = Some(f);
                    self.opos = 0;
                }
            }
            Phase::Closing => {
                if let Some(f) = self.close_frame.take() {
                    self.out = Some(f);
                    self.opos = 0;
                }
            }
            Phase::Draining => {}
        }
    }

    fn process(&mut self) {
        loop {
            if self.phase != Phase::Open {
                self.rbuf.clear();
                return;
            }
            match self.next_frame() {
                Ok(None) => return,
                Ok(Some((fin, op, payload))) => self.on_frame(fin, op, payload),
                Err(code) => {
                    self.begin_close(Some(code));
                    return;
                }
            }
        }
    }

    fn next_frame(&mut self) -> Result<Option<(bool, u8, Vec<u8>)>, u16> {
        let b = &self.rbuf;
        if b.len() < 2 {
            return Ok(None);
        }
        let fin = b[0] & 0x80 != 0;
        if b[0] & 0x70 != 0 {
            return Err(1002);
        }
        let op = b[0] & 0x0f;
        if b[1] & 0x80 == 0 {
            return Err(1002);
        }
        let l7 = (b[1] & 0x7f) as u64;
        match op {
            0x8 | 0x9 | 0xA => {
                if !fin || l7 > 125 {
                    return Err(1002);
                }
            }
            0x0 => {
                if !self.in_msg {
                    return Err(1002);
                }
            }
            0x1 => {
                if self.in_msg {
                    return Err(1002);
                }
            }
            0x2 => {
                if self.in_msg {
                    return Err(1002);
                }
                return Err(1003);
            }
            _ => return Err(1002),
        }
        let (len, hl) = if l7 == 126 {
            if b.len() < 4 {
                return Ok(None);
            }
            (u16::from_be_bytes([b[2], b[3]]) as u64, 4usize)
        } else if l7 == 127 {
            if b.len() < 10 {
                return Ok(None);
            }
            let mut a = [0u8; 8];
            a.copy_from_slice(&b[2..10]);
            let v = u64::from_be_bytes(a);
            if v >> 63 != 0 {
                return Err(1002);
            }
            (v, 10usize)
        } else {
            (l7, 2usize)
        };
        if (op == 0x0 || op == 0x1) && self.msg.len() as u64 + len > MAX_WS_MSG {
            return Err(1009);
        }
        let len = len as usize;
        let total = hl + 4 + len;
        if b.len() < total {
            return Ok(None);
        }
        let mask = [b[hl], b[hl + 1], b[hl + 2], b[hl + 3]];
        let mut payload: Vec<u8> = b[hl + 4..total].to_vec();
        for (i, x) in payload.iter_mut().enumerate() {
            *x ^= mask[i & 3];
        }
        self.rbuf.drain(..total);
        Ok(Some((fin, op, payload)))
    }

    fn on_frame(&mut self, fin: bool, op: u8, payload: Vec<u8>) {
        match op {
            0x9 => {
                if self.ctrl.len() < 32 {
                    self.ctrl.push_back(Arc::new(frame(0xA, &payload)));
                }
            }
            0xA => {}
            0x8 => {
                if payload.len() == 1 {
                    self.begin_close(Some(1002));
                } else if payload.len() >= 2 {
                    let code = u16::from_be_bytes([payload[0], payload[1]]);
                    if !valid_close_code(code) {
                        self.begin_close(Some(1002));
                    } else if std::str::from_utf8(&payload[2..]).is_err() {
                        self.begin_close(Some(1007));
                    } else {
                        self.begin_close(Some(code));
                    }
                } else {
                    self.begin_close(None);
                }
            }
            0x1 => {
                if fin {
                    self.on_text(payload);
                } else {
                    self.in_msg = true;
                    self.msg = payload;
                }
            }
            0x0 => {
                self.msg.extend_from_slice(&payload);
                if fin {
                    self.in_msg = false;
                    let m = std::mem::take(&mut self.msg);
                    self.on_text(m);
                }
            }
            _ => {}
        }
    }

    fn on_text(&mut self, data: Vec<u8>) {
        let s = match String::from_utf8(data) {
            Ok(s) => s,
            Err(_) => {
                self.begin_close(Some(1007));
                return;
            }
        };
        let (is_sub, topic) = match parse_cmd(&s) {
            Some(x) => x,
            None => {
                self.begin_close(Some(1008));
                return;
            }
        };
        let app = self.app.clone();
        let client = self.client.clone();
        if is_sub {
            if let Err(c) = do_sub(&app, &client, topic) {
                self.begin_close(Some(c));
            }
        } else {
            do_unsub(&app, &client, topic);
        }
    }
}

fn parse_cmd(text: &str) -> Option<(bool, String)> {
    let v: Value = serde_json::from_str(text).ok()?;
    let obj = v.as_object()?;
    if obj.len() != 1 {
        return None;
    }
    let (k, val) = obj.iter().next()?;
    let t = val.as_str()?;
    if !valid_topic(t) {
        return None;
    }
    match k.as_str() {
        "sub" => Some((true, t.to_string())),
        "unsub" => Some((false, t.to_string())),
        _ => None,
    }
}

async fn run_ws(mut stream: TcpStream, rbuf: Vec<u8>, app: Arc<App>) {
    let id = app.next_id.fetch_add(1, Ordering::SeqCst);
    let client = Arc::new(Client {
        id,
        st: Mutex::new(CState::default()),
        notify: Notify::new(),
    });
    app.clients.fetch_add(1, Ordering::SeqCst);

    let now = Instant::now();
    let mut conn = Conn {
        app: app.clone(),
        client: client.clone(),
        phase: Phase::Open,
        deadline: now + Duration::from_secs(86400),
        ctrl: VecDeque::new(),
        close_frame: None,
        out: Some(app.hello.clone()),
        opos: 0,
        rbuf,
        in_msg: false,
        msg: Vec::new(),
        last_recv: now,
    };
    let mut sd = app.shutdown.subscribe();
    if *sd.borrow_and_update() {
        conn.begin_close(Some(1001));
    }
    conn.process();

    let mut tick = interval_at(now + Duration::from_secs(2), Duration::from_secs(2));
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut tmp = vec![0u8; 8192];
    let mut hard = false;

    {
        let (mut rd, mut wr) = stream.split();
        loop {
            conn.fill_out();
            if conn.phase == Phase::Closing && conn.out.is_none() && conn.close_frame.is_none() {
                let _ = wr.shutdown().await;
                conn.phase = Phase::Draining;
            }
            let open = conn.phase == Phase::Open;
            let dl = conn.deadline;
            let out_arc = conn.out.clone();
            let wslice: &[u8] = match &out_arc {
                Some(a) => &a.as_slice()[conn.opos..],
                None => &[],
            };
            let remaining = wslice.len();

            tokio::select! {
                r = rd.read(&mut tmp) => {
                    match r {
                        Ok(n) if n > 0 => {
                            conn.last_recv = Instant::now();
                            if conn.phase == Phase::Open {
                                conn.rbuf.extend_from_slice(&tmp[..n]);
                                conn.process();
                            }
                        }
                        _ => break,
                    }
                }
                w = wr.write(wslice), if remaining > 0 => {
                    match w {
                        Ok(n) if n > 0 => {
                            if n >= remaining {
                                conn.out = None;
                                conn.opos = 0;
                            } else {
                                conn.opos += n;
                            }
                        }
                        _ => break,
                    }
                }
                _ = client.notify.notified() => {
                    if conn.phase == Phase::Open {
                        conn.check_kill();
                    }
                }
                _ = tick.tick() => {
                    if conn.phase == Phase::Open {
                        if conn.last_recv.elapsed() >= Duration::from_secs(10) {
                            conn.begin_close(Some(1001));
                        } else if conn.ctrl.len() < 32 {
                            conn.ctrl.push_back(Arc::new(frame(0x9, &[])));
                        }
                    }
                }
                _ = sleep_until(dl), if !open => {
                    hard = true;
                    break;
                }
                _ = sd.changed(), if open => {
                    conn.begin_close(Some(1001));
                }
            }
        }
    }
    if hard {
        break_connection(&stream);
    }
    drop(stream);
    drop(conn);
    cleanup(&app, &client);
}

// ---------------------------------------------------------------- main

#[tokio::main]
async fn main() {
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.trim().parse().ok())
        .unwrap_or(8080);
    let addr = SocketAddr::from(([127, 0, 0, 1], port));

    let mut term = signal(SignalKind::terminate()).expect("signal handler");
    let mut intr = signal(SignalKind::interrupt()).expect("signal handler");

    let sock = TcpSocket::new_v4().expect("socket");
    let _ = sock.set_reuseaddr(true);
    // Small kernel send buffers (inherited by accepted sockets) so that a
    // client that stops reading shows up quickly in our own queue.
    let _ = sock.set_send_buffer_size(64 * 1024);
    sock.bind(addr).expect("bind");
    let listener = sock.listen(1024).expect("listen");

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut hs = RandomState::new().build_hasher();
    hs.write_u128(nanos);
    hs.write_u32(std::process::id());
    let epoch = format!("{:x}-{:x}-{:016x}", nanos, std::process::id(), hs.finish());
    let hello = format!("{{\"hello\":\"{}\"}}", epoch);

    let (tx, _rx) = watch::channel(false);
    let app = Arc::new(App {
        topics: Mutex::new(HashMap::new()),
        clients: AtomicU64::new(0),
        dropped: AtomicU64::new(0),
        next_id: AtomicU64::new(1),
        hello: Arc::new(frame(0x1, hello.as_bytes())),
        shutdown: tx,
    });

    loop {
        tokio::select! {
            r = listener.accept() => {
                match r {
                    Ok((s, _)) => {
                        let _ = s.set_nodelay(true);
                        tokio::spawn(handle_http(s, app.clone()));
                    }
                    Err(_) => {
                        sleep(Duration::from_millis(10)).await;
                    }
                }
            }
            _ = term.recv() => break,
            _ = intr.recv() => break,
        }
    }
    drop(listener);
    app.shutdown.send_replace(true);
    let start = Instant::now();
    while app.clients.load(Ordering::SeqCst) > 0 && start.elapsed() < Duration::from_millis(2200) {
        sleep(Duration::from_millis(20)).await;
    }
    std::process::exit(0);
}
