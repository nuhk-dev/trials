use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use serde_json::Value;
use sha1::{Digest, Sha1};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, BufWriter};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

type Rd = BufReader<OwnedReadHalf>;

const MAX_QUEUE_MSGS: usize = 1000;
const MAX_QUEUE_BYTES: usize = 1 << 20;
const MAX_TOPICS: usize = 200;
const MAX_WS_MSG: u64 = 4096;
const MAX_DATA_CHARS: usize = 16384;
const MAX_BODY: usize = 1 << 20;
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const IDLE_LIMIT_MS: u64 = 10_000;
const PING_EVERY: Duration = Duration::from_secs(2);
const CLOSE_GRACE: Duration = Duration::from_secs(2);
const SLOW_GRACE: Duration = Duration::from_millis(1500);
const IDLE_GRACE: Duration = Duration::from_millis(1000);
const MAX_SKIP: u64 = 1 << 24;
const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

// ---------------------------------------------------------------------------
// Frames and per-client outbound queue
// ---------------------------------------------------------------------------

enum Frame {
    /// A published message, shared between all subscribers; counted toward limits.
    Msg(Arc<[u8]>),
    /// A reply / control frame; not counted.
    Ctrl(Vec<u8>),
}

impl Frame {
    fn bytes(&self) -> &[u8] {
        match self {
            Frame::Msg(b) => &b[..],
            Frame::Ctrl(v) => &v[..],
        }
    }
}

fn encode_frame(op: u8, payload: &[u8]) -> Vec<u8> {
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

fn close_payload(code: u16) -> Vec<u8> {
    code.to_be_bytes().to_vec()
}

struct OutQ {
    items: VecDeque<Frame>,
    /// Published messages waiting (queued or being written), and their bytes.
    msgs: usize,
    bytes: usize,
    /// Close frame payload to send; once set, nothing more is queued.
    closing: Option<Vec<u8>>,
}

struct Client {
    id: u64,
    born: Instant,
    last_ms: AtomicU64,
    out: Mutex<OutQ>,
    wake: Notify,
    kill: CancellationToken,
}

impl Client {
    fn new(id: u64) -> Self {
        Client {
            id,
            born: Instant::now(),
            last_ms: AtomicU64::new(0),
            out: Mutex::new(OutQ {
                items: VecDeque::new(),
                msgs: 0,
                bytes: 0,
                closing: None,
            }),
            wake: Notify::new(),
            kill: CancellationToken::new(),
        }
    }

    fn now_ms(&self) -> u64 {
        self.born.elapsed().as_millis() as u64
    }

    fn touch(&self) {
        self.last_ms.store(self.now_ms(), Ordering::Relaxed);
    }

    fn idle_ms(&self) -> u64 {
        self.now_ms().saturating_sub(self.last_ms.load(Ordering::Relaxed))
    }

    fn is_closing(&self) -> bool {
        lock(&self.out).closing.is_some()
    }

    fn push_ctrl(&self, f: Vec<u8>) {
        {
            let mut q = lock(&self.out);
            if q.closing.is_some() {
                return;
            }
            q.items.push_back(Frame::Ctrl(f));
        }
        self.wake.notify_one();
    }

    fn push_msg(&self, f: &Arc<[u8]>, dropped: &AtomicU64) {
        let mut q = lock(&self.out);
        if q.closing.is_some() {
            return;
        }
        q.items.push_back(Frame::Msg(f.clone()));
        q.msgs += 1;
        q.bytes += f.len();
        if q.msgs > MAX_QUEUE_MSGS || q.bytes > MAX_QUEUE_BYTES {
            q.items.clear();
            q.msgs = 0;
            q.bytes = 0;
            q.closing = Some(close_payload(1013));
            drop(q);
            dropped.fetch_add(1, Ordering::SeqCst);
            self.wake.notify_one();
            self.arm_kill(SLOW_GRACE);
            return;
        }
        drop(q);
        self.wake.notify_one();
    }

    /// Ask the writer to send a close frame; the connection is broken
    /// regardless after `grace`.
    fn request_close(&self, payload: Vec<u8>, grace: Duration) {
        {
            let mut q = lock(&self.out);
            if q.closing.is_some() {
                return;
            }
            q.closing = Some(payload);
        }
        self.wake.notify_one();
        self.arm_kill(grace);
    }

    fn arm_kill(&self, grace: Duration) {
        let k = self.kill.clone();
        tokio::spawn(async move {
            tokio::time::sleep(grace).await;
            k.cancel();
        });
    }
}

// ---------------------------------------------------------------------------
// Shared state
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Topic {
    last: u64,
    subs: HashMap<u64, Arc<Client>>,
}

struct ClientEntry {
    client: Arc<Client>,
    topics: HashSet<String>,
}

struct Hub {
    topics: HashMap<String, Topic>,
    clients: HashMap<u64, ClientEntry>,
}

struct State {
    hub: Mutex<Hub>,
    epoch_id: String,
    next_id: AtomicU64,
    open: AtomicUsize,
    dropped: AtomicU64,
    shutting: AtomicBool,
}

fn valid_topic(t: &str) -> bool {
    !t.is_empty()
        && t.len() <= 60
        && t
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
}

impl State {
    /// Numbering and hand-off happen under one lock, so every subscriber's
    /// queue receives a topic's messages in order and a `sub` reply sits
    /// exactly between messages <= L and > L.
    fn publish(&self, topic: &str, data: &str) -> u64 {
        let tj = serde_json::to_string(topic).unwrap_or_default();
        let dj = serde_json::to_string(data).unwrap_or_default();
        let mut hub = lock(&self.hub);
        if !hub.topics.contains_key(topic) {
            hub.topics.insert(topic.to_string(), Topic::default());
        }
        let t = match hub.topics.get_mut(topic) {
            Some(t) => t,
            None => return 0,
        };
        t.last += 1;
        let n = t.last;
        if !t.subs.is_empty() {
            let json = format!("{{\"topic\":{},\"n\":{},\"data\":{}}}", tj, n, dj);
            let frame: Arc<[u8]> = Arc::from(encode_frame(0x1, json.as_bytes()));
            for c in t.subs.values() {
                c.push_msg(&frame, &self.dropped);
            }
        }
        n
    }

    fn subscribe(&self, c: &Arc<Client>, topic: &str) -> Result<(), u16> {
        let mut guard = lock(&self.hub);
        let hub = &mut *guard;
        let entry = match hub.clients.get_mut(&c.id) {
            Some(e) => e,
            None => return Ok(()),
        };
        if !entry.topics.contains(topic) {
            if entry.topics.len() >= MAX_TOPICS {
                return Err(1008);
            }
            entry.topics.insert(topic.to_string());
        }
        if !hub.topics.contains_key(topic) {
            hub.topics.insert(topic.to_string(), Topic::default());
        }
        let last = match hub.topics.get_mut(topic) {
            Some(t) => {
                t.subs.insert(c.id, c.clone());
                t.last
            }
            None => 0,
        };
        let reply = format!(
            "{{\"sub\":{},\"last\":{}}}",
            serde_json::to_string(topic).unwrap_or_default(),
            last
        );
        c.push_ctrl(encode_frame(0x1, reply.as_bytes()));
        Ok(())
    }

    fn unsubscribe(&self, c: &Arc<Client>, topic: &str) -> Result<(), u16> {
        let mut guard = lock(&self.hub);
        let hub = &mut *guard;
        if let Some(e) = hub.clients.get_mut(&c.id) {
            e.topics.remove(topic);
        }
        if let Some(t) = hub.topics.get_mut(topic) {
            t.subs.remove(&c.id);
        }
        let reply = format!(
            "{{\"unsub\":{}}}",
            serde_json::to_string(topic).unwrap_or_default()
        );
        c.push_ctrl(encode_frame(0x1, reply.as_bytes()));
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Main / shutdown
// ---------------------------------------------------------------------------

#[tokio::main]
async fn main() {
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = signal(SignalKind::terminate()).expect("sigterm handler");
    let mut int = signal(SignalKind::interrupt()).expect("sigint handler");

    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.trim().parse().ok())
        .unwrap_or(8080);
    let listener = TcpListener::bind(("127.0.0.1", port))
        .await
        .expect("bind");

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let epoch_id = format!("{:x}-{:x}", nanos, std::process::id());

    let st = Arc::new(State {
        hub: Mutex::new(Hub {
            topics: HashMap::new(),
            clients: HashMap::new(),
        }),
        epoch_id,
        next_id: AtomicU64::new(1),
        open: AtomicUsize::new(0),
        dropped: AtomicU64::new(0),
        shutting: AtomicBool::new(false),
    });

    let st2 = st.clone();
    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((s, _)) => {
                    let _ = s.set_nodelay(true);
                    tokio::spawn(handle_conn(s, st2.clone()));
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        }
    });

    tokio::select! {
        _ = term.recv() => {}
        _ = int.recv() => {}
    }
    shutdown(&st).await;
    std::process::exit(0);
}

async fn shutdown(st: &State) {
    st.shutting.store(true, Ordering::SeqCst);
    let clients: Vec<Arc<Client>> = {
        let hub = lock(&st.hub);
        hub.clients.values().map(|e| e.client.clone()).collect()
    };
    for c in &clients {
        c.request_close(close_payload(1001), Duration::from_millis(1200));
    }
    drop(clients);
    let deadline = Instant::now() + Duration::from_millis(2000);
    while st.open.load(Ordering::SeqCst) > 0 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

struct Request {
    method: String,
    target: String,
    version: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    fn keep_alive(&self) -> bool {
        let conn = self.header("connection").unwrap_or("").to_ascii_lowercase();
        if self.version == "HTTP/1.0" {
            conn.split(',').any(|t| t.trim() == "keep-alive")
        } else {
            !conn.split(',').any(|t| t.trim() == "close")
        }
    }
}

/// Err(0) means "just drop the connection"; other errors are HTTP statuses.
async fn read_line(r: &mut Rd, limit: u64) -> Result<Option<String>, u16> {
    let mut buf = Vec::new();
    let n = match (&mut *r).take(limit).read_until(b'\n', &mut buf).await {
        Ok(n) => n,
        Err(_) => return Err(0),
    };
    if n == 0 {
        return Ok(None);
    }
    if buf.last() != Some(&b'\n') {
        return Err(if n as u64 >= limit { 400 } else { 0 });
    }
    buf.pop();
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    String::from_utf8(buf).map(Some).map_err(|_| 400)
}

async fn read_request(r: &mut Rd, w: &mut OwnedWriteHalf) -> Result<Option<Request>, u16> {
    let mut blanks = 0;
    let line = loop {
        match read_line(r, 8192).await? {
            None => return Ok(None),
            Some(l) if l.is_empty() => {
                blanks += 1;
                if blanks > 4 {
                    return Err(400);
                }
            }
            Some(l) => break l,
        }
    };
    let mut parts = line.split(' ').filter(|s| !s.is_empty());
    let method = parts.next().ok_or(400u16)?.to_string();
    let target = parts.next().ok_or(400u16)?.to_string();
    let version = parts.next().ok_or(400u16)?.to_string();
    if parts.next().is_some() || !version.starts_with("HTTP/1.") {
        return Err(400);
    }
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut total = 0usize;
    loop {
        let l = read_line(r, 8192).await?.ok_or(0u16)?;
        if l.is_empty() {
            break;
        }
        total += l.len();
        if total > 65536 || headers.len() > 200 {
            return Err(400);
        }
        let (k, v) = l.split_once(':').ok_or(400u16)?;
        headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
    }
    let mut req = Request {
        method,
        target,
        version,
        headers,
        body: Vec::new(),
    };

    let chunked = req
        .header("transfer-encoding")
        .map_or(false, |v| v.to_ascii_lowercase().contains("chunked"));
    let expect = req
        .header("expect")
        .map_or(false, |v| v.eq_ignore_ascii_case("100-continue"));

    if chunked {
        if expect {
            w.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                .await
                .map_err(|_| 0u16)?;
        }
        let mut body: Vec<u8> = Vec::new();
        loop {
            let l = read_line(r, 1024).await?.ok_or(0u16)?;
            let size_str = l.split(';').next().unwrap_or("").trim();
            let size = usize::from_str_radix(size_str, 16).map_err(|_| 400u16)?;
            if size == 0 {
                loop {
                    let t = read_line(r, 8192).await?.ok_or(0u16)?;
                    if t.is_empty() {
                        break;
                    }
                }
                break;
            }
            if body.len() + size > MAX_BODY {
                return Err(413);
            }
            let start = body.len();
            body.resize(start + size, 0);
            r.read_exact(&mut body[start..]).await.map_err(|_| 0u16)?;
            let crlf = read_line(r, 16).await?.ok_or(0u16)?;
            if !crlf.is_empty() {
                return Err(400);
            }
        }
        req.body = body;
    } else if let Some(cl) = req.header("content-length") {
        let n: usize = cl.trim().parse().map_err(|_| 400u16)?;
        if n > MAX_BODY {
            return Err(413);
        }
        if n > 0 {
            if expect {
                w.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                    .await
                    .map_err(|_| 0u16)?;
            }
            let mut body = vec![0u8; n];
            r.read_exact(&mut body).await.map_err(|_| 0u16)?;
            req.body = body;
        }
    }
    Ok(Some(req))
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        _ => "Error",
    }
}

fn err_body(status: u16) -> String {
    let msg = match status {
        400 => "malformed",
        404 => "not found",
        405 => "method not allowed",
        413 => "too large",
        _ => "error",
    };
    format!("{{\"error\":\"{}\"}}", msg)
}

async fn write_response(
    w: &mut OwnedWriteHalf,
    status: u16,
    body: &str,
    keep: bool,
) -> io::Result<()> {
    let mut s = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        status,
        reason(status),
        body.len()
    );
    if !keep {
        s.push_str("Connection: close\r\n");
    }
    s.push_str("\r\n");
    s.push_str(body);
    w.write_all(s.as_bytes()).await
}

/// Half-close and drain, so the peer reads our response instead of a reset.
async fn linger(mut r: Rd, mut w: OwnedWriteHalf) {
    let _ = tokio::time::timeout(Duration::from_secs(1), w.shutdown()).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        let mut buf = [0u8; 8192];
        loop {
            match r.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    })
    .await;
}

fn handle_publish(st: &State, body: &[u8]) -> (u16, String) {
    let v: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => return (400, err_body(400)),
    };
    let obj = match v.as_object() {
        Some(o) => o,
        None => return (400, err_body(400)),
    };
    let topic = match obj.get("topic").and_then(|t| t.as_str()) {
        Some(t) if valid_topic(t) => t,
        _ => return (400, err_body(400)),
    };
    let data = match obj.get("data").and_then(|d| d.as_str()) {
        Some(d) => d,
        None => return (400, err_body(400)),
    };
    if data.chars().count() > MAX_DATA_CHARS {
        return (413, err_body(413));
    }
    let n = st.publish(topic, data);
    (200, format!("{{\"n\":{}}}", n))
}

fn ws_accept(req: &Request) -> Option<String> {
    if req.version != "HTTP/1.1" {
        return None;
    }
    let has = |name: &str, tok: &str| -> bool {
        req.header(name).map_or(false, |v| {
            v.split(',').any(|t| t.trim().eq_ignore_ascii_case(tok))
        })
    };
    if !has("upgrade", "websocket") || !has("connection", "upgrade") {
        return None;
    }
    if req.header("sec-websocket-version").map(|v| v.trim()) != Some("13") {
        return None;
    }
    let key = req.header("sec-websocket-key")?.trim();
    let raw = base64::engine::general_purpose::STANDARD.decode(key).ok()?;
    if raw.len() != 16 {
        return None;
    }
    let mut h = Sha1::new();
    h.update(key.as_bytes());
    h.update(WS_GUID);
    let digest = h.finalize();
    Some(base64::engine::general_purpose::STANDARD.encode(&digest[..]))
}

async fn handle_conn(stream: TcpStream, st: Arc<State>) {
    let (rh, mut wh) = stream.into_split();
    let mut r: Rd = BufReader::with_capacity(16 * 1024, rh);
    loop {
        let req = match tokio::time::timeout(HTTP_TIMEOUT, read_request(&mut r, &mut wh)).await {
            Err(_) | Ok(Ok(None)) | Ok(Err(0)) => return,
            Ok(Err(code)) => {
                let _ = tokio::time::timeout(
                    Duration::from_secs(5),
                    write_response(&mut wh, code, &err_body(code), false),
                )
                .await;
                linger(r, wh).await;
                return;
            }
            Ok(Ok(Some(req))) => req,
        };
        let keep = req.keep_alive();
        let path = req.target.split('?').next().unwrap_or("");
        let (status, body) = match path {
            "/ws" => {
                if req.method != "GET" {
                    (405, err_body(405))
                } else if let Some(acc) = ws_accept(&req) {
                    let resp = format!(
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
                        acc
                    );
                    match tokio::time::timeout(HTTP_TIMEOUT, wh.write_all(resp.as_bytes())).await {
                        Ok(Ok(())) => {}
                        _ => return,
                    }
                    run_ws(r, wh, st).await;
                    return;
                } else {
                    (400, err_body(400))
                }
            }
            "/publish" => {
                if req.method != "POST" {
                    (405, err_body(405))
                } else {
                    handle_publish(&st, &req.body)
                }
            }
            "/stats" => {
                if req.method != "GET" {
                    (405, err_body(405))
                } else {
                    (
                        200,
                        format!(
                            "{{\"clients\":{},\"dropped\":{}}}",
                            st.open.load(Ordering::SeqCst),
                            st.dropped.load(Ordering::SeqCst)
                        ),
                    )
                }
            }
            _ => (404, err_body(404)),
        };
        match tokio::time::timeout(HTTP_TIMEOUT, write_response(&mut wh, status, &body, keep)).await {
            Ok(Ok(())) => {}
            _ => return,
        }
        if !keep {
            linger(r, wh).await;
            return;
        }
    }
}

// ---------------------------------------------------------------------------
// WebSocket
// ---------------------------------------------------------------------------

enum End {
    /// Peer vanished without a close handshake.
    Eof,
    /// A close is under way (sent and/or received); wait for the writer.
    Closing,
    /// Hard kill.
    Killed,
}

async fn run_ws(mut r: Rd, w: OwnedWriteHalf, st: Arc<State>) {
    let id = st.next_id.fetch_add(1, Ordering::SeqCst);
    let c = Arc::new(Client::new(id));
    let hello = format!(
        "{{\"hello\":{}}}",
        serde_json::to_string(&st.epoch_id).unwrap_or_default()
    );
    c.push_ctrl(encode_frame(0x1, hello.as_bytes()));
    {
        let mut hub = lock(&st.hub);
        hub.clients.insert(
            id,
            ClientEntry {
                client: c.clone(),
                topics: HashSet::new(),
            },
        );
    }
    st.open.fetch_add(1, Ordering::SeqCst);
    if st.shutting.load(Ordering::SeqCst) {
        c.request_close(close_payload(1001), Duration::from_millis(1000));
    }

    let mut writer = tokio::spawn(writer_loop(c.clone(), w));

    let end = tokio::select! {
        e = reader_loop(&c, &mut r, &st) => e,
        _ = c.kill.cancelled() => End::Killed,
    };
    match end {
        End::Eof | End::Killed => c.kill.cancel(),
        End::Closing => {
            tokio::select! {
                _ = &mut writer => {}
                _ = c.kill.cancelled() => {}
            }
        }
    }
    c.kill.cancel();
    writer.abort();
    drop(r);

    {
        let mut guard = lock(&st.hub);
        let hub = &mut *guard;
        if let Some(entry) = hub.clients.remove(&id) {
            for t in entry.topics.iter() {
                if let Some(tp) = hub.topics.get_mut(t) {
                    tp.subs.remove(&id);
                }
            }
        }
    }
    {
        let mut q = lock(&c.out);
        q.items.clear();
        if q.closing.is_none() {
            q.closing = Some(Vec::new());
        }
    }
    st.open.fetch_sub(1, Ordering::SeqCst);
}

async fn write_batch(w: &mut BufWriter<OwnedWriteHalf>, batch: &[Frame]) -> io::Result<()> {
    for f in batch {
        w.write_all(f.bytes()).await?;
    }
    w.flush().await
}

async fn writer_loop(c: Arc<Client>, w: OwnedWriteHalf) {
    let mut w = BufWriter::with_capacity(16 * 1024, w);
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_ping = Instant::now();
    loop {
        if c.idle_ms() > IDLE_LIMIT_MS {
            c.request_close(close_payload(1001), IDLE_GRACE);
        }
        if last_ping.elapsed() >= PING_EVERY {
            c.push_ctrl(encode_frame(0x9, b""));
            last_ping = Instant::now();
        }
        let (batch, close) = {
            let mut q = lock(&c.out);
            let batch: Vec<Frame> = q.items.drain(..).collect();
            (batch, q.closing.clone())
        };
        if !batch.is_empty() {
            let mut n_msgs = 0usize;
            let mut n_bytes = 0usize;
            for f in &batch {
                if let Frame::Msg(b) = f {
                    n_msgs += 1;
                    n_bytes += b.len();
                }
            }
            let res = tokio::select! {
                r = write_batch(&mut w, &batch) => r,
                _ = c.kill.cancelled() => return,
            };
            if res.is_err() {
                c.kill.cancel();
                return;
            }
            {
                let mut q = lock(&c.out);
                q.msgs = q.msgs.saturating_sub(n_msgs);
                q.bytes = q.bytes.saturating_sub(n_bytes);
            }
            drop(batch);
            continue;
        }
        if let Some(p) = close {
            let f = encode_frame(0x8, &p);
            tokio::select! {
                _ = async {
                    if w.write_all(&f).await.is_ok() && w.flush().await.is_ok() {
                        let _ = w.shutdown().await;
                    }
                } => {}
                _ = c.kill.cancelled() => {}
            }
            return;
        }
        tokio::select! {
            _ = c.wake.notified() => {}
            _ = tick.tick() => {}
            _ = c.kill.cancelled() => return,
        }
    }
}

async fn skip(r: &mut Rd, n: u64) -> bool {
    if n == 0 {
        return true;
    }
    match tokio::io::copy(&mut (&mut *r).take(n), &mut tokio::io::sink()).await {
        Ok(m) => m == n,
        Err(_) => false,
    }
}

fn check_frame(fin: bool, rsv: u8, op: u8, masked: bool, len: u64, in_frag: bool, cur: u64) -> u16 {
    if rsv != 0 || !masked {
        return 1002;
    }
    match op {
        8 | 9 | 10 => {
            if !fin || len > 125 {
                1002
            } else {
                0
            }
        }
        0 | 1 => {
            if (op == 0) != in_frag {
                1002
            } else if len >> 63 != 0 {
                1002
            } else if len > MAX_WS_MSG.saturating_sub(cur) {
                1009
            } else {
                0
            }
        }
        2 => {
            if in_frag {
                1002
            } else {
                1003
            }
        }
        _ => 1002,
    }
}

fn valid_close_code(code: u16) -> bool {
    matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999)
}

fn close_reply(p: &[u8]) -> Vec<u8> {
    if p.is_empty() {
        return Vec::new();
    }
    if p.len() == 1 {
        return close_payload(1002);
    }
    if std::str::from_utf8(&p[2..]).is_err() {
        return close_payload(1007);
    }
    let code = u16::from_be_bytes([p[0], p[1]]);
    if !valid_close_code(code) {
        return close_payload(1002);
    }
    close_payload(code)
}

fn handle_text(c: &Arc<Client>, s: &str, st: &State) -> Result<(), u16> {
    let v: Value = serde_json::from_str(s).map_err(|_| 1008u16)?;
    let obj = v.as_object().ok_or(1008u16)?;
    if obj.len() != 1 {
        return Err(1008);
    }
    let (k, val) = match obj.iter().next() {
        Some(kv) => kv,
        None => return Err(1008),
    };
    let topic = val.as_str().ok_or(1008u16)?;
    if !valid_topic(topic) {
        return Err(1008);
    }
    match k.as_str() {
        "sub" => st.subscribe(c, topic),
        "unsub" => st.unsubscribe(c, topic),
        _ => Err(1008),
    }
}

fn eof_end(closing: bool) -> End {
    if closing {
        End::Closing
    } else {
        End::Eof
    }
}

async fn reader_loop(c: &Arc<Client>, r: &mut Rd, st: &State) -> End {
    let mut closing = false;
    let mut frag: Option<Vec<u8>> = None;
    loop {
        if !closing && c.is_closing() {
            closing = true;
            frag = None;
        }
        let mut h = [0u8; 2];
        if r.read_exact(&mut h).await.is_err() {
            return eof_end(closing);
        }
        c.touch();
        let fin = h[0] & 0x80 != 0;
        let rsv = h[0] & 0x70;
        let op = h[0] & 0x0f;
        let masked = h[1] & 0x80 != 0;
        let len: u64 = match h[1] & 0x7f {
            126 => match r.read_u16().await {
                Ok(v) => v as u64,
                Err(_) => return eof_end(closing),
            },
            127 => match r.read_u64().await {
                Ok(v) => v,
                Err(_) => return eof_end(closing),
            },
            n => n as u64,
        };
        let mut mask = [0u8; 4];
        if masked && r.read_exact(&mut mask).await.is_err() {
            return eof_end(closing);
        }

        if closing {
            // Lenient: only look for the peer's close frame.
            if len > MAX_SKIP || !skip(r, len).await {
                return End::Closing;
            }
            if op == 8 {
                return End::Closing;
            }
            continue;
        }

        let cur = frag.as_ref().map_or(0, |b| b.len() as u64);
        let code = check_frame(fin, rsv, op, masked, len, frag.is_some(), cur);
        if code != 0 {
            // Close first, then skip the rest of the frame without waiting on it.
            c.request_close(close_payload(code), CLOSE_GRACE);
            closing = true;
            frag = None;
            if len > MAX_SKIP || !skip(r, len).await {
                return End::Closing;
            }
            continue;
        }

        let mut p = vec![0u8; len as usize];
        if r.read_exact(&mut p).await.is_err() {
            return End::Eof;
        }
        for (i, b) in p.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
        c.touch();

        match op {
            0x9 => c.push_ctrl(encode_frame(0xA, &p)),
            0xA => {}
            0x8 => {
                c.request_close(close_reply(&p), CLOSE_GRACE);
                return End::Closing;
            }
            _ => {
                if op == 1 {
                    frag = Some(Vec::new());
                }
                if let Some(buf) = frag.as_mut() {
                    buf.extend_from_slice(&p);
                }
                if fin {
                    let msg = frag.take().unwrap_or_default();
                    let res = match String::from_utf8(msg) {
                        Ok(s) => handle_text(c, &s, st),
                        Err(_) => Err(1007),
                    };
                    if let Err(code) = res {
                        c.request_close(close_payload(code), CLOSE_GRACE);
                        closing = true;
                    }
                }
            }
        }
    }
}
