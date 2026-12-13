use std::collections::{HashMap, HashSet};
use std::io;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use base64::Engine as _;
use futures_util::sink::SinkExt;
use futures_util::stream::StreamExt;
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch, Notify};
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::frame::Frame;
use tokio_tungstenite::tungstenite::protocol::frame::Utf8Bytes;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Role, WebSocketConfig};
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use tokio_tungstenite::WebSocketStream;

const MAX_DATA: usize = 16384;
const MAX_BODY: usize = 256 * 1024;
const MAX_MSG: usize = 4096;
const MAX_TOPICS: usize = 200;
const QUEUE: usize = 1000;
const MAX_BYTES: usize = 1024 * 1024;
const IDLE_MS: u64 = 10_000;
const PING_MS: u64 = 2_500;
const REQ_TIMEOUT: Duration = Duration::from_secs(10);

static START: OnceLock<Instant> = OnceLock::new();

fn now_ms() -> u64 {
    START.get_or_init(Instant::now).elapsed().as_millis() as u64
}

fn jstr(s: &str) -> String {
    serde_json::to_string(s).unwrap()
}

fn valid_topic(t: &str) -> bool {
    !t.is_empty()
        && t.len() <= 60
        && t.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
}

// ---------------------------------------------------------------- outgoing frames

enum Out {
    /// topic message: json, byte length of data (counts toward slow-client limits)
    Data(Arc<String>, usize),
    /// hello / sub-ack / unsub-ack: not counted toward slow-client limits
    Ctrl(String),
    Pong(Vec<u8>),
    Ping(Vec<u8>),
    /// graceful close: send through the websocket layer
    CloseG(u16, &'static str),
    /// close after a protocol error killed the websocket layer: raw frame to socket
    CloseP(u16, &'static str),
}

// ---------------------------------------------------------------- state

struct Client {
    id: u64,
    tx: mpsc::Sender<Out>,
    queued_msgs: AtomicUsize,
    queued_bytes: AtomicUsize,
    slow: AtomicBool,
    slow_notify: Notify,
    subs: Mutex<HashSet<String>>,
    last_seen: AtomicU64,
    last_ping: AtomicU64,
}

impl Client {
    fn touch(&self) {
        self.last_seen.store(now_ms(), Ordering::Relaxed);
    }
}

struct Registry {
    topics: HashMap<String, u64>,
    by_topic: HashMap<String, Vec<u64>>,
    clients: HashMap<u64, Arc<Client>>,
    dropped: u64,
    next_id: u64,
}

struct App {
    reg: Mutex<Registry>,
    hello: String,
    live: AtomicUsize,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
}

impl App {
    fn new() -> App {
        let epoch = uuid::Uuid::new_v4().to_string();
        let hello = format!("{{\"hello\":{}}}", jstr(&epoch));
        let (tx, rx) = watch::channel(false);
        App {
            reg: Mutex::new(Registry {
                topics: HashMap::new(),
                by_topic: HashMap::new(),
                clients: HashMap::new(),
                dropped: 0,
                next_id: 1,
            }),
            hello,
            live: AtomicUsize::new(0),
            shutdown_tx: tx,
            shutdown_rx: rx,
        }
    }

    fn set_shutdown(&self) {
        self.shutdown_tx.send(true).ok();
    }

    fn stats(&self) -> Response<String> {
        let reg = self.reg.lock().unwrap();
        json_resp(
            200,
            format!("{{\"clients\":{},\"dropped\":{}}}", reg.clients.len(), reg.dropped),
        )
    }

    /// Assigns the next number for the topic and hands the message to every
    /// current subscriber under one lock, so numbering and delivery are atomic.
    fn publish(&self, topic: String, data: String) -> u64 {
        let mut reg = self.reg.lock().unwrap();
        let n = {
            let c = reg.topics.entry(topic.clone()).or_insert(0u64);
            *c += 1;
            *c
        };
        let tj = jstr(&topic);
        let dj = jstr(&data);
        let json = Arc::new(format!("{{\"topic\":{tj},\"n\":{n},\"data\":{dj}}}"));
        let dlen = data.len();
        let subs: Vec<Arc<Client>> = if let Some(ids) = reg.by_topic.get(&topic) {
            ids.iter().filter_map(|id| reg.clients.get(id).cloned()).collect()
        } else {
            Vec::new()
        };
        for cl in subs {
            if cl.slow.load(Ordering::Relaxed) {
                continue;
            }
            let m = cl.queued_msgs.fetch_add(1, Ordering::Relaxed) + 1;
            let b = cl.queued_bytes.fetch_add(dlen, Ordering::Relaxed) + dlen;
            let ok = cl.tx.try_send(Out::Data(json.clone(), dlen)).is_ok();
            if !ok {
                cl.queued_msgs.fetch_sub(1, Ordering::Relaxed);
                cl.queued_bytes.fetch_sub(dlen, Ordering::Relaxed);
            }
            if !ok || m > QUEUE || b > MAX_BYTES {
                mark_slow(&mut reg, &cl);
            }
        }
        n
    }

    fn handle_sub(&self, c: &Arc<Client>, t: &str) -> Result<(), (u16, &'static str)> {
        if !valid_topic(t) {
            return Err((1008, "bad topic"));
        }
        let ack = {
            let mut reg = self.reg.lock().unwrap();
            {
                let mut subs = c.subs.lock().unwrap();
                if !subs.contains(t) {
                    if subs.len() >= MAX_TOPICS {
                        return Err((1008, "too many topics"));
                    }
                    subs.insert(t.to_string());
                    reg.by_topic.entry(t.to_string()).or_default().push(c.id);
                }
            }
            let l = reg.topics.get(t).copied().unwrap_or(0);
            format!("{{\"sub\":{},\"last\":{}}}", jstr(t), l)
        };
        self.push_ctrl(c, ack);
        Ok(())
    }

    fn handle_unsub(&self, c: &Arc<Client>, t: &str) -> Result<(), (u16, &'static str)> {
        if !valid_topic(t) {
            return Err((1008, "bad topic"));
        }
        {
            let mut reg = self.reg.lock().unwrap();
            if let Some(v) = reg.by_topic.get_mut(t) {
                v.retain(|x| *x != c.id);
                if v.is_empty() {
                    reg.by_topic.remove(t);
                }
            }
            c.subs.lock().unwrap().remove(t);
        }
        self.push_ctrl(c, format!("{{\"unsub\":{}}}", jstr(t)));
        Ok(())
    }

    fn push_ctrl(&self, c: &Arc<Client>, s: String) {
        if c.tx.try_send(Out::Ctrl(s)).is_err() {
            let mut reg = self.reg.lock().unwrap();
            mark_slow(&mut reg, c);
        }
    }

    fn register(&self) -> (Arc<Client>, mpsc::Receiver<Out>) {
        let mut reg = self.reg.lock().unwrap();
        let id = reg.next_id;
        reg.next_id += 1;
        let (tx, rx) = mpsc::channel::<Out>(QUEUE);
        let c = Arc::new(Client {
            id,
            tx,
            queued_msgs: AtomicUsize::new(0),
            queued_bytes: AtomicUsize::new(0),
            slow: AtomicBool::new(false),
            slow_notify: Notify::new(),
            subs: Mutex::new(HashSet::new()),
            last_seen: AtomicU64::new(now_ms()),
            last_ping: AtomicU64::new(now_ms()),
        });
        reg.clients.insert(id, c.clone());
        (c, rx)
    }

    fn cleanup(&self, c: &Arc<Client>) {
        let mut reg = self.reg.lock().unwrap();
        if reg.clients.remove(&c.id).is_some() {
            for t in c.subs.lock().unwrap().iter() {
                if let Some(v) = reg.by_topic.get_mut(t) {
                    v.retain(|x| *x != c.id);
                    if v.is_empty() {
                        reg.by_topic.remove(t);
                    }
                }
            }
        }
    }
}

fn mark_slow(reg: &mut Registry, c: &Arc<Client>) {
    if !c.slow.swap(true, Ordering::SeqCst) {
        reg.dropped += 1;
        c.slow_notify.notify_one();
    }
}

// ---------------------------------------------------------------- text handling

fn handle_text(app: &App, c: &Arc<Client>, text: &str) -> Result<(), (u16, &'static str)> {
    let v: serde_json::Value = serde_json::from_str(text).map_err(|_| (1008, "malformed"))?;
    let obj = v.as_object().ok_or((1008, "malformed"))?;
    if obj.len() != 1 {
        return Err((1008, "malformed"));
    }
    let (k, val) = obj.iter().next().unwrap();
    let s = val.as_str().ok_or((1008, "malformed"))?;
    match k.as_str() {
        "sub" => app.handle_sub(c, s),
        "unsub" => app.handle_unsub(c, s),
        _ => Err((1008, "unknown key")),
    }
}

fn map_ws_error(e: &WsError) -> Option<(u16, &'static str)> {
    match e {
        WsError::Protocol(p) => {
            // ProtocolError's variants are not public in this version; the debug
            // name tells us whether the connection is simply gone.
            let s = format!("{p:?}");
            if s.contains("Reset") || s.contains("AfterClosing") {
                None
            } else {
                Some((1002, "protocol"))
            }
        }
        WsError::Utf8(_) => Some((1007, "bad utf-8")),
        WsError::Capacity(_) => Some((1009, "message too large")),
        _ => None,
    }
}

// ---------------------------------------------------------------- send helpers / pinger

fn close_frame(code: u16, reason: &'static str) -> CloseFrame {
    CloseFrame { code: CloseCode::Iana(code), reason: reason.into() }
}

async fn do_send(ws: &mut WebSocketStream<TcpStream>, m: Message, to: Duration) -> bool {
    tokio::time::timeout(to, ws.send(m))
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false)
}

async fn graceful_close(ws: &mut WebSocketStream<TcpStream>, code: u16, reason: &'static str) {
    let _ = tokio::time::timeout(
        Duration::from_millis(1500),
        ws.close(Some(close_frame(code, reason))),
    )
    .await;
}

/// The websocket layer is dead after a protocol error, so the close frame is
/// built by hand and pushed straight to the socket.
fn raw_write_close(ws: &mut WebSocketStream<TcpStream>, code: u16, reason: &'static str) {
    let mut buf: Vec<u8> = Vec::new();
    let _ = Frame::close(Some(close_frame(code, reason))).format(&mut buf);
    let sock = ws.get_mut();
    let _ = sock.try_write(&buf);
}

/// true = keep going, false = end the connection task
async fn send_out(ws: &mut WebSocketStream<TcpStream>, c: &Arc<Client>, o: Out, to: Duration) -> bool {
    match o {
        Out::Data(s, dlen) => {
            c.queued_msgs.fetch_sub(1, Ordering::Relaxed);
            c.queued_bytes.fetch_sub(dlen, Ordering::Relaxed);
            match Utf8Bytes::try_from((*s).clone()) {
                Ok(t) => do_send(ws, Message::Text(t), to).await,
                Err(_) => false,
            }
        }
        Out::Ctrl(s) => match Utf8Bytes::try_from(s) {
            Ok(t) => do_send(ws, Message::Text(t), to).await,
            Err(_) => false,
        },
        Out::Pong(p) => do_send(ws, Message::Pong(p.into()), to).await,
        Out::Ping(p) => do_send(ws, Message::Ping(p.into()), to).await,
        Out::CloseG(code, reason) => {
            graceful_close(ws, code, reason).await;
            false
        }
        Out::CloseP(code, reason) => {
            raw_write_close(ws, code, reason);
            false
        }
    }
}

async fn pinger_task(client: Arc<Client>, tx: mpsc::Sender<Out>, app: Arc<App>, exit: Arc<Notify>) {
    let mut sh = app.shutdown_rx.clone();
    loop {
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
            _ = exit.notified() => break,
            _ = sh.changed() => break,
        }
        if *sh.borrow() {
            break;
        }
        let now = now_ms();
        if now.saturating_sub(client.last_seen.load(Ordering::Relaxed)) > IDLE_MS {
            let _ = tx.try_send(Out::CloseG(1000, "idle"));
            break;
        }
        let lp = client.last_ping.load(Ordering::Relaxed);
        if now.saturating_sub(lp) >= PING_MS {
            client.last_ping.store(now, Ordering::Relaxed);
            let _ = tx.try_send(Out::Ping(b"p".to_vec()));
        }
    }
    app.live.fetch_sub(1, Ordering::SeqCst);
}

// ---------------------------------------------------------------- websocket connection

/// One task owns the whole websocket: reads, sends, ping/shutdown/slow signals.
/// The pinger only pushes frames into the queue.
async fn ws_connection(sock: TcpStream, app: Arc<App>) {
    app.live.fetch_add(1, Ordering::SeqCst);
    let cfg = WebSocketConfig::default().max_message_size(Some(MAX_MSG));
    let mut ws = WebSocketStream::from_raw_socket(sock, Role::Server, Some(cfg)).await;

    let (client, mut rx) = app.register();
    let exit = Arc::new(Notify::new());
    let _ = client.tx.try_send(Out::Ctrl(app.hello.clone()));

    app.live.fetch_add(1, Ordering::SeqCst);
    let p_client = client.clone();
    let p_tx = client.tx.clone();
    let p_app = app.clone();
    let p_exit = exit.clone();
    let pinger = tokio::spawn(async move {
        pinger_task(p_client, p_tx, p_app, p_exit).await;
    });

    let mut sh = app.shutdown_rx.clone();
    loop {
        tokio::select! {
            biased;
            _ = client.slow_notify.notified() => {
                graceful_close(&mut ws, 1013, "slow").await;
                break;
            }
            _ = sh.changed() => {
                graceful_close(&mut ws, 1001, "shutdown").await;
                break;
            }
            o = rx.recv() => {
                match o {
                    Some(o) => {
                        if !send_out(&mut ws, &client, o, Duration::from_secs(2)).await {
                            break;
                        }
                    }
                    None => break,
                }
            }
            r = ws.next() => {
                match r {
                    None => break,
                    Some(Ok(Message::Text(t))) => {
                        client.touch();
                        match handle_text(&app, &client, t.as_str()) {
                            Ok(()) => {}
                            Err((code, reason)) => {
                                graceful_close(&mut ws, code, reason).await;
                                break;
                            }
                        }
                    }
                    Some(Ok(Message::Binary(_))) => {
                        graceful_close(&mut ws, 1003, "binary").await;
                        break;
                    }
                    Some(Ok(Message::Ping(p))) => {
                        client.touch();
                        let _ = do_send(&mut ws, Message::Pong(p), Duration::from_millis(500)).await;
                    }
                    Some(Ok(Message::Pong(_))) => {
                        client.touch();
                    }
                    Some(Ok(Message::Close(cf))) => {
                        client.touch();
                        let code = cf.map(|c| c.code).unwrap_or(CloseCode::Normal);
                        let _ = tokio::time::timeout(
                            Duration::from_millis(500),
                            ws.close(Some(CloseFrame { code, reason: "closed".into() })),
                        )
                        .await;
                        break;
                    }
                    Some(Ok(Message::Frame(_))) => {}
                    Some(Err(e)) => {
                        if let Some((code, reason)) = map_ws_error(&e) {
                            raw_write_close(&mut ws, code, reason);
                        }
                        break;
                    }
                }
            }
        }
    }

    app.cleanup(&client);
    exit.notify_waiters();
    let _ = tokio::time::timeout(Duration::from_millis(300), pinger).await;
    app.live.fetch_sub(1, Ordering::SeqCst);
}

// ---------------------------------------------------------------- http

fn json_resp(status: u16, body: String) -> Response<String> {
    Response::builder()
        .status(StatusCode::from_u16(status).unwrap())
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .body(body)
        .unwrap()
}

fn ws_accept(key: &str) -> String {
    use sha1::{Digest, Sha1};
    let mut h = Sha1::new();
    h.update(key.as_bytes());
    h.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let d = h.finalize();
    base64::engine::general_purpose::STANDARD.encode(&d[..])
}

fn header_get(hdrs: &[(String, String)], name: &str) -> Option<String> {
    hdrs.iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.clone())
}

fn token_in(v: &str, tok: &str) -> bool {
    v.split(',').any(|t| t.trim().eq_ignore_ascii_case(tok))
}

fn plain_resp(status: u16, reason: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

/// Handles a websocket request on the raw socket: the connection's header
/// block has already been read into `head`.
async fn ws_serve(mut sock: TcpStream, head: Vec<u8>, app: Arc<App>) {
    let text = String::from_utf8_lossy(&head).into_owned();
    let mut lines = text.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or("");
    let path = parts
        .next()
        .unwrap_or("")
        .split('?')
        .next()
        .unwrap_or("");
    if method != "GET" || path != "/ws" {
        let resp = if method == "POST" && path == "/ws" {
            plain_resp(405, "Method Not Allowed", "{\"error\":\"method not allowed\"}")
        } else {
            plain_resp(400, "Bad Request", "{\"error\":\"not a websocket upgrade\"}")
        };
        let _ = sock.write_all(resp.as_bytes()).await;
        return;
    }
    let mut hdrs: Vec<(String, String)> = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            hdrs.push((k.trim().to_lowercase(), v.trim().to_string()));
        }
    }
    let conn_ok = header_get(&hdrs, "connection")
        .map(|v| token_in(&v, "upgrade"))
        .unwrap_or(false);
    let upg_ok = header_get(&hdrs, "upgrade")
        .map(|v| token_in(&v, "websocket"))
        .unwrap_or(false);
    let ver_ok = header_get(&hdrs, "sec-websocket-version")
        .map(|v| v == "13")
        .unwrap_or(false);
    let key = header_get(&hdrs, "sec-websocket-key").filter(|s| !s.is_empty());
    if !(conn_ok && upg_ok && ver_ok && key.is_some()) {
        let _ = sock
            .write_all(plain_resp(400, "Bad Request", "{\"error\":\"not a websocket upgrade\"}").as_bytes())
            .await;
        return;
    }
    let accept = ws_accept(&key.unwrap());
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    if sock.write_all(resp.as_bytes()).await.is_err() {
        return;
    }
    ws_connection(sock, app).await;
}

/// A TcpStream with bytes that were already peeked at, for handing the
/// connection to hyper after the websocket check.
struct Prefixed {
    pre: Vec<u8>,
    idx: usize,
    io: TcpStream,
}

impl AsyncRead for Prefixed {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if me.idx < me.pre.len() {
            let n = std::cmp::min(buf.remaining(), me.pre.len() - me.idx);
            buf.put_slice(&me.pre[me.idx..me.idx + n]);
            me.idx += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut me.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for Prefixed {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

async fn read_body(mut body: Incoming) -> Result<Vec<u8>, u8> {
    let mut out: Vec<u8> = Vec::new();
    loop {
        let f = match tokio::time::timeout(REQ_TIMEOUT, body.frame()).await {
            Ok(f) => f,
            Err(_) => return Err(2),
        };
        match f {
            Some(Ok(fr)) => {
                let d = match fr.into_data() {
                    Ok(d) => d,
                    Err(_) => return Err(2),
                };
                if out.len() + d.len() > MAX_BODY {
                    return Err(1);
                }
                out.extend_from_slice(&d);
            }
            Some(Err(_)) => return Err(2),
            None => break,
        }
    }
    Ok(out)
}

async fn handle_publish(req: Request<Incoming>, app: Arc<App>) -> Response<String> {
    let body = match read_body(req.into_body()).await {
        Ok(b) => b,
        Err(1) => return json_resp(413, "{\"error\":\"data too large\"}".to_string()),
        Err(_) => return json_resp(400, "{\"error\":\"malformed request\"}".to_string()),
    };
    let v: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => return json_resp(400, "{\"error\":\"malformed json\"}".to_string()),
    };
    let obj = match v.as_object() {
        Some(o) => o,
        None => return json_resp(400, "{\"error\":\"malformed json\"}".to_string()),
    };
    if obj.len() != 2 || !obj.contains_key("topic") || !obj.contains_key("data") {
        return json_resp(400, "{\"error\":\"malformed json\"}".to_string());
    }
    let topic = match obj["topic"].as_str() {
        Some(t) => t,
        None => return json_resp(400, "{\"error\":\"topic must be a string\"}".to_string()),
    };
    if !valid_topic(topic) {
        return json_resp(400, "{\"error\":\"invalid topic\"}".to_string());
    }
    let data = match obj["data"].as_str() {
        Some(d) => d,
        None => return json_resp(400, "{\"error\":\"data must be a string\"}".to_string()),
    };
    if data.chars().count() > MAX_DATA {
        return json_resp(413, "{\"error\":\"data too large\"}".to_string());
    }
    let n = app.publish(topic.to_string(), data.to_string());
    json_resp(200, format!("{{\"n\":{n}}}"))
}

async fn route(req: Request<Incoming>, app: Arc<App>) -> Response<String> {
    let path = req.uri().path();
    if path == "/publish" {
        if *req.method() == Method::POST {
            return match tokio::time::timeout(REQ_TIMEOUT, handle_publish(req, app)).await {
                Ok(r) => r,
                Err(_) => json_resp(408, "{\"error\":\"timeout\"}".to_string()),
            };
        }
        return json_resp(405, "{\"error\":\"method not allowed\"}".to_string());
    }
    if path == "/stats" {
        if *req.method() == Method::GET {
            return app.stats();
        }
        return json_resp(405, "{\"error\":\"method not allowed\"}".to_string());
    }
    if path == "/ws" {
        // GET/POST /ws are handled earlier, on the raw socket
        return json_resp(405, "{\"error\":\"method not allowed\"}".to_string());
    }
    json_resp(404, "{\"error\":\"not found\"}".to_string())
}

// ---------------------------------------------------------------- main

fn main() {
    START.set(Instant::now()).ok();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(run());
    std::process::exit(0);
}

async fn run() {
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(8080);
    let app = Arc::new(App::new());
    let listener = match TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("cannot bind 127.0.0.1:{port}: {e}");
            std::process::exit(1);
        }
    };
    eprintln!("listening on 127.0.0.1:{port}");

    let app2 = app.clone();
    tokio::spawn(async move {
        use tokio::signal::unix::{signal, SignalKind};
        let mut t = match signal(SignalKind::terminate()) {
            Ok(s) => s,
            Err(_) => return,
        };
        let mut i = match signal(SignalKind::interrupt()) {
            Ok(s) => s,
            Err(_) => return,
        };
        tokio::select! { _ = t.recv() => {}, _ = i.recv() => {} }
        app2.set_shutdown();
    });

    let mut sh = app.shutdown_rx.clone();
    loop {
        tokio::select! {
            r = listener.accept() => {
                if let Ok((mut sock, _)) = r {
                    let _ = sock.set_nodelay(true);
                    let st = app.clone();
                    tokio::spawn(async move {
                        // Peek the header block: websocket upgrades run on the raw
                        // socket; everything else goes to hyper. Headers must arrive
                        // within 10 s (rule 9).
                        use tokio::io::AsyncReadExt;
                        let mut head: Vec<u8> = Vec::new();
                        let mut tmp = [0u8; 4096];
                        let peeked = tokio::time::timeout(REQ_TIMEOUT, async {
                            loop {
                                if let Some(pos) = head.windows(4).position(|w| w == b"\r\n\r\n") {
                                    return Some(head[..pos + 4].to_vec());
                                }
                                if head.len() >= 64 * 1024 {
                                    return None;
                                }
                                match sock.read(&mut tmp).await {
                                    Ok(0) => return Some(head.clone()),
                                    Ok(n) => head.extend_from_slice(&tmp[..n]),
                                    Err(_) => return Some(head.clone()),
                                }
                            }
                        })
                        .await;
                        let head = match peeked {
                            Err(_) => return, // header timeout: close
                            Ok(None) => head, // oversized: let hyper deal with it
                            Ok(Some(h)) => h,
                        };
                        if head.starts_with(b"GET /ws ") || head.starts_with(b"POST /ws ") {
                            ws_serve(sock, head, st).await;
                            return;
                        }
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let st = st.clone();
                            async move { Ok::<_, std::convert::Infallible>(route(req, st).await) }
                        });
                        let io = hyper_util::rt::TokioIo::new(Prefixed { pre: head, idx: 0, io: sock });
                        let conn = hyper::server::conn::http1::Builder::new()
                            .header_read_timeout(Duration::from_secs(10))
                            .serve_connection(io, svc);
                        let _ = conn.await;
                    });
                }
            }
            _ = sh.changed() => break,
        }
    }

    // graceful: every writer flushes its 1001 close, then exit 0 (hard cap < 3 s)
    let _ = tokio::time::timeout(Duration::from_millis(2200), async {
        while app.live.load(Ordering::SeqCst) > 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
}
