use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use base64::Engine as _;
use futures_util::sink::SinkExt;
use futures_util::stream::{SplitSink, StreamExt};
use hyper::body::{BoxBody, Incoming};
use hyper::header::{HeaderMap, HeaderName, HeaderValue};
use hyper::service::service_fn;
use hyper::upgrade::{OnUpgraded, Upgraded};
use hyper::{Method, Request, Response, StatusCode};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch, Notify};
use tokio_tungstenite::tungstenite::protocol::frame::Frame;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::{Error as WsError, Message, Role, WebSocketConfig};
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

    fn stats(&self) -> Response<BoxBody> {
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
    use tungstenite::protocol::ProtocolError;
    match e {
        WsError::Protocol(p) => match p {
            ProtocolError::ResetWithoutClosingHandshake
            | ProtocolError::ReceivedAfterClosing
            | ProtocolError::SendAfterClosing => None,
            _ => Some((1002, "protocol")),
        },
        WsError::Utf8(_) => Some((1007, "bad utf-8")),
        WsError::Capacity(_) => Some((1009, "message too large")),
        _ => None,
    }
}

// ---------------------------------------------------------------- writer / pinger

type Sink = SplitSink<WebSocketStream<Upgraded>, Message>;

async fn do_send(sink: &mut Sink, m: Message, to: Duration) -> bool {
    tokio::time::timeout(to, sink.send(m))
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false)
}

async fn close_graceful(sink: &mut Sink, code: u16, reason: &'static str) {
    let m = Message::Close(Some(CloseFrame { code, reason: reason.into() }));
    let _ = tokio::time::timeout(Duration::from_millis(1500), sink.send(m)).await;
}

async fn raw_close(sink: &mut Sink, code: u16, reason: &'static str) {
    let mut buf: Vec<u8> = Vec::new();
    let cf = CloseFrame { code, reason: reason.into() };
    let _ = Frame::close(Some(cf)).format(&mut buf);
    let sock = sink.get_mut().get_mut();
    let _ = tokio::time::timeout(Duration::from_millis(500), async {
        let _ = sock.write_all(&buf).await;
        let _ = sock.shutdown().await;
    })
    .await;
}

/// true = keep going, false = stop the writer
async fn send_out(sink: &mut Sink, c: &Arc<Client>, o: Out, to: Duration) -> bool {
    match o {
        Out::Data(s, dlen) => {
            c.queued_msgs.fetch_sub(1, Ordering::Relaxed);
            c.queued_bytes.fetch_sub(dlen, Ordering::Relaxed);
            do_send(sink, Message::Text((*s).clone()), to).await
        }
        Out::Ctrl(s) => do_send(sink, Message::Text(s), to).await,
        Out::Pong(p) => do_send(sink, Message::Pong(p.into()), to).await,
        Out::Ping(p) => do_send(sink, Message::Ping(p.into()), to).await,
        Out::CloseG(code, reason) => {
            close_graceful(sink, code, reason).await;
            false
        }
        Out::CloseP(code, reason) => {
            raw_close(sink, code, reason).await;
            false
        }
    }
}

async fn writer_task(
    mut sink: Sink,
    mut rx: mpsc::Receiver<Out>,
    client: Arc<Client>,
    app: Arc<App>,
    exit: Arc<Notify>,
) {
    let mut sh = app.shutdown_rx.clone();
    loop {
        tokio::select! {
            biased;
            _ = client.slow_notify.notified() => {
                close_graceful(&mut sink, 1013, "slow").await;
                break;
            }
            _ = sh.changed() => {
                close_graceful(&mut sink, 1001, "shutdown").await;
                break;
            }
            _ = exit.notified() => {
                while let Ok(o) = rx.try_recv() {
                    if !send_out(&mut sink, &client, o, Duration::from_millis(300)).await {
                        break;
                    }
                }
                break;
            }
            m = rx.recv() => {
                match m {
                    Some(o) => {
                        if !send_out(&mut sink, &client, o, Duration::from_secs(2)).await {
                            break;
                        }
                    }
                    None => break,
                }
            }
        }
    }
    let _ = sink.close().await;
    app.live.fetch_sub(1, Ordering::SeqCst);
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

async fn ws_connection(up: OnUpgraded, app: Arc<App>) {
    app.live.fetch_add(1, Ordering::SeqCst);
    let up = match tokio::time::timeout(Duration::from_secs(10), up).await {
        Ok(Ok(u)) => u,
        _ => {
            app.live.fetch_sub(1, Ordering::SeqCst);
            return;
        }
    };
    let cfg = WebSocketConfig::default().max_message_size(Some(MAX_MSG));
    let ws = WebSocketStream::from_raw_socket(up, Role::Server, Some(cfg)).await;
    let (sink, mut stream) = ws.split();

    let (client, rx) = app.register();
    let exit = Arc::new(Notify::new());
    let _ = client.tx.try_send(Out::Ctrl(app.hello.clone()));

    app.live.fetch_add(2, Ordering::SeqCst);
    let w_client = client.clone();
    let w_app = app.clone();
    let w_exit = exit.clone();
    let writer = tokio::spawn(async move {
        writer_task(sink, rx, w_client, w_app, w_exit).await;
    });
    let p_client = client.clone();
    let p_tx = client.tx.clone();
    let p_app = app.clone();
    let p_exit = exit.clone();
    let pinger = tokio::spawn(async move {
        pinger_task(p_client, p_tx, p_app, p_exit).await;
    });

    loop {
        let item = stream.next().await;
        let done = match item {
            None => true,
            Some(Ok(Message::Text(t))) => {
                client.touch();
                match handle_text(&app, &client, t.as_str()) {
                    Ok(()) => false,
                    Err((code, reason)) => {
                        let _ = client.tx.try_send(Out::CloseG(code, reason));
                        true
                    }
                }
            }
            Some(Ok(Message::Binary(_))) => {
                let _ = client.tx.try_send(Out::CloseG(1003, "binary"));
                true
            }
            Some(Ok(Message::Ping(p))) => {
                client.touch();
                let _ = client.tx.try_send(Out::Pong(p.to_vec()));
                false
            }
            Some(Ok(Message::Pong(_))) => {
                client.touch();
                false
            }
            Some(Ok(Message::Close(cf))) => {
                client.touch();
                let code = cf.map(|c| c.code).unwrap_or(1000);
                let _ = client.tx.try_send(Out::CloseG(code, "closed"));
                true
            }
            Some(Err(e)) => {
                if let Some((code, reason)) = map_ws_error(&e) {
                    let _ = client.tx.try_send(Out::CloseP(code, reason));
                }
                true
            }
        };
        if done {
            break;
        }
    }

    app.cleanup(&client);
    exit.notify_waiters();
    drop(stream);
    let _ = tokio::time::timeout(Duration::from_millis(300), async {
        let _ = writer.await;
        let _ = pinger.await;
    })
    .await;
    app.live.fetch_sub(1, Ordering::SeqCst);
}

// ---------------------------------------------------------------- http

fn json_resp(status: u16, body: String) -> Response<BoxBody> {
    Response::builder()
        .status(StatusCode::from_u16(status).unwrap())
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .body(BoxBody::new(body))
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

fn has_token(v: &HeaderValue, tok: &str) -> bool {
    match v.to_str() {
        Ok(s) => s.split(',').any(|t| t.trim().eq_ignore_ascii_case(tok)),
        Err(_) => false,
    }
}

fn upgrade_key(h: &HeaderMap) -> Option<String> {
    let conn_ok = h
        .get(hyper::header::CONNECTION)
        .map(|v| has_token(v, "upgrade"))
        .unwrap_or(false);
    let upg_ok = h
        .get(HeaderName::from_static("upgrade"))
        .map(|v| has_token(v, "websocket"))
        .unwrap_or(false);
    let ver_ok = h
        .get(HeaderName::from_static("sec-websocket-version"))
        .map(|v| v.as_bytes() == b"13")
        .unwrap_or(false);
    let key = h
        .get(HeaderName::from_static("sec-websocket-key"))
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty())?;
    if conn_ok && upg_ok && ver_ok {
        Some(key)
    } else {
        None
    }
}

async fn ws_upgrade(req: Request<Incoming>, app: Arc<App>) -> Response<BoxBody> {
    let key = match upgrade_key(req.headers()) {
        Some(k) => k,
        None => return json_resp(400, "{\"error\":\"not a websocket upgrade\"}".to_string()),
    };
    let accept = ws_accept(&key);
    let mut req = req;
    let up = hyper::upgrade::on(&mut req);
    tokio::spawn(ws_connection(up, app));
    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(HeaderName::from_static("upgrade"), "websocket")
        .header(hyper::header::CONNECTION, "Upgrade")
        .header(HeaderName::from_static("sec-websocket-accept"), accept)
        .body(BoxBody::empty())
        .unwrap()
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

async fn handle_publish(req: Request<Incoming>, app: Arc<App>) -> Response<BoxBody> {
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

async fn route(req: Request<Incoming>, app: Arc<App>) -> Response<BoxBody> {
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
        if *req.method() == Method::GET {
            return ws_upgrade(req, app).await;
        }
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
                if let Ok((sock, _)) = r {
                    let _ = sock.set_nodelay(true);
                    let st = app.clone();
                    tokio::spawn(async move {
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let st = st.clone();
                            async move { Ok::<_, std::convert::Infallible>(route(req, st).await) }
                        });
                        let conn = hyper::server::conn::http1::Builder::new()
                            .header_read_timeout(Duration::from_secs(10))
                            .serve_connection(hyper_util::rt::TokioIo::new(sock), svc);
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
