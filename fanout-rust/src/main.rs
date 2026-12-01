use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::{self, Read};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant as StdInstant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use sha1::{Digest, Sha1};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::time::{interval, timeout, MissedTickBehavior};

const MAX_DATA_CHARS: usize = 16_384;
const MAX_HTTP_BODY: usize = 1024 * 1024;
const MAX_MSG_BYTES: u64 = 4096;
const MAX_PENDING_BYTES: usize = 1024 * 1024;
const MAX_PENDING_MSGS: usize = 1000;
const MAX_TOPICS: usize = 200;
const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

static START: OnceLock<StdInstant> = OnceLock::new();

fn now_ms() -> u64 {
    let start = START.get_or_init(StdInstant::now);
    start.elapsed().as_millis() as u64
}

fn random_hex() -> String {
    let mut buf = [0u8; 16];
    let mut ok = false;
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        ok = f.read_exact(&mut buf).is_ok();
    }
    if !ok {
        let t = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let pid = std::process::id() as u128;
        let mix = t ^ (pid << 64) ^ (buf.as_ptr() as u128);
        buf = mix.to_le_bytes();
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(32);
    for b in buf {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn topic_valid(topic: &str) -> bool {
    !topic.is_empty()
        && topic.len() <= 60
        && topic.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-'
        })
}

#[derive(Clone)]
struct CloseInfo {
    code: u16,
    reason: Vec<u8>,
}

enum Out {
    Text(Arc<str>),
    Published { text: Arc<str>, data_len: usize },
}

enum Ctrl {
    Pong(Vec<u8>),
}

enum EnqueueResult {
    Ok,
    Slow,
    Closed,
}

struct Client {
    id: u64,
    tx: mpsc::UnboundedSender<Out>,
    ctrl_tx: mpsc::UnboundedSender<Ctrl>,
    close_tx: watch::Sender<Option<CloseInfo>>,
    pending_msgs: AtomicUsize,
    pending_bytes: AtomicUsize,
    closed: AtomicBool,
    close_requested: AtomicBool,
    last_activity_ms: AtomicU64,
}

impl Client {
    fn touch(&self) {
        self.last_activity_ms.store(now_ms(), Ordering::Relaxed);
    }

    fn idle_ms(&self) -> u64 {
        now_ms().saturating_sub(self.last_activity_ms.load(Ordering::Relaxed))
    }

    fn send_text(&self, text: String) -> bool {
        self.tx.send(Out::Text(Arc::<str>::from(text))).is_ok()
    }

    fn enqueue_published(&self, text: Arc<str>, data_len: usize) -> EnqueueResult {
        if self.closed.load(Ordering::Acquire) {
            return EnqueueResult::Closed;
        }

        let old_msgs = self.pending_msgs.fetch_add(1, Ordering::Relaxed);
        let old_bytes = self.pending_bytes.fetch_add(data_len, Ordering::Relaxed);
        if old_msgs.saturating_add(1) > MAX_PENDING_MSGS
            || old_bytes.saturating_add(data_len) > MAX_PENDING_BYTES
        {
            self.pending_msgs.fetch_sub(1, Ordering::Relaxed);
            self.pending_bytes.fetch_sub(data_len, Ordering::Relaxed);
            return EnqueueResult::Slow;
        }

        match self.tx.send(Out::Published { text, data_len }) {
            Ok(()) => EnqueueResult::Ok,
            Err(_) => {
                self.pending_msgs.fetch_sub(1, Ordering::Relaxed);
                self.pending_bytes.fetch_sub(data_len, Ordering::Relaxed);
                EnqueueResult::Closed
            }
        }
    }

    fn finish_published(&self, data_len: usize) {
        self.pending_msgs.fetch_sub(1, Ordering::Relaxed);
        self.pending_bytes.fetch_sub(data_len, Ordering::Relaxed);
    }

    fn request_close(&self, code: u16, reason: &[u8]) {
        if self.close_requested.swap(true, Ordering::AcqRel) {
            return;
        }
        let _ = self.close_tx.send(Some(CloseInfo {
            code,
            reason: reason.to_vec(),
        }));
    }
}

struct Topic {
    next_n: u64,
    subscribers: HashSet<u64>,
}

struct State {
    next_id: u64,
    clients: HashMap<u64, Arc<Client>>,
    subscriptions: HashMap<u64, HashSet<String>>,
    topics: HashMap<String, Topic>,
    dropped: u64,
}

struct App {
    state: Mutex<State>,
    hello_json: String,
}

impl App {
    fn new() -> Self {
        let hello = random_hex();
        let hello_json = serde_json::json!({ "hello": hello }).to_string();
        Self {
            state: Mutex::new(State {
                next_id: 0,
                clients: HashMap::new(),
                subscriptions: HashMap::new(),
                topics: HashMap::new(),
                dropped: 0,
            }),
            hello_json,
        }
    }

    fn add_client(
        &self,
        tx: mpsc::UnboundedSender<Out>,
        ctrl_tx: mpsc::UnboundedSender<Ctrl>,
        close_tx: watch::Sender<Option<CloseInfo>>,
    ) -> Arc<Client> {
        let mut st = self.state.lock().unwrap();
        let id = st.next_id;
        st.next_id = st.next_id.saturating_add(1);
        let client = Arc::new(Client {
            id,
            tx,
            ctrl_tx,
            close_tx,
            pending_msgs: AtomicUsize::new(0),
            pending_bytes: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
            close_requested: AtomicBool::new(false),
            last_activity_ms: AtomicU64::new(now_ms()),
        });
        st.clients.insert(id, client.clone());
        st.subscriptions.insert(id, HashSet::new());
        client
    }

    fn remove_client(&self, id: u64) {
        let mut st = self.state.lock().unwrap();
        remove_client_locked(&mut st, id, false);
    }

    fn subscribe(&self, id: u64, topic: &str) -> bool {
        let mut st = self.state.lock().unwrap();
        let client = match st.clients.get(&id) {
            Some(c) => c.clone(),
            None => return false,
        };

        let already = st
            .subscriptions
            .get(&id)
            .map(|s| s.contains(topic))
            .unwrap_or(false);
        if !already {
            let count = st.subscriptions.get(&id).map(|s| s.len()).unwrap_or(0);
            if count >= MAX_TOPICS {
                drop(st);
                client.request_close(1008, b"");
                return false;
            }
        }

        let last = {
            let t = st
                .topics
                .entry(topic.to_owned())
                .or_insert_with(|| Topic {
                    next_n: 0,
                    subscribers: HashSet::new(),
                });
            let last = t.next_n;
            t.subscribers.insert(id);
            last
        };
        st.subscriptions
            .entry(id)
            .or_default()
            .insert(topic.to_owned());

        let ack = serde_json::json!({ "sub": topic, "last": last }).to_string();
        if !client.send_text(ack) {
            remove_client_locked(&mut st, id, false);
            return false;
        }
        true
    }

    fn unsubscribe(&self, id: u64, topic: &str) -> bool {
        let mut st = self.state.lock().unwrap();
        let client = match st.clients.get(&id) {
            Some(c) => c.clone(),
            None => return false,
        };

        if let Some(subs) = st.subscriptions.get_mut(&id) {
            subs.remove(topic);
        }
        if let Some(t) = st.topics.get_mut(topic) {
            t.subscribers.remove(&id);
        }

        let ack = serde_json::json!({ "unsub": topic }).to_string();
        if !client.send_text(ack) {
            remove_client_locked(&mut st, id, false);
            return false;
        }
        true
    }

    fn publish(&self, topic: &str, data: &str) -> u64 {
        let mut st = self.state.lock().unwrap();
        let (n, text) = {
            let t = st
                .topics
                .entry(topic.to_owned())
                .or_insert_with(|| Topic {
                    next_n: 0,
                    subscribers: HashSet::new(),
                });
            t.next_n = t.next_n.saturating_add(1);
            let n = t.next_n;
            let text: Arc<str> = Arc::from(
                serde_json::json!({ "topic": topic, "n": n, "data": data }).to_string(),
            );
            (n, text)
        };

        let subs: Vec<u64> = st
            .topics
            .get(topic)
            .map(|t| t.subscribers.iter().copied().collect())
            .unwrap_or_default();
        let data_len = data.len();
        let mut slow = Vec::new();
        let mut closed = Vec::new();

        for id in subs {
            match st.clients.get(&id).cloned() {
                Some(client) => match client.enqueue_published(text.clone(), data_len) {
                    EnqueueResult::Ok => {}
                    EnqueueResult::Slow => slow.push(id),
                    EnqueueResult::Closed => closed.push(id),
                },
                None => closed.push(id),
            }
        }

        for id in slow {
            if let Some(client) = st.clients.get(&id).cloned() {
                client.request_close(1013, b"");
            }
            remove_client_locked(&mut st, id, true);
        }
        for id in closed {
            remove_client_locked(&mut st, id, false);
        }

        n
    }

    fn stats(&self) -> (usize, u64) {
        let st = self.state.lock().unwrap();
        (st.clients.len(), st.dropped)
    }
}

fn remove_client_locked(st: &mut State, id: u64, dropped: bool) {
    let removed = st.clients.remove(&id);
    let was_open = removed.is_some();
    if let Some(client) = removed {
        client.closed.store(true, Ordering::Release);
    }
    if let Some(subs) = st.subscriptions.remove(&id) {
        for topic in subs {
            if let Some(t) = st.topics.get_mut(&topic) {
                t.subscribers.remove(&id);
            }
        }
    }
    if dropped && was_open {
        st.dropped = st.dropped.saturating_add(1);
    }
}

fn tune_socket(stream: &TcpStream) {
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let fd = stream.as_raw_fd();
        let size: libc::c_int = 64 * 1024;
        unsafe {
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                &size as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    #[cfg(not(unix))]
    {
        let _ = stream;
    }
}

struct Request {
    method: String,
    path: String,
    version: String,
    headers: HashMap<String, Vec<String>>,
    body: Vec<u8>,
}

enum ReadReqError {
    Bad,
    TooLarge,
    Io,
}

async fn read_request(
    reader: &mut BufReader<TcpStream>,
) -> Result<Option<Request>, ReadReqError> {
    let mut line = Vec::new();
    let n = reader
        .read_until(b'\n', &mut line)
        .await
        .map_err(|_| ReadReqError::Io)?;
    if n == 0 {
        return Ok(None);
    }
    if n > 8192 {
        return Err(ReadReqError::Bad);
    }

    let line_str = std::str::from_utf8(&line).map_err(|_| ReadReqError::Bad)?;
    let line_str = line_str.trim_end_matches(|c| c == '\r' || c == '\n');
    let mut parts = line_str.split_whitespace();
    let method = parts.next().ok_or(ReadReqError::Bad)?.to_owned();
    let target = parts.next().ok_or(ReadReqError::Bad)?;
    let version = parts.next().ok_or(ReadReqError::Bad)?.to_owned();
    if parts.next().is_some() || (version != "HTTP/1.1" && version != "HTTP/1.0") {
        return Err(ReadReqError::Bad);
    }
    let path = target
        .split('?')
        .next()
        .unwrap_or(target)
        .to_owned();

    let mut headers: HashMap<String, Vec<String>> = HashMap::new();
    let mut total = 0usize;
    loop {
        line.clear();
        let n = reader
            .read_until(b'\n', &mut line)
            .await
            .map_err(|_| ReadReqError::Io)?;
        if n == 0 {
            return Err(ReadReqError::Bad);
        }
        total = total.saturating_add(n);
        if total > 64 * 1024 {
            return Err(ReadReqError::Bad);
        }
        if line.iter().all(|&b| b == b'\r' || b == b'\n') {
            break;
        }

        let s = std::str::from_utf8(&line).map_err(|_| ReadReqError::Bad)?;
        let s = s.trim_end_matches(|c| c == '\r' || c == '\n');
        let (name, value) = s.split_once(':').ok_or(ReadReqError::Bad)?;
        let name = name.trim();
        if name.is_empty() {
            return Err(ReadReqError::Bad);
        }
        headers
            .entry(name.to_ascii_lowercase())
            .or_default()
            .push(value.trim().to_owned());
    }

    if headers.contains_key("transfer-encoding") {
        return Err(ReadReqError::Bad);
    }

    let body = if let Some(values) = headers.get("content-length") {
        let raw = values.last().ok_or(ReadReqError::Bad)?;
        let len: usize = raw.parse().map_err(|_| ReadReqError::Bad)?;
        if len > MAX_HTTP_BODY {
            return Err(ReadReqError::TooLarge);
        }
        if len > 0 {
            let expect_continue = headers
                .get("expect")
                .map(|values| values.join(",").to_ascii_lowercase().contains("100-continue"))
                .unwrap_or(false);
            if expect_continue {
                reader
                    .get_mut()
                    .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                    .await
                    .map_err(|_| ReadReqError::Io)?;
            }
            let mut body = vec![0u8; len];
            reader
                .read_exact(&mut body)
                .await
                .map_err(|_| ReadReqError::Io)?;
            body
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    Ok(Some(Request {
        method,
        path,
        version,
        headers,
        body,
    }))
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        _ => "OK",
    }
}

async fn send_response(
    stream: &mut TcpStream,
    status: u16,
    body: &str,
    keep_alive: bool,
) -> io::Result<()> {
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n",
        status,
        reason_phrase(status),
        body.len(),
        if keep_alive { "keep-alive" } else { "close" }
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body.as_bytes()).await
}

fn header_first<'a>(req: &'a Request, name: &str) -> Option<&'a str> {
    req.headers
        .get(name)
        .and_then(|values| values.first())
        .map(|s| s.as_str())
}

fn should_keep_alive(req: &Request) -> bool {
    if req.version != "HTTP/1.1" {
        return false;
    }
    let connection = req
        .headers
        .get("connection")
        .map(|values| values.join(","))
        .unwrap_or_default();
    !connection
        .split(',')
        .any(|part| part.trim().eq_ignore_ascii_case("close"))
}

fn is_ws_upgrade(req: &Request) -> bool {
    if req.method != "GET" || req.version != "HTTP/1.1" {
        return false;
    }
    let connection = req
        .headers
        .get("connection")
        .map(|values| values.join(","))
        .unwrap_or_default();
    if !connection
        .split(',')
        .any(|part| part.trim().eq_ignore_ascii_case("upgrade"))
    {
        return false;
    }
    let upgrade_ok = header_first(req, "upgrade")
        .map(|value| {
            value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("websocket"))
        })
        .unwrap_or(false);
    let version_ok = header_first(req, "sec-websocket-version")
        .map(|value| value.split(',').any(|part| part.trim() == "13"))
        .unwrap_or(false);
    let key_ok = header_first(req, "sec-websocket-key")
        .and_then(|value| BASE64.decode(value.trim()).ok())
        .map(|decoded| decoded.len() == 16)
        .unwrap_or(false);
    upgrade_ok && version_ok && key_ok
}

fn ws_accept(req: &Request) -> Option<String> {
    let key = header_first(req, "sec-websocket-key")?.trim();
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(WS_GUID);
    let digest = hasher.finalize();
    Some(BASE64.encode(digest.as_slice()))
}

async fn send_101(stream: &mut TcpStream, accept: &str) -> io::Result<()> {
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
        accept
    );
    stream.write_all(response.as_bytes()).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublishBody {
    topic: String,
    data: String,
}

fn handle_publish(app: &App, body: &[u8]) -> (u16, String) {
    let publish: PublishBody = match serde_json::from_slice(body) {
        Ok(value) => value,
        Err(_) => return (400, "{\"error\":\"bad request\"}".to_owned()),
    };
    if !topic_valid(&publish.topic) {
        return (400, "{\"error\":\"bad request\"}".to_owned());
    }
    if publish.data.chars().count() > MAX_DATA_CHARS {
        return (413, "{\"error\":\"too large\"}".to_owned());
    }
    let n = app.publish(&publish.topic, &publish.data);
    (200, format!("{{\"n\":{}}}", n))
}

async fn handle_http(stream: TcpStream, app: Arc<App>, shutdown: watch::Receiver<bool>) {
    let _ = stream.set_nodelay(true);
    tune_socket(&stream);
    let mut reader = BufReader::new(stream);

    loop {
        let request = match timeout(Duration::from_secs(10), read_request(&mut reader)).await {
            Err(_) => return,
            Ok(Err(ReadReqError::Bad)) => {
                let _ = send_response(
                    reader.get_mut(),
                    400,
                    "{\"error\":\"bad request\"}",
                    false,
                )
                .await;
                return;
            }
            Ok(Err(ReadReqError::TooLarge)) => {
                let _ = send_response(
                    reader.get_mut(),
                    413,
                    "{\"error\":\"too large\"}",
                    false,
                )
                .await;
                return;
            }
            Ok(Err(ReadReqError::Io)) => return,
            Ok(Ok(None)) => return,
            Ok(Ok(Some(request))) => request,
        };

        let keep_alive = should_keep_alive(&request);
        match request.path.as_str() {
            "/publish" => {
                if request.method != "POST" {
                    if send_response(
                        reader.get_mut(),
                        405,
                        "{\"error\":\"method not allowed\"}",
                        keep_alive,
                    )
                    .await
                    .is_err()
                    {
                        return;
                    }
                } else {
                    let (status, body) = handle_publish(&app, &request.body);
                    if send_response(reader.get_mut(), status, &body, keep_alive)
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            }
            "/stats" => {
                if request.method != "GET" {
                    if send_response(
                        reader.get_mut(),
                        405,
                        "{\"error\":\"method not allowed\"}",
                        keep_alive,
                    )
                    .await
                    .is_err()
                    {
                        return;
                    }
                } else {
                    let (clients, dropped) = app.stats();
                    let body = format!(
                        "{{\"clients\":{},\"dropped\":{}}}",
                        clients, dropped
                    );
                    if send_response(reader.get_mut(), 200, &body, keep_alive)
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            }
            "/ws" => {
                if request.method != "GET" {
                    if send_response(
                        reader.get_mut(),
                        405,
                        "{\"error\":\"method not allowed\"}",
                        keep_alive,
                    )
                    .await
                    .is_err()
                    {
                        return;
                    }
                } else if !is_ws_upgrade(&request) {
                    let _ = send_response(
                        reader.get_mut(),
                        400,
                        "{\"error\":\"bad upgrade\"}",
                        false,
                    )
                    .await;
                    return;
                } else {
                    let accept = match ws_accept(&request) {
                        Some(value) => value,
                        None => {
                            let _ = send_response(
                                reader.get_mut(),
                                400,
                                "{\"error\":\"bad upgrade\"}",
                                false,
                            )
                            .await;
                            return;
                        }
                    };
                    let leftover = reader.buffer().to_vec();
                    let mut stream = reader.into_inner();
                    if send_101(&mut stream, &accept).await.is_err() {
                        return;
                    }
                    run_websocket(stream, leftover, app.clone(), shutdown.clone()).await;
                    return;
                }
            }
            _ => {
                if send_response(
                    reader.get_mut(),
                    404,
                    "{\"error\":\"not found\"}",
                    keep_alive,
                )
                .await
                .is_err()
                {
                    return;
                }
            }
        }

        if !keep_alive {
            return;
        }
    }
}

enum ClientCommand {
    Sub(String),
    Unsub(String),
}

impl<'de> Deserialize<'de> for ClientCommand {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct CommandVisitor;

        impl<'a> Visitor<'a> for CommandVisitor {
            type Value = ClientCommand;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("a subscription command")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'a>,
            {
                let mut command: Option<ClientCommand> = None;
                while let Some(key) = map.next_key::<String>()? {
                    if command.is_some() {
                        return Err(de::Error::custom("too many keys"));
                    }
                    command = Some(match key.as_str() {
                        "sub" => ClientCommand::Sub(map.next_value::<String>()?),
                        "unsub" => ClientCommand::Unsub(map.next_value::<String>()?),
                        _ => {
                            return Err(de::Error::unknown_field(key.as_str(), &["sub", "unsub"]));
                        }
                    });
                }
                command.ok_or_else(|| de::Error::custom("missing command"))
            }
        }

        deserializer.deserialize_map(CommandVisitor)
    }
}

fn handle_client_text(app: &App, client: &Client, text: &str) -> bool {
    let command: ClientCommand = match serde_json::from_str(text) {
        Ok(command) => command,
        Err(_) => {
            client.request_close(1008, b"");
            return false;
        }
    };

    match command {
        ClientCommand::Sub(topic) => {
            if topic_valid(&topic) {
                app.subscribe(client.id, &topic)
            } else {
                client.request_close(1008, b"");
                false
            }
        }
        ClientCommand::Unsub(topic) => {
            if topic_valid(&topic) {
                app.unsubscribe(client.id, &topic)
            } else {
                client.request_close(1008, b"");
                false
            }
        }
    }
}

struct WsRead {
    stream: OwnedReadHalf,
    buf: Vec<u8>,
    pos: usize,
}

impl WsRead {
    fn new(stream: OwnedReadHalf, buf: Vec<u8>) -> Self {
        Self {
            stream,
            buf,
            pos: 0,
        }
    }

    async fn read_exact_buf(&mut self, out: &mut [u8]) -> io::Result<()> {
        let mut filled = 0usize;
        while filled < out.len() {
            if self.pos < self.buf.len() {
                let available = self.buf.len() - self.pos;
                let take = available.min(out.len() - filled);
                out[filled..filled + take]
                    .copy_from_slice(&self.buf[self.pos..self.pos + take]);
                self.pos += take;
                filled += take;
                if self.pos == self.buf.len() {
                    self.buf.clear();
                    self.pos = 0;
                }
            } else {
                self.stream.read_exact(&mut out[filled..]).await?;
                filled = out.len();
            }
        }
        Ok(())
    }
}

struct FrameHeader {
    fin: bool,
    opcode: u8,
    len: u64,
    mask: [u8; 4],
}

async fn read_frame_header(reader: &mut WsRead) -> Result<FrameHeader, u16> {
    let mut head = [0u8; 2];
    reader
        .read_exact_buf(&mut head)
        .await
        .map_err(|_| 1001u16)?;

    let first = head[0];
    let second = head[1];
    if first & 0x70 != 0 {
        return Err(1002);
    }
    let fin = first & 0x80 != 0;
    let opcode = first & 0x0f;
    if second & 0x80 == 0 {
        return Err(1002);
    }
    let len7 = (second & 0x7f) as u64;
    if opcode >= 0x8 {
        if !fin || len7 > 125 {
            return Err(1002);
        }
    } else {
        match opcode {
            0x0 | 0x1 => {}
            0x2 => return Err(1003),
            _ => return Err(1002),
        }
    }

    let len = match len7 {
        126 => {
            let mut ext = [0u8; 2];
            reader
                .read_exact_buf(&mut ext)
                .await
                .map_err(|_| 1001u16)?;
            u16::from_be_bytes(ext) as u64
        }
        127 => {
            let mut ext = [0u8; 8];
            reader
                .read_exact_buf(&mut ext)
                .await
                .map_err(|_| 1001u16)?;
            let value = u64::from_be_bytes(ext);
            if value >> 63 != 0 {
                return Err(1002);
            }
            value
        }
        _ => len7,
    };

    // Reject an oversized single text frame before reading its payload.  A
    // continuation is checked against the accumulated size in the reader, so
    // that a continuation without a start still yields 1002 rather than 1009.
    if opcode == 0x1 && len > MAX_MSG_BYTES {
        return Err(1009);
    }

    let mut mask = [0u8; 4];
    reader
        .read_exact_buf(&mut mask)
        .await
        .map_err(|_| 1001u16)?;

    Ok(FrameHeader {
        fin,
        opcode,
        len,
        mask,
    })
}

async fn read_payload(
    reader: &mut WsRead,
    len: u64,
    mask: [u8; 4],
) -> Result<Vec<u8>, u16> {
    let n = len as usize;
    let mut payload = vec![0u8; n];
    if n > 0 {
        reader
            .read_exact_buf(&mut payload)
            .await
            .map_err(|_| 1001u16)?;
        for i in 0..n {
            payload[i] ^= mask[i & 3];
        }
    }
    Ok(payload)
}

async fn reader_task(
    read: OwnedReadHalf,
    leftover: Vec<u8>,
    client: Arc<Client>,
    app: Arc<App>,
) {
    let mut reader = WsRead::new(read, leftover);
    let mut fragmented: Option<Vec<u8>> = None;

    loop {
        let header = match read_frame_header(&mut reader).await {
            Ok(header) => header,
            Err(code) => {
                if code != 1001 {
                    client.request_close(code, b"");
                }
                break;
            }
        };
        client.touch();

        match header.opcode {
            0x8 => {
                let payload = match read_payload(&mut reader, header.len, header.mask).await {
                    Ok(payload) => payload,
                    Err(_) => break,
                };
                if payload.len() == 1 {
                    client.request_close(1002, b"");
                    break;
                }
                let (code, reason) = if payload.len() >= 2 {
                    (
                        u16::from_be_bytes([payload[0], payload[1]]),
                        payload[2..].to_vec(),
                    )
                } else {
                    (1000, Vec::new())
                };
                client.request_close(code, &reason);
                break;
            }
            0x9 => {
                let payload = match read_payload(&mut reader, header.len, header.mask).await {
                    Ok(payload) => payload,
                    Err(_) => break,
                };
                if client.ctrl_tx.send(Ctrl::Pong(payload)).is_err() {
                    break;
                }
            }
            0xA => {
                if read_payload(&mut reader, header.len, header.mask)
                    .await
                    .is_err()
                {
                    break;
                }
            }
            0x2 => {
                if fragmented.is_some() {
                    client.request_close(1002, b"");
                } else {
                    client.request_close(1003, b"");
                }
                break;
            }
            0x1 => {
                if fragmented.is_some() {
                    client.request_close(1002, b"");
                    break;
                }
                if header.len > MAX_MSG_BYTES {
                    client.request_close(1009, b"");
                    break;
                }
                let payload = match read_payload(&mut reader, header.len, header.mask).await {
                    Ok(payload) => payload,
                    Err(_) => break,
                };
                if header.fin {
                    match std::str::from_utf8(&payload) {
                        Ok(text) => {
                            if !handle_client_text(app.as_ref(), client.as_ref(), text) {
                                break;
                            }
                        }
                        Err(_) => {
                            client.request_close(1007, b"");
                            break;
                        }
                    }
                } else {
                    fragmented = Some(payload);
                }
            }
            0x0 => {
                let mut message = match fragmented.take() {
                    Some(message) => message,
                    None => {
                        client.request_close(1002, b"");
                        break;
                    }
                };
                if (message.len() as u64).saturating_add(header.len) > MAX_MSG_BYTES {
                    client.request_close(1009, b"");
                    break;
                }
                let payload = match read_payload(&mut reader, header.len, header.mask).await {
                    Ok(payload) => payload,
                    Err(_) => break,
                };
                message.extend_from_slice(&payload);
                if header.fin {
                    match std::str::from_utf8(&message) {
                        Ok(text) => {
                            if !handle_client_text(app.as_ref(), client.as_ref(), text) {
                                break;
                            }
                        }
                        Err(_) => {
                            client.request_close(1007, b"");
                            break;
                        }
                    }
                } else {
                    fragmented = Some(message);
                }
            }
            _ => {
                client.request_close(1002, b"");
                break;
            }
        }
    }
}

async fn write_frame(
    write: &mut OwnedWriteHalf,
    opcode: u8,
    payload: &[u8],
) -> io::Result<()> {
    let len = payload.len();
    let mut header = [0u8; 10];
    header[0] = 0x80 | opcode;
    let header_len = if len < 126 {
        header[1] = len as u8;
        2
    } else if len <= u16::MAX as usize {
        header[1] = 126;
        header[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        4
    } else {
        header[1] = 127;
        header[2..10].copy_from_slice(&(len as u64).to_be_bytes());
        10
    };
    write.write_all(&header[..header_len]).await?;
    write.write_all(payload).await
}

async fn write_close(
    write: &mut OwnedWriteHalf,
    code: u16,
    reason: &[u8],
) -> io::Result<()> {
    let mut payload = Vec::with_capacity(2 + reason.len());
    payload.extend_from_slice(&code.to_be_bytes());
    payload.extend_from_slice(reason);
    write_frame(write, 0x8, &payload).await
}

async fn writer_task(
    mut write: OwnedWriteHalf,
    hello: Arc<str>,
    mut rx: mpsc::UnboundedReceiver<Out>,
    mut ctrl_rx: mpsc::UnboundedReceiver<Ctrl>,
    mut close_rx: watch::Receiver<Option<CloseInfo>>,
    client: Arc<Client>,
) {
    let close_state = close_rx.clone();
    let mut ticker = interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    // Start already due, so the first tick emits a ping and the interval
    // between pings never exceeds three seconds.
    let mut last_ping = StdInstant::now()
        .checked_sub(Duration::from_secs(3))
        .unwrap_or_else(StdInstant::now);
    let mut ctrl_open = true;

    if write_frame(&mut write, 0x1, hello.as_bytes()).await.is_err() {
        let _ = write.shutdown().await;
        return;
    }

    loop {
        tokio::select! {
            biased;
            changed = close_rx.changed() => {
                if changed.is_ok() {
                    let info = (*close_state.borrow()).clone();
                    if let Some(info) = info {
                        let _ = write_close(&mut write, info.code, &info.reason).await;
                    }
                }
                break;
            },
            ctrl = ctrl_rx.recv(), if ctrl_open => {
                match ctrl {
                    Some(Ctrl::Pong(payload)) => {
                        if write_frame(&mut write, 0xA, &payload).await.is_err() {
                            break;
                        }
                    }
                    None => {
                        ctrl_open = false;
                    }
                }
            },
            _ = ticker.tick() => {
                if client.idle_ms() >= 10_000 {
                    let _ = write_close(&mut write, 1001, b"").await;
                    break;
                }
                if last_ping.elapsed() >= Duration::from_secs(2) {
                    if write_frame(&mut write, 0x9, b"").await.is_err() {
                        break;
                    }
                    last_ping = StdInstant::now();
                }
            },
            msg = rx.recv() => {
                match msg {
                    Some(Out::Text(text)) => {
                        if write_frame(&mut write, 0x1, text.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                    Some(Out::Published { text, data_len }) => {
                        let ok = write_frame(&mut write, 0x1, text.as_bytes()).await.is_ok();
                        client.finish_published(data_len);
                        if !ok {
                            break;
                        }
                    }
                    None => break,
                }
            },
        }
    }

    let _ = write.shutdown().await;
}

async fn idle_task(client: Arc<Client>, mut close_rx: watch::Receiver<Option<CloseInfo>>) {
    let mut ticker = interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = ticker.tick() => {
                if client.idle_ms() >= 10_000 {
                    client.request_close(1001, b"");
                    break;
                }
            },
            _ = close_rx.changed() => break,
        }
    }
}

async fn run_websocket(
    stream: TcpStream,
    leftover: Vec<u8>,
    app: Arc<App>,
    mut shutdown: watch::Receiver<bool>,
) {
    let (read, write) = stream.into_split();
    let (tx, rx) = mpsc::unbounded_channel::<Out>();
    let (ctrl_tx, ctrl_rx) = mpsc::unbounded_channel::<Ctrl>();
    let (close_tx, close_rx) = watch::channel::<Option<CloseInfo>>(None);

    let writer_close_rx = close_rx.clone();
    let idle_close_rx = close_rx.clone();
    let mut supervisor_close_rx = close_rx.clone();

    let client = app.add_client(tx, ctrl_tx, close_tx);
    let hello: Arc<str> = Arc::from(app.hello_json.clone());

    let mut writer_handle = tokio::spawn(writer_task(
        write,
        hello,
        rx,
        ctrl_rx,
        writer_close_rx,
        client.clone(),
    ));
    let mut reader_handle = tokio::spawn(reader_task(
        read,
        leftover,
        client.clone(),
        app.clone(),
    ));
    let idle_handle = tokio::spawn(idle_task(client.clone(), idle_close_rx));

    if *shutdown.borrow() {
        client.request_close(1001, b"");
    }

    let mut writer_done = false;
    let mut reader_done = false;
    tokio::select! {
        _ = &mut reader_handle => {
            reader_done = true;
        },
        _ = &mut writer_handle => {
            writer_done = true;
        },
        _ = supervisor_close_rx.changed() => {},
        _ = shutdown.changed() => {},
    }

    client.request_close(1001, b"");

    if !writer_done {
        if timeout(Duration::from_millis(500), &mut writer_handle)
            .await
            .is_err()
        {
            writer_handle.abort();
        }
    }
    if !reader_done {
        reader_handle.abort();
    }
    idle_handle.abort();

    app.remove_client(client.id);
}

#[tokio::main]
async fn main() {
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(8080);

    let app = Arc::new(App::new());
    let listener = match TcpListener::bind(("127.0.0.1", port)).await {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("bind failed: {}", error);
            std::process::exit(1);
        }
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut sigterm = match tokio::signal::unix::signal(
        tokio::signal::unix::SignalKind::terminate(),
    ) {
        Ok(signal) => signal,
        Err(error) => {
            eprintln!("signal setup failed: {}", error);
            std::process::exit(1);
        }
    };

    loop {
        tokio::select! {
            _ = sigterm.recv() => break,
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        let app = app.clone();
                        let shutdown = shutdown_rx.clone();
                        tokio::spawn(async move {
                            handle_http(stream, app, shutdown).await;
                        });
                    }
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }
            },
        }
    }

    let _ = shutdown_tx.send(true);
    tokio::time::sleep(Duration::from_secs(1)).await;
    std::process::exit(0);
}
