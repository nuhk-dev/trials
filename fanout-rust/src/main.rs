use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::{json, Value};
use sha1::{Digest, Sha1};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Notify};
use tokio::time::{self, Instant};

const MAX_PENDING_MESSAGES: usize = 1000;
const MAX_PENDING_BYTES: usize = 1024 * 1024;
const MAX_MESSAGE_BYTES: usize = 4096;
const MAX_TOPICS_PER_CLIENT: usize = 200;
const MAX_DATA_CHARS: usize = 16384;
const MAX_HTTP_BODY: usize = 1024 * 1024;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    match m.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    }
}

#[tokio::main]
async fn main() {
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(8080);

    let listener = match TcpListener::bind(("127.0.0.1", port)).await {
        Ok(l) => l,
        Err(_) => std::process::exit(1),
    };

    let app = Arc::new(App::new(generate_hello()));
    let accept_app = app.clone();
    let accept_handle = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let app = accept_app.clone();
                    tokio::spawn(async move {
                        handle_connection(stream, app).await;
                    });
                }
                Err(_) => {
                    time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    });

    #[cfg(unix)]
    {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            let _ = sigterm.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    }
    #[cfg(not(unix))]
    {
        std::future::pending::<()>().await;
    }

    accept_handle.abort();
    app.shutdown_all();
    time::sleep(Duration::from_millis(2500)).await;
    std::process::exit(0);
}

fn generate_hello() -> Arc<str> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    Arc::from(format!("{:x}-{:x}", nanos, std::process::id()))
}

struct Stats {
    clients: AtomicUsize,
    dropped: AtomicU64,
}

impl Stats {
    fn new() -> Stats {
        Stats {
            clients: AtomicUsize::new(0),
            dropped: AtomicU64::new(0),
        }
    }
}

struct Topic {
    next: u64,
    subs: HashSet<u64>,
}

struct ClientEntry {
    client: Arc<Client>,
    subs: HashSet<String>,
}

struct Inner {
    topics: HashMap<String, Topic>,
    clients: HashMap<u64, ClientEntry>,
}

struct App {
    inner: Mutex<Inner>,
    next_id: AtomicU64,
    stats: Stats,
    hello: Arc<str>,
}

impl App {
    fn new(hello: Arc<str>) -> App {
        App {
            inner: Mutex::new(Inner {
                topics: HashMap::new(),
                clients: HashMap::new(),
            }),
            next_id: AtomicU64::new(0),
            stats: Stats::new(),
            hello,
        }
    }

    fn new_client_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed) + 1
    }

    fn add_client(&self, client: Arc<Client>) {
        let id = client.id;
        let mut inner = lock(&self.inner);
        inner.clients.insert(
            id,
            ClientEntry {
                client,
                subs: HashSet::new(),
            },
        );
    }

    fn remove_client(&self, id: u64) {
        let mut inner = lock(&self.inner);
        if let Some(entry) = inner.clients.remove(&id) {
            for topic in entry.subs.iter() {
                if let Some(t) = inner.topics.get_mut(topic) {
                    t.subs.remove(&id);
                }
            }
        }
    }

    fn publish(&self, topic: &str, data: &str) -> u64 {
        let mut inner = lock(&self.inner);
        let (n, subs) = {
            let t = inner
                .topics
                .entry(topic.to_string())
                .or_insert_with(|| Topic {
                    next: 0,
                    subs: HashSet::new(),
                });
            t.next += 1;
            (t.next, t.subs.iter().copied().collect::<Vec<u64>>())
        };

        let payload: Arc<str> = Arc::from(
            json!({
                "topic": topic,
                "n": n,
                "data": data,
            })
            .to_string(),
        );
        let data_len = data.as_bytes().len();

        for id in subs {
            if let Some(entry) = inner.clients.get(&id) {
                if let Enqueue::Overflow = entry.client.enqueue_topic(payload.clone(), data_len) {
                    if entry.client.note_slow() {
                        self.stats.dropped.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
        n
    }

    fn subscribe(&self, client: &Arc<Client>, topic: &str) -> Result<(), ()> {
        let mut inner = lock(&self.inner);
        let is_new = {
            let entry = inner.clients.get_mut(&client.id).ok_or(())?;
            if entry.subs.contains(topic) {
                false
            } else {
                if entry.subs.len() >= MAX_TOPICS_PER_CLIENT {
                    return Err(());
                }
                entry.subs.insert(topic.to_string());
                true
            }
        };
        if is_new {
            inner
                .topics
                .entry(topic.to_string())
                .or_insert_with(|| Topic {
                    next: 0,
                    subs: HashSet::new(),
                })
                .subs
                .insert(client.id);
        }
        let last = inner.topics.get(topic).map(|t| t.next).unwrap_or(0);
        let ack = json!({"sub": topic, "last": last}).to_string();
        client.enqueue_text(Arc::from(ack));
        Ok(())
    }

    fn unsubscribe(&self, client: &Arc<Client>, topic: &str) {
        let mut inner = lock(&self.inner);
        let removed = match inner.clients.get_mut(&client.id) {
            Some(entry) => entry.subs.remove(topic),
            None => false,
        };
        if removed {
            if let Some(t) = inner.topics.get_mut(topic) {
                t.subs.remove(&client.id);
            }
        }
        let ack = json!({"unsub": topic}).to_string();
        client.enqueue_text(Arc::from(ack));
    }

    fn shutdown_all(&self) {
        let inner = lock(&self.inner);
        for entry in inner.clients.values() {
            entry.client.request_close(1001, "server shutdown");
        }
    }
}

struct Queue {
    items: VecDeque<Outbound>,
    pending_messages: usize,
    pending_bytes: usize,
    close: Option<(u16, String)>,
    abort: bool,
}

impl Queue {
    fn new() -> Queue {
        Queue {
            items: VecDeque::new(),
            pending_messages: 0,
            pending_bytes: 0,
            close: None,
            abort: false,
        }
    }
}

enum Outbound {
    Text(Arc<str>),
    Topic { payload: Arc<str>, data_len: usize },
    Ping(Vec<u8>),
    Pong(Vec<u8>),
}

enum Pop {
    Item(Outbound),
    Empty,
    Aborted,
}

enum Enqueue {
    Ok,
    Closed,
    Overflow,
}

struct Client {
    id: u64,
    queue: Mutex<Queue>,
    notify: Notify,
    closing: AtomicBool,
    slow: AtomicBool,
    closed_tx: watch::Sender<bool>,
}

impl Client {
    fn new(id: u64) -> Arc<Client> {
        let (closed_tx, _closed_rx) = watch::channel(false);
        Arc::new(Client {
            id,
            queue: Mutex::new(Queue::new()),
            notify: Notify::new(),
            closing: AtomicBool::new(false),
            slow: AtomicBool::new(false),
            closed_tx,
        })
    }

    fn is_closing(&self) -> bool {
        self.closing.load(Ordering::Acquire)
    }

    fn note_slow(&self) -> bool {
        self.slow
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    fn enqueue_text(&self, text: Arc<str>) {
        if self.is_closing() {
            return;
        }
        let mut q = lock(&self.queue);
        if q.close.is_some() || q.abort || self.is_closing() {
            return;
        }
        q.items.push_back(Outbound::Text(text));
        drop(q);
        self.notify.notify_one();
    }

    fn enqueue_control(&self, item: Outbound) {
        if self.is_closing() {
            return;
        }
        let mut q = lock(&self.queue);
        if q.close.is_some() || q.abort || self.is_closing() {
            return;
        }
        q.items.push_back(item);
        drop(q);
        self.notify.notify_one();
    }

    fn enqueue_topic(&self, payload: Arc<str>, data_len: usize) -> Enqueue {
        if self.is_closing() {
            return Enqueue::Closed;
        }
        let mut q = lock(&self.queue);
        if q.close.is_some() || q.abort || self.is_closing() {
            return Enqueue::Closed;
        }
        if q.pending_messages >= MAX_PENDING_MESSAGES
            || q.pending_bytes.saturating_add(data_len) > MAX_PENDING_BYTES
        {
            q.items.clear();
            q.pending_messages = 0;
            q.pending_bytes = 0;
            q.close = Some((1013, "slow client".to_string()));
            self.closing.store(true, Ordering::Release);
            drop(q);
            self.notify.notify_one();
            return Enqueue::Overflow;
        }
        q.items.push_back(Outbound::Topic { payload, data_len });
        q.pending_messages += 1;
        q.pending_bytes += data_len;
        drop(q);
        self.notify.notify_one();
        Enqueue::Ok
    }

    fn request_close(&self, code: u16, reason: &str) {
        let mut q = lock(&self.queue);
        if q.close.is_none() {
            q.close = Some((code, reason.to_string()));
        }
        q.items.clear();
        q.pending_messages = 0;
        q.pending_bytes = 0;
        self.closing.store(true, Ordering::Release);
        drop(q);
        self.notify.notify_one();
    }

    fn abort(&self) {
        let mut q = lock(&self.queue);
        q.abort = true;
        q.items.clear();
        q.pending_messages = 0;
        q.pending_bytes = 0;
        self.closing.store(true, Ordering::Release);
        drop(q);
        self.notify.notify_one();
    }

    fn take_close(&self) -> Option<(u16, String)> {
        lock(&self.queue).close.take()
    }

    fn is_aborted(&self) -> bool {
        lock(&self.queue).abort
    }

    fn pop(&self) -> Pop {
        let mut q = lock(&self.queue);
        if q.abort {
            return Pop::Aborted;
        }
        if let Some(item) = q.items.pop_front() {
            if let Outbound::Topic { data_len, .. } = &item {
                q.pending_messages = q.pending_messages.saturating_sub(1);
                q.pending_bytes = q.pending_bytes.saturating_sub(*data_len);
            }
            Pop::Item(item)
        } else {
            Pop::Empty
        }
    }

    fn mark_closed(&self) {
        let _ = self.closed_tx.send_replace(true);
    }

    fn closed_receiver(&self) -> watch::Receiver<bool> {
        self.closed_tx.subscribe()
    }
}

fn valid_topic(topic: &str) -> bool {
    let b = topic.as_bytes();
    !b.is_empty()
        && b.len() <= 60
        && b
            .iter()
            .all(|&c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-'))
}

fn valid_close_code(code: u16) -> bool {
    matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999)
}

fn handle_client_message(app: &App, client: &Arc<Client>, text: &str) -> Result<(), ()> {
    let v: Value = serde_json::from_str(text).map_err(|_| ())?;
    let obj = v.as_object().ok_or(())?;
    if obj.len() != 1 {
        return Err(());
    }
    if let Some(value) = obj.get("sub") {
        let topic = value.as_str().ok_or(())?;
        if !valid_topic(topic) {
            return Err(());
        }
        app.subscribe(client, topic).map_err(|_| ())?;
        Ok(())
    } else if let Some(value) = obj.get("unsub") {
        let topic = value.as_str().ok_or(())?;
        if !valid_topic(topic) {
            return Err(());
        }
        app.unsubscribe(client, topic);
        Ok(())
    } else {
        Err(())
    }
}

async fn writer_loop(mut stream: TcpStream, client: Arc<Client>) {
    let mut pending: Vec<u8> = Vec::new();
    let mut offset: usize = 0;
    let mut sending_close = false;
    let mut close_deadline: Option<Instant> = None;

    loop {
        if client.is_aborted() {
            break;
        }
        if sending_close {
            if let Some(deadline) = close_deadline {
                if Instant::now() >= deadline {
                    break;
                }
            }
        }
        if !sending_close {
            if let Some((code, reason)) = client.take_close() {
                let payload = close_payload(code, &reason);
                encode_frame(0x8, &payload, &mut pending);
                sending_close = true;
                close_deadline = Some(Instant::now() + Duration::from_millis(1500));
            }
        }

        if !pending.is_empty() {
            match stream.try_write(&pending[offset..]) {
                Ok(0) => break,
                Ok(n) => {
                    offset += n;
                    if offset == pending.len() {
                        if sending_close {
                            let _ = time::timeout(
                                Duration::from_millis(500),
                                AsyncWriteExt::shutdown(&mut stream),
                            )
                            .await;
                            break;
                        }
                        pending.clear();
                        offset = 0;
                    }
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if sending_close {
                        let deadline = close_deadline
                            .unwrap_or_else(|| Instant::now() + Duration::from_millis(500));
                        tokio::select! {
                            _ = stream.writable() => {},
                            _ = time::sleep_until(deadline) => { break; }
                        }
                    } else {
                        tokio::select! {
                            _ = stream.writable() => {},
                            _ = client.notify.notified() => {},
                        }
                    }
                }
                Err(_) => break,
            }
            continue;
        }

        if sending_close {
            break;
        }

        match client.pop() {
            Pop::Item(item) => {
                offset = 0;
                match item {
                    Outbound::Text(s) => encode_frame(0x1, s.as_bytes(), &mut pending),
                    Outbound::Topic { payload, .. } => {
                        encode_frame(0x1, payload.as_bytes(), &mut pending)
                    }
                    Outbound::Ping(p) => encode_frame(0x9, &p, &mut pending),
                    Outbound::Pong(p) => encode_frame(0xA, &p, &mut pending),
                }
            }
            Pop::Empty => {
                client.notify.notified().await;
            }
            Pop::Aborted => break,
        }
    }

    let _ = time::timeout(
        Duration::from_millis(300),
        AsyncWriteExt::shutdown(&mut stream),
    )
    .await;
    client.mark_closed();
}

fn encode_frame(opcode: u8, payload: &[u8], out: &mut Vec<u8>) {
    out.push(0x80 | opcode);
    let len = payload.len();
    if len < 126 {
        out.push(len as u8);
    } else if len <= 65535 {
        out.push(126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    out.extend_from_slice(payload);
}

fn close_payload(code: u16, reason: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + reason.len().min(123));
    out.extend_from_slice(&code.to_be_bytes());
    let bytes = reason.as_bytes();
    let mut end = bytes.len().min(123);
    while end > 0 && !reason.is_char_boundary(end) {
        end -= 1;
    }
    out.extend_from_slice(&bytes[..end]);
    out
}

async fn heartbeat_loop(client: Arc<Client>) {
    let mut closed_rx = client.closed_receiver();
    let mut interval = time::interval(Duration::from_secs(2));
    loop {
        if *closed_rx.borrow() {
            break;
        }
        tokio::select! {
            _ = interval.tick() => {
                if client.is_closing() {
                    break;
                }
                client.enqueue_control(Outbound::Ping(Vec::new()));
            }
            _ = closed_rx.changed() => {
                break;
            }
        }
    }
}

async fn handle_ws(app: Arc<App>, mut stream: TcpStream) {
    let read_stream = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let _ = stream.set_nodelay(true);
    let _ = read_stream.set_nodelay(true);

    let id = app.new_client_id();
    let client = Client::new(id);
    app.add_client(client.clone());
    app.stats.clients.fetch_add(1, Ordering::Relaxed);

    let hello = json!({"hello": &*app.hello}).to_string();
    let mut hello_frame = Vec::new();
    encode_frame(0x1, hello.as_bytes(), &mut hello_frame);
    match time::timeout(Duration::from_secs(5), stream.write_all(&hello_frame)).await {
        Ok(Ok(())) => {}
        _ => {
            app.remove_client(id);
            app.stats.clients.fetch_sub(1, Ordering::Relaxed);
            return;
        }
    }

    let writer_client = client.clone();
    let writer = tokio::spawn(async move {
        writer_loop(stream, writer_client).await;
    });
    let heartbeat_client = client.clone();
    let heartbeat = tokio::spawn(async move {
        heartbeat_loop(heartbeat_client).await;
    });

    let mut reader = BufReader::new(read_stream);
    let mut closed_rx = client.closed_receiver();
    let mut fragmented: Option<Vec<u8>> = None;
    let mut fragment_len: usize = 0;
    let mut drain_input = false;

    loop {
        if client.is_closing() || *closed_rx.borrow() {
            break;
        }
        let frag_for_read = if fragmented.is_some() {
            Some(fragment_len)
        } else {
            None
        };
        let read_fut = time::timeout(
            Duration::from_secs(10),
            read_frame(&mut reader, frag_for_read),
        );

        let result = tokio::select! {
            _ = closed_rx.changed() => break,
            r = read_fut => r,
        };

        match result {
            Err(_) => {
                drain_input = true;
                client.request_close(1001, "idle timeout");
                break;
            }
            Ok(Err(WsError::Io(_))) => {
                client.abort();
                break;
            }
            Ok(Err(WsError::Protocol(code, reason))) => {
                drain_input = matches!(code, 1002 | 1003 | 1009);
                client.request_close(code, reason);
                break;
            }
            Ok(Ok(frame)) => match frame {
                Frame::Ping(payload) => {
                    client.enqueue_control(Outbound::Pong(payload));
                }
                Frame::Pong(_) => {}
                Frame::Close(payload) => {
                    if payload.len() == 1 {
                        client.request_close(1002, "invalid close");
                    } else if payload.len() >= 2 {
                        let code = u16::from_be_bytes([payload[0], payload[1]]);
                        if !valid_close_code(code) {
                            client.request_close(1002, "invalid close code");
                        } else if let Ok(reason) = std::str::from_utf8(&payload[2..]) {
                            client.request_close(code, reason);
                        } else {
                            client.request_close(1007, "invalid close reason");
                        }
                    } else {
                        client.request_close(1000, "");
                    }
                    break;
                }
                Frame::Text { fin, payload } => {
                    if !fin {
                        fragment_len = payload.len();
                        fragmented = Some(payload);
                    } else {
                        let text = match std::str::from_utf8(&payload) {
                            Ok(s) => s,
                            Err(_) => {
                                drain_input = true;
                                client.request_close(1007, "invalid utf-8");
                                break;
                            }
                        };
                        if handle_client_message(&app, &client, text).is_err() {
                            drain_input = true;
                            client.request_close(1008, "invalid message");
                            break;
                        }
                    }
                }
                Frame::Continuation { fin, payload } => {
                    let mut buf = match fragmented.take() {
                        Some(b) => b,
                        None => {
                            drain_input = true;
                            client.request_close(1002, "unexpected continuation");
                            break;
                        }
                    };
                    buf.extend_from_slice(&payload);
                    if fin {
                        fragment_len = 0;
                        let text = match std::str::from_utf8(&buf) {
                            Ok(s) => s,
                            Err(_) => {
                                drain_input = true;
                                client.request_close(1007, "invalid utf-8");
                                break;
                            }
                        };
                        if handle_client_message(&app, &client, text).is_err() {
                            drain_input = true;
                            client.request_close(1008, "invalid message");
                            break;
                        }
                    } else {
                        fragment_len = buf.len();
                        fragmented = Some(buf);
                    }
                }
            },
        }
    }

    if !client.is_closing() {
        client.abort();
    }
    heartbeat.abort();
    let _ = writer.await;
    if drain_input {
        let _ = time::timeout(Duration::from_millis(200), async {
            let mut sink = [0u8; 4096];
            loop {
                match reader.read(&mut sink).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        })
        .await;
    }
    app.remove_client(id);
    app.stats.clients.fetch_sub(1, Ordering::Relaxed);
}

enum Frame {
    Text { fin: bool, payload: Vec<u8> },
    Continuation { fin: bool, payload: Vec<u8> },
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close(Vec<u8>),
}

enum WsError {
    Io(io::Error),
    Protocol(u16, &'static str),
}

async fn read_byte<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<u8> {
    let mut b = [0u8; 1];
    reader.read_exact(&mut b).await?;
    Ok(b[0])
}

async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    fragment_len: Option<usize>,
) -> Result<Frame, WsError> {
    let b0 = read_byte(reader).await.map_err(WsError::Io)?;
    let b1 = read_byte(reader).await.map_err(WsError::Io)?;

    let fin = (b0 & 0x80) != 0;
    let rsv = b0 & 0x70;
    let opcode = b0 & 0x0f;
    let masked = (b1 & 0x80) != 0;
    let len7 = (b1 & 0x7f) as u64;

    if rsv != 0 {
        return Err(WsError::Protocol(1002, "reserved bits"));
    }
    if !masked {
        return Err(WsError::Protocol(1002, "unmasked frame"));
    }

    let is_control = (opcode & 0x08) != 0;
    if is_control && !fin {
        return Err(WsError::Protocol(1002, "fragmented control frame"));
    }

    match opcode {
        0x0 => {
            if fragment_len.is_none() {
                return Err(WsError::Protocol(1002, "unexpected continuation"));
            }
        }
        0x1 => {
            if fragment_len.is_some() {
                return Err(WsError::Protocol(1002, "new message during fragmentation"));
            }
        }
        0x2 => {
            if fragment_len.is_some() {
                return Err(WsError::Protocol(1002, "new message during fragmentation"));
            }
            return Err(WsError::Protocol(1003, "binary messages unsupported"));
        }
        0x8 | 0x9 | 0xA => {}
        _ => return Err(WsError::Protocol(1002, "unknown opcode")),
    }

    let len: u64 = if is_control {
        if len7 > 125 {
            return Err(WsError::Protocol(1002, "control frame too large"));
        }
        len7
    } else {
        match len7 {
            126 => {
                let mut b = [0u8; 2];
                reader.read_exact(&mut b).await.map_err(WsError::Io)?;
                u16::from_be_bytes(b) as u64
            }
            127 => {
                let mut b = [0u8; 8];
                reader.read_exact(&mut b).await.map_err(WsError::Io)?;
                let v = u64::from_be_bytes(b);
                if (v & (1u64 << 63)) != 0 {
                    return Err(WsError::Protocol(1002, "invalid length"));
                }
                v
            }
            n => n,
        }
    };

    if !is_control {
        let total = fragment_len.unwrap_or(0) as u64 + len;
        if total > MAX_MESSAGE_BYTES as u64 {
            return Err(WsError::Protocol(1009, "message too large"));
        }
    }

    if opcode == 0x8 && len == 1 {
        return Err(WsError::Protocol(1002, "invalid close"));
    }

    let mut mask = [0u8; 4];
    reader.read_exact(&mut mask).await.map_err(WsError::Io)?;
    let mut payload = vec![0u8; len as usize];
    reader.read_exact(&mut payload).await.map_err(WsError::Io)?;
    for (i, byte) in payload.iter_mut().enumerate() {
        *byte ^= mask[i & 3];
    }

    match opcode {
        0x0 => Ok(Frame::Continuation { fin, payload }),
        0x1 => Ok(Frame::Text { fin, payload }),
        0x8 => Ok(Frame::Close(payload)),
        0x9 => Ok(Frame::Ping(payload)),
        0xA => Ok(Frame::Pong(payload)),
        _ => Err(WsError::Protocol(1002, "unknown opcode")),
    }
}

struct HttpRequest {
    method: String,
    path: String,
    version: String,
    headers: HashMap<String, Vec<String>>,
    body: Vec<u8>,
}

enum RequestError {
    Malformed,
    TooLarge,
    Io,
}

async fn read_line(stream: &mut TcpStream, max: usize) -> Result<String, RequestError> {
    let mut buf: Vec<u8> = Vec::new();
    loop {
        let mut b = [0u8; 1];
        stream
            .read_exact(&mut b)
            .await
            .map_err(|_| RequestError::Io)?;
        if b[0] == b'\n' {
            break;
        }
        if buf.len() >= max {
            return Err(RequestError::Malformed);
        }
        buf.push(b[0]);
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    String::from_utf8(buf).map_err(|_| RequestError::Malformed)
}

async fn read_head(stream: &mut TcpStream) -> Result<HttpRequest, RequestError> {
    let request_line = read_line(stream, 8192).await?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or(RequestError::Malformed)?
        .to_string();
    let target = parts
        .next()
        .ok_or(RequestError::Malformed)?
        .to_string();
    let version = parts
        .next()
        .ok_or(RequestError::Malformed)?
        .to_string();
    if parts.next().is_some() {
        return Err(RequestError::Malformed);
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(RequestError::Malformed);
    }
    let path = target.split('?').next().unwrap_or("").to_string();

    let mut headers: HashMap<String, Vec<String>> = HashMap::new();
    let mut total = request_line.len();
    loop {
        let line = read_line(stream, 8192).await?;
        total += line.len() + 2;
        if total > MAX_HEADER_BYTES {
            return Err(RequestError::Malformed);
        }
        if line.is_empty() {
            break;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(RequestError::Malformed);
        }
        let (name, value) = line.split_once(':').ok_or(RequestError::Malformed)?;
        let name = name.trim();
        if name.is_empty()
            || name
                .bytes()
                .any(|b| b <= 32 || b >= 127 || b == b':')
        {
            return Err(RequestError::Malformed);
        }
        headers
            .entry(name.to_ascii_lowercase())
            .or_default()
            .push(value.trim().to_string());
    }

    Ok(HttpRequest {
        method,
        path,
        version,
        headers,
        body: Vec::new(),
    })
}

async fn read_body(
    stream: &mut TcpStream,
    headers: &HashMap<String, Vec<String>>,
) -> Result<Vec<u8>, RequestError> {
    let expect_continue = headers
        .get("expect")
        .map(|values| {
            values.iter().any(|v| {
                v.split(',')
                    .any(|t| t.trim().eq_ignore_ascii_case("100-continue"))
            })
        })
        .unwrap_or(false);
    if expect_continue {
        stream
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .await
            .map_err(|_| RequestError::Io)?;
    }

    let te = headers.get("transfer-encoding");
    let cl = headers.get("content-length");
    if te.is_some() && cl.is_some() {
        return Err(RequestError::Malformed);
    }

    if let Some(values) = te {
        let chunked = values.iter().any(|v| {
            v.split(',')
                .any(|t| t.trim().eq_ignore_ascii_case("chunked"))
        });
        if !chunked {
            return Err(RequestError::Malformed);
        }
        return read_chunked(stream).await;
    }

    if let Some(values) = cl {
        let mut selected: Option<usize> = None;
        for value in values {
            for part in value.split(',') {
                let n = part
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| RequestError::Malformed)?;
                if let Some(prev) = selected {
                    if prev != n {
                        return Err(RequestError::Malformed);
                    }
                } else {
                    selected = Some(n);
                }
            }
        }
        let n = selected.unwrap_or(0);
        if n > MAX_HTTP_BODY {
            return Err(RequestError::TooLarge);
        }
        let mut body = vec![0u8; n];
        stream
            .read_exact(&mut body)
            .await
            .map_err(|_| RequestError::Io)?;
        return Ok(body);
    }

    Ok(Vec::new())
}

async fn read_chunked(stream: &mut TcpStream) -> Result<Vec<u8>, RequestError> {
    let mut body: Vec<u8> = Vec::new();
    loop {
        let line = read_line(stream, 1024).await?;
        let size_text = line.split(';').next().unwrap_or("").trim();
        if size_text.is_empty() {
            return Err(RequestError::Malformed);
        }
        let size = usize::from_str_radix(size_text, 16).map_err(|_| RequestError::Malformed)?;
        if size == 0 {
            let mut trailer_total = 0usize;
            loop {
                let trailer = read_line(stream, 8192).await?;
                trailer_total = trailer_total.saturating_add(trailer.len() + 2);
                if trailer_total > MAX_HEADER_BYTES {
                    return Err(RequestError::Malformed);
                }
                if trailer.is_empty() {
                    break;
                }
            }
            break;
        }
        if body.len().saturating_add(size) > MAX_HTTP_BODY {
            return Err(RequestError::TooLarge);
        }
        let mut chunk = vec![0u8; size];
        stream
            .read_exact(&mut chunk)
            .await
            .map_err(|_| RequestError::Io)?;
        body.extend_from_slice(&chunk);
        let mut crlf = [0u8; 2];
        stream
            .read_exact(&mut crlf)
            .await
            .map_err(|_| RequestError::Io)?;
        if crlf != [b'\r', b'\n'] {
            return Err(RequestError::Malformed);
        }
    }
    Ok(body)
}

async fn read_request(stream: &mut TcpStream) -> Result<HttpRequest, RequestError> {
    let mut req = read_head(stream).await?;
    let framed_body = req.headers.contains_key("content-length")
        || req.headers.contains_key("transfer-encoding");
    if framed_body || (req.method == "POST" && req.path == "/publish") {
        req.body = read_body(stream, &req.headers).await?;
    }
    Ok(req)
}

fn has_token(headers: &HashMap<String, Vec<String>>, name: &str, token: &str) -> bool {
    headers
        .get(name)
        .map(|values| {
            values.iter().any(|v| {
                v.split(',')
                    .any(|t| t.trim().eq_ignore_ascii_case(token))
            })
        })
        .unwrap_or(false)
}

fn is_ws_upgrade(req: &HttpRequest) -> bool {
    if req.version != "HTTP/1.1" {
        return false;
    }
    if !has_token(&req.headers, "upgrade", "websocket") {
        return false;
    }
    if !has_token(&req.headers, "connection", "upgrade") {
        return false;
    }
    let version = req
        .headers
        .get("sec-websocket-version")
        .and_then(|v| if v.len() == 1 { Some(v[0].trim()) } else { None });
    if version != Some("13") {
        return false;
    }
    let key = match req.headers.get("sec-websocket-key") {
        Some(v) if v.len() == 1 => v[0].trim(),
        _ => return false,
    };
    match STANDARD.decode(key) {
        Ok(bytes) => bytes.len() == 16,
        Err(_) => false,
    }
}

fn ws_accept(key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(WS_GUID.as_bytes());
    STANDARD.encode(hasher.finalize())
}

enum PublishError {
    Malformed,
    TooLarge,
}

fn parse_publish(body: &[u8]) -> Result<(String, String), PublishError> {
    let value: Value = serde_json::from_slice(body).map_err(|_| PublishError::Malformed)?;
    let obj = value.as_object().ok_or(PublishError::Malformed)?;
    if obj.len() != 2 {
        return Err(PublishError::Malformed);
    }
    let topic = obj
        .get("topic")
        .and_then(Value::as_str)
        .ok_or(PublishError::Malformed)?;
    let data = obj
        .get("data")
        .and_then(Value::as_str)
        .ok_or(PublishError::Malformed)?;
    if !valid_topic(topic) {
        return Err(PublishError::Malformed);
    }
    if data.chars().count() > MAX_DATA_CHARS {
        return Err(PublishError::TooLarge);
    }
    Ok((topic.to_string(), data.to_string()))
}

async fn send_response(stream: &mut TcpStream, status: u16, body: &str) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        _ => "Error",
    };
    let body_bytes = body.as_bytes();
    let header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status,
        reason,
        body_bytes.len()
    );
    let _ = stream.write_all(header.as_bytes()).await;
    let _ = stream.write_all(body_bytes).await;
    let _ = AsyncWriteExt::shutdown(stream).await;
}

async fn handle_connection(mut stream: TcpStream, app: Arc<App>) {
    let _ = stream.set_nodelay(true);

    let req = match time::timeout(Duration::from_secs(10), read_request(&mut stream)).await {
        Ok(Ok(r)) => r,
        Ok(Err(RequestError::Malformed)) => {
            send_response(&mut stream, 400, "").await;
            return;
        }
        Ok(Err(RequestError::TooLarge)) => {
            send_response(&mut stream, 413, "").await;
            return;
        }
        Ok(Err(RequestError::Io)) | Err(_) => return,
    };

    if req.path == "/ws" {
        if req.method != "GET" {
            send_response(&mut stream, 405, "").await;
            return;
        }
        if !is_ws_upgrade(&req) {
            send_response(&mut stream, 400, "").await;
            return;
        }
        let key = req.headers["sec-websocket-key"][0].trim();
        let accept = ws_accept(key);
        let response = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
            accept
        );
        let write_result = time::timeout(
            Duration::from_secs(5),
            stream.write_all(response.as_bytes()),
        )
        .await;
        match write_result {
            Ok(Ok(())) => handle_ws(app, stream).await,
            _ => return,
        }
        return;
    }

    if req.path == "/publish" {
        if req.method != "POST" {
            send_response(&mut stream, 405, "").await;
            return;
        }
        match parse_publish(&req.body) {
            Ok((topic, data)) => {
                let n = app.publish(&topic, &data);
                let body = json!({"n": n}).to_string();
                send_response(&mut stream, 200, &body).await;
            }
            Err(PublishError::Malformed) => {
                send_response(&mut stream, 400, "").await;
            }
            Err(PublishError::TooLarge) => {
                send_response(&mut stream, 413, "").await;
            }
        }
        return;
    }

    if req.path == "/stats" {
        if req.method != "GET" {
            send_response(&mut stream, 405, "").await;
            return;
        }
        let clients = app.stats.clients.load(Ordering::Relaxed);
        let dropped = app.stats.dropped.load(Ordering::Relaxed);
        let body = json!({"clients": clients, "dropped": dropped}).to_string();
        send_response(&mut stream, 200, &body).await;
        return;
    }

    send_response(&mut stream, 404, "").await;
}
