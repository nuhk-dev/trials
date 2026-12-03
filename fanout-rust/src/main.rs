use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use serde_json::Value;
use sha1::{Digest, Sha1};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::Notify;
use tokio::time::{timeout, MissedTickBehavior};
use tokio_util::sync::CancellationToken;

const MAX_HEAD: usize = 16 * 1024;
const MAX_BODY: usize = 1 << 20;
const MAX_WS_MSG: u64 = 4096;
const MAX_TOPICS: usize = 200;
const MAX_DATA_CHARS: usize = 16384;
const SLOW_MSGS: usize = 1000;
const SLOW_BYTES: usize = 1 << 20;
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

static CLIENTS: AtomicI64 = AtomicI64::new(0);
static ALIVE: AtomicI64 = AtomicI64::new(0);
static DROPPED: AtomicU64 = AtomicU64::new(0);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

// ---------------------------------------------------------------- state

struct Topic {
    last: u64,
    subs: HashMap<u64, Arc<Client>>,
}

impl Topic {
    fn new() -> Topic {
        Topic { last: 0, subs: HashMap::new() }
    }
}

struct State {
    topics: HashMap<String, Topic>,
}

struct App {
    state: Mutex<State>,
    hello: Arc<[u8]>,
    shutdown: CancellationToken,
    next_id: AtomicU64,
    start: Instant,
}

impl App {
    fn now_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }
}

enum Out {
    Shared(Arc<[u8]>),
    Own(Vec<u8>),
}

impl Out {
    fn as_slice(&self) -> &[u8] {
        match self {
            Out::Shared(a) => &a[..],
            Out::Own(v) => &v[..],
        }
    }
}

#[derive(Default)]
struct Queue {
    items: VecDeque<(Out, usize)>,
    // frames waiting (queued or being written) and their data bytes
    msgs: usize,
    bytes: usize,
    close: Option<Vec<u8>>,
    kill: bool,
}

struct Client {
    id: u64,
    q: Mutex<Queue>,
    notify: Notify,
    last_recv: AtomicU64,
    slow: AtomicBool,
    graceful: AtomicBool,
}

impl Client {
    fn new(id: u64, now: u64) -> Client {
        Client {
            id,
            q: Mutex::new(Queue::default()),
            notify: Notify::new(),
            last_recv: AtomicU64::new(now),
            slow: AtomicBool::new(false),
            graceful: AtomicBool::new(false),
        }
    }

    /// Never blocks. Marks the client slow (close 1013) when its backlog is too big.
    fn push(&self, out: Out, dlen: usize) {
        {
            let mut q = lock(&self.q);
            if q.kill || q.close.is_some() {
                return;
            }
            q.msgs += 1;
            q.bytes += dlen;
            if q.msgs > SLOW_MSGS || q.bytes > SLOW_BYTES {
                q.items.clear();
                q.close = Some(close_payload(1013));
                self.slow.store(true, Ordering::SeqCst);
                DROPPED.fetch_add(1, Ordering::SeqCst);
            } else {
                q.items.push_back((out, dlen));
            }
        }
        self.notify.notify_one();
    }

    fn request_close_payload(&self, p: Vec<u8>) {
        {
            let mut q = lock(&self.q);
            if q.kill || q.close.is_some() {
                return;
            }
            q.close = Some(p);
            q.items.clear();
        }
        self.notify.notify_one();
    }

    fn request_close(&self, code: u16) {
        self.request_close_payload(close_payload(code));
    }

    fn kill(&self) {
        {
            let mut q = lock(&self.q);
            q.kill = true;
            q.items.clear();
        }
        self.notify.notify_one();
    }
}

fn close_payload(code: u16) -> Vec<u8> {
    code.to_be_bytes().to_vec()
}

fn encode_frame(op: u8, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let mut v = Vec::with_capacity(len + 10);
    v.push(0x80 | op);
    if len < 126 {
        v.push(len as u8);
    } else if len < 65536 {
        v.push(126);
        v.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        v.push(127);
        v.extend_from_slice(&(len as u64).to_be_bytes());
    }
    v.extend_from_slice(payload);
    v
}

fn valid_topic(t: &str) -> bool {
    !t.is_empty()
        && t.len() <= 60
        && t
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
}

fn err_json(msg: &str) -> String {
    format!("{{\"error\":\"{}\"}}", msg)
}

// ---------------------------------------------------------------- publish

fn publish(app: &App, body: &[u8]) -> (u16, String) {
    let v: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => return (400, err_json("malformed json")),
    };
    let obj = match v.as_object() {
        Some(o) => o,
        None => return (400, err_json("expected an object")),
    };
    let topic = match obj.get("topic").and_then(|t| t.as_str()) {
        Some(t) if valid_topic(t) => t,
        _ => return (400, err_json("bad topic")),
    };
    let data = match obj.get("data").and_then(|d| d.as_str()) {
        Some(d) => d,
        None => return (400, err_json("bad data")),
    };
    if data.chars().count() > MAX_DATA_CHARS {
        return (413, err_json("data too long"));
    }
    let data_json = serde_json::to_string(data).unwrap_or_else(|_| "\"\"".to_string());
    let n;
    {
        let mut st = lock(&app.state);
        let tp = st.topics.entry(topic.to_string()).or_insert_with(Topic::new);
        tp.last += 1;
        n = tp.last;
        if !tp.subs.is_empty() {
            let payload = format!(
                "{{\"topic\":\"{}\",\"n\":{},\"data\":{}}}",
                topic, n, data_json
            );
            let frame: Arc<[u8]> = Arc::from(encode_frame(1, payload.as_bytes()));
            for c in tp.subs.values() {
                c.push(Out::Shared(frame.clone()), data.len());
            }
        }
    }
    (200, format!("{{\"n\":{}}}", n))
}

// ---------------------------------------------------------------- websocket frames

#[derive(Default)]
struct Frag {
    op: Option<u8>,
    msg: Vec<u8>,
}

enum Ev {
    Ping(Vec<u8>),
    Pong,
    Close(Vec<u8>),
    Text(Vec<u8>),
    Partial,
}

/// Parses one frame from the front of `buf`. Ok(None) means more bytes are needed.
fn next_frame(buf: &[u8], fr: &mut Frag) -> Result<Option<(usize, Ev)>, u16> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let b0 = buf[0];
    let b1 = buf[1];
    let fin = b0 & 0x80 != 0;
    if b0 & 0x70 != 0 {
        return Err(1002);
    }
    let op = b0 & 0x0f;
    match op {
        0 | 1 | 2 | 8 | 9 | 10 => {}
        _ => return Err(1002),
    }
    if b1 & 0x80 == 0 {
        return Err(1002);
    }
    let is_ctrl = op >= 8;
    let l7 = (b1 & 0x7f) as u64;
    if is_ctrl {
        if !fin || l7 > 125 {
            return Err(1002);
        }
    } else {
        if op == 0 && fr.op.is_none() {
            return Err(1002);
        }
        if op != 0 && fr.op.is_some() {
            return Err(1002);
        }
        if op == 2 {
            return Err(1003);
        }
    }
    let (len, hlen): (u64, usize) = if l7 == 126 {
        if buf.len() < 4 {
            return Ok(None);
        }
        (u16::from_be_bytes([buf[2], buf[3]]) as u64, 4)
    } else if l7 == 127 {
        if buf.len() < 10 {
            return Ok(None);
        }
        let mut a = [0u8; 8];
        a.copy_from_slice(&buf[2..10]);
        let v = u64::from_be_bytes(a);
        if v >> 63 != 0 {
            return Err(1002);
        }
        (v, 10)
    } else {
        (l7, 2)
    };
    if !is_ctrl && fr.msg.len() as u64 + len > MAX_WS_MSG {
        return Err(1009);
    }
    let len = len as usize;
    let total = hlen + 4 + len;
    if buf.len() < total {
        return Ok(None);
    }
    let mask = [buf[hlen], buf[hlen + 1], buf[hlen + 2], buf[hlen + 3]];
    let mut payload: Vec<u8> = buf[hlen + 4..total].to_vec();
    for (i, b) in payload.iter_mut().enumerate() {
        *b ^= mask[i & 3];
    }
    let ev = match op {
        9 => Ev::Ping(payload),
        10 => Ev::Pong,
        8 => Ev::Close(payload),
        _ => {
            if op == 1 {
                fr.op = Some(1);
            }
            fr.msg.extend_from_slice(&payload);
            if fin {
                fr.op = None;
                let m = std::mem::take(&mut fr.msg);
                if std::str::from_utf8(&m).is_err() {
                    return Err(1007);
                }
                Ev::Text(m)
            } else {
                if let Err(e) = std::str::from_utf8(&fr.msg) {
                    if e.error_len().is_some() {
                        return Err(1007);
                    }
                }
                Ev::Partial
            }
        }
    };
    Ok(Some((total, ev)))
}

fn close_reply(p: &[u8]) -> Result<Vec<u8>, u16> {
    if p.is_empty() {
        return Ok(close_payload(1000));
    }
    if p.len() < 2 {
        return Err(1002);
    }
    let code = u16::from_be_bytes([p[0], p[1]]);
    if !matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999) {
        return Err(1002);
    }
    if std::str::from_utf8(&p[2..]).is_err() {
        return Err(1007);
    }
    Ok(close_payload(code))
}

/// Lenient scan used while closing: skips frames until a close frame is seen.
fn scan_close(buf: &mut Vec<u8>, skip: &mut u64) -> bool {
    let mut pos = 0usize;
    let found = loop {
        if *skip > 0 {
            let avail = (buf.len() - pos) as u64;
            let take = avail.min(*skip);
            pos += take as usize;
            *skip -= take;
            if *skip > 0 {
                break false;
            }
        }
        let b = &buf[pos..];
        if b.len() < 2 {
            break false;
        }
        let op = b[0] & 0x0f;
        if op == 8 {
            break true;
        }
        let masked = b[1] & 0x80 != 0;
        let l7 = (b[1] & 0x7f) as u64;
        let (len, mut h) = if l7 == 126 {
            if b.len() < 4 {
                break false;
            }
            (u16::from_be_bytes([b[2], b[3]]) as u64, 4usize)
        } else if l7 == 127 {
            if b.len() < 10 {
                break false;
            }
            let mut a = [0u8; 8];
            a.copy_from_slice(&b[2..10]);
            (u64::from_be_bytes(a), 10usize)
        } else {
            (l7, 2usize)
        };
        if masked {
            h += 4;
        }
        if b.len() < h {
            break false;
        }
        pos += h;
        *skip = len;
    };
    buf.drain(..pos);
    found
}

// ---------------------------------------------------------------- client commands

fn handle_cmd(
    app: &App,
    client: &Arc<Client>,
    topics: &mut HashSet<String>,
    m: &[u8],
) -> Result<(), u16> {
    let v: Value = serde_json::from_slice(m).map_err(|_| 1008u16)?;
    let obj = v.as_object().ok_or(1008u16)?;
    if obj.len() != 1 {
        return Err(1008);
    }
    let (k, val) = obj.iter().next().ok_or(1008u16)?;
    let t = val.as_str().ok_or(1008u16)?;
    if !valid_topic(t) {
        return Err(1008);
    }
    match k.as_str() {
        "sub" => {
            if !topics.contains(t) {
                if topics.len() >= MAX_TOPICS {
                    return Err(1008);
                }
                topics.insert(t.to_string());
            }
            let mut st = lock(&app.state);
            let tp = st.topics.entry(t.to_string()).or_insert_with(Topic::new);
            tp.subs.insert(client.id, client.clone());
            let reply = format!("{{\"sub\":\"{}\",\"last\":{}}}", t, tp.last);
            // queued under the state lock: everything numbered above `last` follows it
            client.push(Out::Own(encode_frame(1, reply.as_bytes())), 0);
            Ok(())
        }
        "unsub" => {
            let mut st = lock(&app.state);
            if topics.remove(t) {
                if let Some(tp) = st.topics.get_mut(t) {
                    tp.subs.remove(&client.id);
                }
            }
            let reply = format!("{{\"unsub\":\"{}\"}}", t);
            client.push(Out::Own(encode_frame(1, reply.as_bytes())), 0);
            Ok(())
        }
        _ => Err(1008),
    }
}

// ---------------------------------------------------------------- writer

enum Act {
    Kill,
    Close(Vec<u8>),
    Go,
}

enum WEv {
    Wrote(std::io::Result<usize>),
    Check,
}

fn take_work(client: &Client, batch: &mut VecDeque<(Out, usize)>) -> Act {
    let mut q = lock(&client.q);
    if q.kill {
        return Act::Kill;
    }
    if let Some(p) = &q.close {
        return Act::Close(p.clone());
    }
    if batch.is_empty() {
        *batch = std::mem::take(&mut q.items);
    }
    Act::Go
}

fn peek_state(client: &Client) -> Act {
    let q = lock(&client.q);
    if q.kill {
        return Act::Kill;
    }
    if let Some(p) = &q.close {
        return Act::Close(p.clone());
    }
    Act::Go
}

fn done_item(client: &Client, dlen: usize) {
    let mut q = lock(&client.q);
    q.msgs = q.msgs.saturating_sub(1);
    q.bytes = q.bytes.saturating_sub(dlen);
}

fn periodic(app: &App, client: &Client, ticks: &mut u32) {
    *ticks = ticks.wrapping_add(1);
    let idle = app
        .now_ms()
        .saturating_sub(client.last_recv.load(Ordering::Relaxed));
    if idle > 10_000 {
        client.request_close(1001);
        return;
    }
    if *ticks % 4 == 0 {
        client.push(Out::Own(encode_frame(0x9, b"")), 0);
    }
}

async fn write_two(wh: &mut OwnedWriteHalf, a: &[u8], b: &[u8]) -> std::io::Result<()> {
    if !a.is_empty() {
        wh.write_all(a).await?;
    }
    wh.write_all(b).await?;
    wh.flush().await
}

/// Finishes the partly written frame, then sends the close frame. True if it got out.
async fn send_close(wh: &mut OwnedWriteHalf, rest: &[u8], payload: &[u8]) -> bool {
    let frame = encode_frame(0x8, payload);
    matches!(
        timeout(Duration::from_millis(1500), write_two(wh, rest, &frame)).await,
        Ok(Ok(()))
    )
}

async fn writer_loop(app: &App, client: &Client, wh: &mut OwnedWriteHalf) -> bool {
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut ticks: u32 = 0;
    let mut batch: VecDeque<(Out, usize)> = VecDeque::new();
    loop {
        match take_work(client, &mut batch) {
            Act::Kill => return false,
            Act::Close(p) => return send_close(wh, &[], &p).await,
            Act::Go => {}
        }
        let (item, dlen) = match batch.pop_front() {
            Some(x) => x,
            None => {
                tokio::select! {
                    _ = client.notify.notified() => {}
                    _ = tick.tick() => periodic(app, client, &mut ticks),
                    _ = app.shutdown.cancelled() => client.request_close(1001),
                }
                continue;
            }
        };
        let bytes = item.as_slice();
        let mut off = 0usize;
        while off < bytes.len() {
            let ev = tokio::select! {
                r = wh.write(&bytes[off..]) => WEv::Wrote(r),
                _ = client.notify.notified() => WEv::Check,
                _ = tick.tick() => {
                    periodic(app, client, &mut ticks);
                    WEv::Check
                }
                _ = app.shutdown.cancelled() => {
                    client.request_close(1001);
                    WEv::Check
                }
            };
            match ev {
                WEv::Wrote(Ok(n)) if n > 0 => off += n,
                WEv::Wrote(_) => return false,
                WEv::Check => match peek_state(client) {
                    Act::Kill => return false,
                    Act::Close(p) => return send_close(wh, &bytes[off..], &p).await,
                    Act::Go => {}
                },
            }
        }
        done_item(client, dlen);
    }
}

async fn writer_task(
    app: Arc<App>,
    client: Arc<Client>,
    mut wh: OwnedWriteHalf,
    done: CancellationToken,
) {
    let graceful = writer_loop(&app, &client, &mut wh).await;
    if graceful {
        let _ = timeout(Duration::from_millis(300), wh.shutdown()).await;
    }
    client.graceful.store(graceful, Ordering::SeqCst);
    {
        let mut q = lock(&client.q);
        q.kill = true;
        q.items.clear();
    }
    done.cancel();
    drop(wh);
}

// ---------------------------------------------------------------- reader

enum End {
    Broken,
    ClientClosed,
    ServerClose,
    WriterDone,
}

fn process_frames(
    app: &App,
    client: &Arc<Client>,
    buf: &mut Vec<u8>,
    frag: &mut Frag,
    topics: &mut HashSet<String>,
) -> Option<End> {
    let mut pos = 0usize;
    let mut res = None;
    loop {
        match next_frame(&buf[pos..], frag) {
            Ok(None) => break,
            Err(code) => {
                client.request_close(code);
                res = Some(End::ServerClose);
                break;
            }
            Ok(Some((used, ev))) => {
                pos += used;
                match ev {
                    Ev::Ping(p) => client.push(Out::Own(encode_frame(0xA, &p)), 0),
                    Ev::Pong | Ev::Partial => {}
                    Ev::Close(p) => {
                        match close_reply(&p) {
                            Ok(r) => client.request_close_payload(r),
                            Err(c) => client.request_close(c),
                        }
                        res = Some(End::ClientClosed);
                        break;
                    }
                    Ev::Text(m) => {
                        if let Err(c) = handle_cmd(app, client, topics, &m) {
                            client.request_close(c);
                            res = Some(End::ServerClose);
                            break;
                        }
                    }
                }
            }
        }
    }
    if pos > 0 {
        buf.drain(..pos);
    }
    res
}

async fn phase1(
    app: &App,
    client: &Arc<Client>,
    rh: &mut OwnedReadHalf,
    buf: &mut Vec<u8>,
    topics: &mut HashSet<String>,
    done: &CancellationToken,
) -> End {
    let mut frag = Frag::default();
    let mut tmp = vec![0u8; 8192];
    loop {
        if let Some(end) = process_frames(app, client, buf, &mut frag, topics) {
            return end;
        }
        let r = tokio::select! {
            r = rh.read(&mut tmp) => Some(r),
            _ = done.cancelled() => None,
        };
        match r {
            None => return End::WriterDone,
            Some(Ok(n)) if n > 0 => {
                buf.extend_from_slice(&tmp[..n]);
                client.last_recv.store(app.now_ms(), Ordering::Relaxed);
            }
            Some(_) => return End::Broken,
        }
    }
}

enum P2 {
    Done,
    Read(std::io::Result<usize>),
    Timeout,
}

/// Closing: wait for our close frame to be written, then (if wanted) for the
/// client's close frame or EOF, so the close is not lost to a reset.
async fn phase2(
    client: &Client,
    rh: &mut OwnedReadHalf,
    buf: &mut Vec<u8>,
    done: &CancellationToken,
    want_close: bool,
) {
    let mut writer_done = done.is_cancelled();
    if writer_done && !client.graceful.load(Ordering::SeqCst) {
        return;
    }
    let linger_ms = if client.slow.load(Ordering::SeqCst) { 300 } else { 1500 };
    let mut deadline = tokio::time::Instant::now()
        + Duration::from_millis(if writer_done { linger_ms } else { 2000 });
    let mut skip: u64 = 0;
    let mut want = want_close && !scan_close(buf, &mut skip);
    let mut tmp = vec![0u8; 4096];
    while !writer_done || want {
        let ev = tokio::select! {
            _ = done.cancelled(), if !writer_done => P2::Done,
            r = rh.read(&mut tmp), if want => P2::Read(r),
            _ = tokio::time::sleep_until(deadline) => P2::Timeout,
        };
        match ev {
            P2::Done => {
                writer_done = true;
                if !client.graceful.load(Ordering::SeqCst) {
                    return;
                }
                deadline = tokio::time::Instant::now() + Duration::from_millis(linger_ms);
            }
            P2::Read(Ok(n)) if n > 0 => {
                buf.extend_from_slice(&tmp[..n]);
                if scan_close(buf, &mut skip) {
                    want = false;
                }
            }
            P2::Read(_) => want = false,
            P2::Timeout => return,
        }
    }
}

async fn run_ws(app: Arc<App>, stream: TcpStream, initial: Vec<u8>) {
    let _ = socket2::SockRef::from(&stream).set_send_buffer_size(128 * 1024);
    let id = app.next_id.fetch_add(1, Ordering::Relaxed);
    let client = Arc::new(Client::new(id, app.now_ms()));
    client.push(Out::Shared(app.hello.clone()), 0);
    CLIENTS.fetch_add(1, Ordering::SeqCst);
    ALIVE.fetch_add(1, Ordering::SeqCst);
    let (mut rh, wh) = stream.into_split();
    let done = CancellationToken::new();
    let wtask = tokio::spawn(writer_task(app.clone(), client.clone(), wh, done.clone()));
    let mut buf = initial;
    let mut topics: HashSet<String> = HashSet::new();
    let end = phase1(&app, &client, &mut rh, &mut buf, &mut topics, &done).await;
    {
        let mut st = lock(&app.state);
        for t in topics.iter() {
            if let Some(tp) = st.topics.get_mut(t) {
                tp.subs.remove(&id);
            }
        }
    }
    topics.clear();
    CLIENTS.fetch_sub(1, Ordering::SeqCst);
    match end {
        End::Broken => {}
        End::ClientClosed => phase2(&client, &mut rh, &mut buf, &done, false).await,
        End::ServerClose | End::WriterDone => {
            phase2(&client, &mut rh, &mut buf, &done, true).await
        }
    }
    client.kill();
    wtask.abort();
    let _ = wtask.await;
    drop(rh);
    ALIVE.fetch_sub(1, Ordering::SeqCst);
}

// ---------------------------------------------------------------- HTTP

struct Req {
    method: String,
    target: String,
    version: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    keep_alive: bool,
}

enum HErr {
    Bad,
    TooLarge,
    Io,
}

fn header<'a>(h: &'a [(String, String)], name: &str) -> Option<&'a str> {
    h.iter()
        .find(|kv| kv.0.as_str() == name)
        .map(|kv| kv.1.as_str())
}

fn has_token(h: &[(String, String)], name: &str, tok: &str) -> bool {
    h.iter().any(|kv| {
        kv.0.as_str() == name && kv.1.split(',').any(|t| t.trim().eq_ignore_ascii_case(tok))
    })
}

fn find_sub(h: &[u8], n: &[u8]) -> Option<usize> {
    if h.len() < n.len() {
        return None;
    }
    h.windows(n.len()).position(|w| w == n)
}

async fn read_more(s: &mut TcpStream, buf: &mut Vec<u8>) -> Result<usize, HErr> {
    let mut tmp = [0u8; 8192];
    match s.read(&mut tmp).await {
        Ok(n) => {
            buf.extend_from_slice(&tmp[..n]);
            Ok(n)
        }
        Err(_) => Err(HErr::Io),
    }
}

async fn read_line(s: &mut TcpStream, buf: &mut Vec<u8>) -> Result<usize, HErr> {
    loop {
        if let Some(i) = find_sub(buf, b"\r\n") {
            return Ok(i);
        }
        if buf.len() > 8192 {
            return Err(HErr::Bad);
        }
        if read_more(s, buf).await? == 0 {
            return Err(HErr::Io);
        }
    }
}

const CONTINUE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";

async fn read_request(s: &mut TcpStream, buf: &mut Vec<u8>) -> Result<Option<Req>, HErr> {
    let head_end = loop {
        while buf.starts_with(b"\r\n") {
            buf.drain(..2);
        }
        if let Some(i) = find_sub(buf, b"\r\n\r\n") {
            break i + 4;
        }
        if buf.len() > MAX_HEAD {
            return Err(HErr::Bad);
        }
        if read_more(s, buf).await? == 0 {
            return if buf.is_empty() { Ok(None) } else { Err(HErr::Io) };
        }
    };
    if head_end > MAX_HEAD + 4 {
        return Err(HErr::Bad);
    }
    let head: String = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    buf.drain(..head_end);
    let mut method = String::new();
    let mut target = String::new();
    let mut version = String::new();
    let mut headers: Vec<(String, String)> = Vec::new();
    for (i, line) in head.split("\r\n").enumerate() {
        if i == 0 {
            let parts: Vec<&str> = line.split(' ').collect();
            if parts.len() != 3
                || parts[0].is_empty()
                || parts[1].is_empty()
                || !parts[2].starts_with("HTTP/1.")
            {
                return Err(HErr::Bad);
            }
            method = parts[0].to_string();
            target = parts[1].to_string();
            version = parts[2].to_string();
            continue;
        }
        if line.is_empty() {
            continue;
        }
        match line.split_once(':') {
            Some((k, v)) => headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string())),
            None => return Err(HErr::Bad),
        }
    }
    let keep_alive = if version == "HTTP/1.1" {
        !has_token(&headers, "connection", "close")
    } else {
        has_token(&headers, "connection", "keep-alive")
    };
    let expect_continue = header(&headers, "expect")
        .map(|v| v.eq_ignore_ascii_case("100-continue"))
        .unwrap_or(false);
    let chunked = header(&headers, "transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);
    let content_length: Option<usize> = match header(&headers, "content-length") {
        Some(cl) => match cl.trim().parse::<usize>() {
            Ok(n) => Some(n),
            Err(_) => return Err(HErr::Bad),
        },
        None => None,
    };
    let mut body: Vec<u8> = Vec::new();
    if chunked {
        if expect_continue {
            s.write_all(CONTINUE).await.map_err(|_| HErr::Io)?;
        }
        loop {
            let le = read_line(s, buf).await?;
            let size = {
                let line = std::str::from_utf8(&buf[..le]).map_err(|_| HErr::Bad)?;
                let sz = line.split(';').next().unwrap_or("").trim();
                usize::from_str_radix(sz, 16).map_err(|_| HErr::Bad)?
            };
            buf.drain(..le + 2);
            if size == 0 {
                loop {
                    let le = read_line(s, buf).await?;
                    buf.drain(..le + 2);
                    if le == 0 {
                        break;
                    }
                }
                break;
            }
            if body.len() + size > MAX_BODY {
                return Err(HErr::TooLarge);
            }
            while buf.len() < size + 2 {
                if read_more(s, buf).await? == 0 {
                    return Err(HErr::Io);
                }
            }
            body.extend_from_slice(&buf[..size]);
            buf.drain(..size + 2);
        }
    } else if let Some(n) = content_length {
        if n > MAX_BODY {
            return Err(HErr::TooLarge);
        }
        if expect_continue && buf.len() < n {
            s.write_all(CONTINUE).await.map_err(|_| HErr::Io)?;
        }
        while buf.len() < n {
            if read_more(s, buf).await? == 0 {
                return Err(HErr::Io);
            }
        }
        body = buf.drain(..n).collect();
    }
    Ok(Some(Req {
        method,
        target,
        version,
        headers,
        body,
        keep_alive,
    }))
}

async fn respond(s: &mut TcpStream, code: u16, body: &str, keep: bool) -> bool {
    let reason = match code {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        _ => "Error",
    };
    let resp = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n{}",
        code,
        reason,
        body.len(),
        if keep { "keep-alive" } else { "close" },
        body
    );
    matches!(
        timeout(Duration::from_secs(10), s.write_all(resp.as_bytes())).await,
        Ok(Ok(()))
    )
}

/// Half-close and drain a little, so the peer reads our response before the socket goes.
async fn linger(s: &mut TcpStream) {
    let _ = timeout(Duration::from_millis(500), s.shutdown()).await;
    let mut tmp = [0u8; 8192];
    let _ = timeout(Duration::from_secs(2), async {
        let mut total = 0usize;
        loop {
            match s.read(&mut tmp).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    total += n;
                    if total > (8 << 20) {
                        break;
                    }
                }
            }
        }
    })
    .await;
}

fn ws_accept(req: &Req) -> Option<String> {
    if req.version != "HTTP/1.1" {
        return None;
    }
    if !has_token(&req.headers, "upgrade", "websocket")
        || !has_token(&req.headers, "connection", "upgrade")
    {
        return None;
    }
    if header(&req.headers, "sec-websocket-version").map(|v| v.trim()) != Some("13") {
        return None;
    }
    let key = header(&req.headers, "sec-websocket-key")?.trim();
    let dec = base64::engine::general_purpose::STANDARD.decode(key).ok()?;
    if dec.len() != 16 {
        return None;
    }
    let mut h = Sha1::new();
    h.update(key.as_bytes());
    h.update(WS_GUID.as_bytes());
    let d = h.finalize();
    Some(base64::engine::general_purpose::STANDARD.encode(&d[..]))
}

async fn handle_conn(app: Arc<App>, mut s: TcpStream) {
    let _ = s.set_nodelay(true);
    let mut buf: Vec<u8> = Vec::new();
    loop {
        let req = match timeout(Duration::from_secs(10), read_request(&mut s, &mut buf)).await {
            Ok(Ok(Some(r))) => r,
            Ok(Ok(None)) | Ok(Err(HErr::Io)) | Err(_) => return,
            Ok(Err(HErr::Bad)) => {
                let _ = respond(&mut s, 400, &err_json("bad request"), false).await;
                linger(&mut s).await;
                return;
            }
            Ok(Err(HErr::TooLarge)) => {
                let _ = respond(&mut s, 413, &err_json("body too large"), false).await;
                linger(&mut s).await;
                return;
            }
        };
        let path = req.target.split('?').next().unwrap_or("").to_string();
        let (code, body) = match path.as_str() {
            "/publish" => {
                if req.method == "POST" {
                    publish(&app, &req.body)
                } else {
                    (405, err_json("method not allowed"))
                }
            }
            "/stats" => {
                if req.method == "GET" {
                    (
                        200,
                        format!(
                            "{{\"clients\":{},\"dropped\":{}}}",
                            CLIENTS.load(Ordering::SeqCst).max(0),
                            DROPPED.load(Ordering::SeqCst)
                        ),
                    )
                } else {
                    (405, err_json("method not allowed"))
                }
            }
            "/ws" => {
                if req.method != "GET" {
                    (405, err_json("method not allowed"))
                } else if let Some(accept) = ws_accept(&req) {
                    let resp = format!(
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
                        accept
                    );
                    match timeout(Duration::from_secs(10), s.write_all(resp.as_bytes())).await {
                        Ok(Ok(())) => {}
                        _ => return,
                    }
                    let leftover = std::mem::take(&mut buf);
                    run_ws(app.clone(), s, leftover).await;
                    return;
                } else {
                    (400, err_json("not a websocket upgrade"))
                }
            }
            _ => (404, err_json("not found")),
        };
        if !respond(&mut s, code, &body, req.keep_alive).await {
            return;
        }
        if !req.keep_alive {
            linger(&mut s).await;
            return;
        }
    }
}

// ---------------------------------------------------------------- main

#[tokio::main]
async fn main() {
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.trim().parse().ok())
        .unwrap_or(8080);
    let listener = match TcpListener::bind(("127.0.0.1", port)).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("bind 127.0.0.1:{}: {}", port, e);
            std::process::exit(1);
        }
    };
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let epoch = format!("{:x}-{:x}", nanos, std::process::id());
    let hello = format!("{{\"hello\":\"{}\"}}", epoch);
    let app = Arc::new(App {
        state: Mutex::new(State {
            topics: HashMap::new(),
        }),
        hello: Arc::from(encode_frame(1, hello.as_bytes())),
        shutdown: CancellationToken::new(),
        next_id: AtomicU64::new(1),
        start: Instant::now(),
    });
    let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
    let mut intr = signal(SignalKind::interrupt()).expect("SIGINT handler");
    loop {
        let stop = tokio::select! {
            r = listener.accept() => {
                match r {
                    Ok((s, _)) => {
                        tokio::spawn(handle_conn(app.clone(), s));
                    }
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                }
                false
            }
            _ = term.recv() => true,
            _ = intr.recv() => true,
        };
        if stop {
            break;
        }
    }
    drop(listener);
    app.shutdown.cancel();
    let deadline = Instant::now() + Duration::from_millis(2400);
    while ALIVE.load(Ordering::SeqCst) > 0 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    std::process::exit(0);
}
