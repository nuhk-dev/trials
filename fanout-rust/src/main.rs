mod json;
mod ws;

use json::{json_str, valid_topic, J};
use ws::{base64, build_frame, close_frame, is_timeout, read_frame, sha1, ConnBuf, FrameErr};

use std::collections::{HashMap, HashSet, VecDeque};
use std::env;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static SHUTDOWN: AtomicBool = AtomicBool::new(false);
static NEXT_CLIENT: AtomicU64 = AtomicU64::new(1);

const MAX_DATA_CHARS: usize = 16384;
const MAX_TOPICS: usize = 200;
const QUEUE_MAX_DATA: usize = 1024 * 1024;
const QUEUE_MAX_MSGS: usize = 1000;
const QUEUE_MAX_FRAMES: usize = 8 * 1024 * 1024;
const MAX_BODY: usize = 1024 * 1024;
const MAX_WS_MESSAGE: usize = 4096;

type SharedState = Arc<Mutex<State>>;

// ---------------------------------------------------------------- clients

struct QueueItem {
    frame: Arc<Vec<u8>>,
    data_bytes: usize,
    is_msg: bool,
}

enum Enq {
    Ok,
    Slow,
    Closed,
}

struct ClientQueue {
    items: VecDeque<QueueItem>,
    control: VecDeque<Vec<u8>>,
    queued_msgs: usize,
    queued_data: usize,
    queued_frames: usize,
    closing: bool,
    close_frame: Option<Vec<u8>>,
}

struct Client {
    q: Mutex<ClientQueue>,
    cv: Condvar,
    closed: AtomicBool,
    cleaned: AtomicBool,
    slow_marked: AtomicBool,
}

impl Client {
    fn new() -> Client {
        Client {
            q: Mutex::new(ClientQueue {
                items: VecDeque::new(),
                control: VecDeque::new(),
                queued_msgs: 0,
                queued_data: 0,
                queued_frames: 0,
                closing: false,
                close_frame: None,
            }),
            cv: Condvar::new(),
            closed: AtomicBool::new(false),
            cleaned: AtomicBool::new(false),
            slow_marked: AtomicBool::new(false),
        }
    }

    fn enqueue(&self, frame: Arc<Vec<u8>>, data_bytes: usize, is_msg: bool) -> Enq {
        let mut q = self.q.lock().unwrap();
        if q.closing || self.closed.load(Ordering::SeqCst) {
            return Enq::Closed;
        }
        let flen = frame.len();
        q.items.push_back(QueueItem { frame, data_bytes, is_msg });
        if is_msg {
            q.queued_msgs += 1;
            q.queued_data += data_bytes;
        }
        q.queued_frames += flen;
        let slow = q.queued_data > QUEUE_MAX_DATA
            || q.queued_msgs > QUEUE_MAX_MSGS
            || q.queued_frames > QUEUE_MAX_FRAMES;
        drop(q);
        self.cv.notify_one();
        if slow {
            Enq::Slow
        } else {
            Enq::Ok
        }
    }

    fn send_control(&self, frame: Vec<u8>) {
        let mut q = self.q.lock().unwrap();
        if q.closing || self.closed.load(Ordering::SeqCst) {
            return;
        }
        // Bound control frames so a peer that floods pings cannot grow memory
        // without limit. Normal clients have at most a ping in flight.
        if q.control.len() >= 1024 {
            return;
        }
        q.control.push_back(frame);
        drop(q);
        self.cv.notify_one();
    }

    fn clear_locked(q: &mut ClientQueue) {
        q.items.clear();
        q.control.clear();
        q.queued_msgs = 0;
        q.queued_data = 0;
        q.queued_frames = 0;
    }

    fn initiate_close(&self, code: u16, reason: &str) {
        let mut q = self.q.lock().unwrap();
        if q.closing || self.closed.load(Ordering::SeqCst) {
            return;
        }
        q.closing = true;
        q.close_frame = Some(close_frame(code, reason));
        Client::clear_locked(&mut *q);
        drop(q);
        self.cv.notify_one();
    }

    fn initiate_close_raw(&self, payload: Vec<u8>) {
        let mut q = self.q.lock().unwrap();
        if q.closing || self.closed.load(Ordering::SeqCst) {
            return;
        }
        q.closing = true;
        q.close_frame = Some(build_frame(0x8, &payload));
        Client::clear_locked(&mut *q);
        drop(q);
        self.cv.notify_one();
    }

    fn initiate_stop(&self) {
        let mut q = self.q.lock().unwrap();
        if q.closing {
            return;
        }
        q.closing = true;
        q.close_frame = None;
        Client::clear_locked(&mut *q);
        drop(q);
        self.cv.notify_one();
    }

    fn is_closing(&self) -> bool {
        self.q.lock().unwrap().closing
    }
}

// ---------------------------------------------------------------- state

struct Topic {
    seq: u64,
    subs: HashSet<u64>,
}

struct ClientReg {
    client: Arc<Client>,
    topics: HashSet<String>,
}

#[derive(Default)]
struct State {
    clients: HashMap<u64, ClientReg>,
    topics: HashMap<String, Topic>,
    dropped: u64,
}

enum SubOutcome {
    Ok,
    TooMany,
    Closed,
}

impl State {
    fn mark_slow(&mut self, cid: u64) {
        let (client, topics) = match self.clients.get(&cid) {
            Some(r) => (
                r.client.clone(),
                r.topics.iter().cloned().collect::<Vec<String>>(),
            ),
            None => return,
        };
        if !client.slow_marked.swap(true, Ordering::SeqCst) {
            self.dropped += 1;
        }
        for t in &topics {
            if let Some(tp) = self.topics.get_mut(t) {
                tp.subs.remove(&cid);
            }
        }
        if let Some(r) = self.clients.get_mut(&cid) {
            r.topics.clear();
        }
        client.initiate_close(1013, "slow");
    }

    fn subscribe(&mut self, cid: u64, topic: &str) -> SubOutcome {
        let exists = match self.clients.get(&cid) {
            Some(r) => r.topics.contains(topic),
            None => return SubOutcome::Closed,
        };
        if !exists {
            let count = self.clients.get(&cid).map(|r| r.topics.len()).unwrap_or(0);
            if count >= MAX_TOPICS {
                return SubOutcome::TooMany;
            }
        }
        let last = {
            let t = self
                .topics
                .entry(topic.to_string())
                .or_insert_with(|| Topic { seq: 0, subs: HashSet::new() });
            t.seq
        };
        if let Some(t) = self.topics.get_mut(topic) {
            t.subs.insert(cid);
        }
        let client = {
            let r = self.clients.get_mut(&cid).unwrap();
            r.topics.insert(topic.to_string());
            r.client.clone()
        };
        let text = format!("{{\"sub\":{},\"last\":{}}}", json_str(topic), last);
        let frame = Arc::new(build_frame(0x1, text.as_bytes()));
        match client.enqueue(frame, 0, false) {
            Enq::Slow => {
                self.mark_slow(cid);
                SubOutcome::Ok
            }
            Enq::Closed => SubOutcome::Closed,
            Enq::Ok => SubOutcome::Ok,
        }
    }

    fn unsubscribe(&mut self, cid: u64, topic: &str) -> bool {
        if !self.clients.contains_key(&cid) {
            return false;
        }
        if let Some(t) = self.topics.get_mut(topic) {
            t.subs.remove(&cid);
        }
        let client = {
            let r = self.clients.get_mut(&cid).unwrap();
            r.topics.remove(topic);
            r.client.clone()
        };
        let text = format!("{{\"unsub\":{}}}", json_str(topic));
        let frame = Arc::new(build_frame(0x1, text.as_bytes()));
        if let Enq::Slow = client.enqueue(frame, 0, false) {
            self.mark_slow(cid);
        }
        true
    }
}

fn publish(state: &SharedState, topic: &str, data: &str) -> u64 {
    let mut st = state.lock().unwrap();
    let seq = {
        let t = st
            .topics
            .entry(topic.to_string())
            .or_insert_with(|| Topic { seq: 0, subs: HashSet::new() });
        t.seq += 1;
        t.seq
    };
    let text = format!(
        "{{\"topic\":{},\"n\":{},\"data\":{}}}",
        json_str(topic),
        seq,
        json_str(data)
    );
    let frame = Arc::new(build_frame(0x1, text.as_bytes()));
    let data_bytes = data.len();
    let ids: Vec<u64> = match st.topics.get(topic) {
        Some(t) => t.subs.iter().copied().collect(),
        None => Vec::new(),
    };
    let mut slow: Vec<u64> = Vec::new();
    for id in ids {
        if let Some(reg) = st.clients.get(&id) {
            if let Enq::Slow = reg.client.enqueue(frame.clone(), data_bytes, true) {
                slow.push(id);
            }
        }
    }
    for id in slow {
        st.mark_slow(id);
    }
    seq
}

fn cleanup(state: &SharedState, client: &Arc<Client>, id: u64) {
    if client.cleaned.swap(true, Ordering::SeqCst) {
        return;
    }
    let mut st = state.lock().unwrap();
    if let Some(reg) = st.clients.remove(&id) {
        for t in &reg.topics {
            if let Some(tp) = st.topics.get_mut(t) {
                tp.subs.remove(&id);
            }
        }
    }
}

// ---------------------------------------------------------------- writer

fn write_bounded(stream: &mut TcpStream, buf: &[u8], deadline: Instant) -> bool {
    let mut off = 0;
    while off < buf.len() {
        if Instant::now() >= deadline {
            return false;
        }
        match stream.write(&buf[off..]) {
            Ok(0) => return false,
            Ok(n) => off += n,
            Err(e) if is_timeout(&e) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
    true
}

/// Read and discard whatever the peer already sent, for a short bounded time.
/// Used just before closing so unread input cannot turn close() into an RST
/// that discards a close frame or error response we just wrote.
fn drain_quietly(stream: &mut TcpStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(20)));
    let deadline = Instant::now() + Duration::from_millis(120);
    let mut tmp = [0u8; 4096];
    while Instant::now() < deadline {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) if is_timeout(&e) => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
}

fn writer_loop(mut stream: TcpStream, client: Arc<Client>, state: SharedState, id: u64) {
    let _ = stream.set_write_timeout(Some(Duration::from_millis(100)));
    let mut current: Option<(Arc<Vec<u8>>, usize)> = None;
    let mut last_ping = Instant::now();

    loop {
        if client.closed.load(Ordering::SeqCst) {
            break;
        }

        let mut closing = false;
        let mut cframe: Option<Vec<u8>> = None;
        {
            let mut q = client.q.lock().unwrap();
            if q.closing {
                closing = true;
                cframe = q.close_frame.take();
                Client::clear_locked(&mut *q);
            }
        }
        if closing {
            // A close frame can only follow a complete frame. Try briefly to
            // finish a partly written one; otherwise break the connection.
            let mut mid_frame = current
                .as_ref()
                .map_or(false, |(_, off)| *off > 0);
            if mid_frame {
                if let Some((frame, off)) = current.as_mut() {
                    let deadline = Instant::now() + Duration::from_millis(300);
                    while *off < frame.len() && Instant::now() < deadline {
                        match stream.write(&frame.as_slice()[*off..]) {
                            Ok(0) => break,
                            Ok(n) => *off += n,
                            Err(e) if is_timeout(&e) => {}
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                            Err(_) => break,
                        }
                    }
                    if *off >= frame.len() {
                        mid_frame = false;
                    }
                }
            }
            current = None;
            if !mid_frame {
                if let Some(f) = cframe {
                    let _ = write_bounded(
                        &mut stream,
                        &f,
                        Instant::now() + Duration::from_millis(700),
                    );
                }
            }
            break;
        }

        if current.is_some() {
            let mut complete = false;
            let mut ioerr = false;
            if let Some((frame, off)) = current.as_mut() {
                match stream.write(&frame.as_slice()[*off..]) {
                    Ok(0) => ioerr = true,
                    Ok(n) => {
                        *off += n;
                        if *off >= frame.len() {
                            complete = true;
                        }
                    }
                    Err(e) if is_timeout(&e) => {}
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => ioerr = true,
                }
            }
            if ioerr {
                break;
            }
            if complete {
                current = None;
            }
            continue;
        }

        let ctrl = {
            let mut q = client.q.lock().unwrap();
            q.control.pop_front()
        };
        if let Some(f) = ctrl {
            if !write_bounded(&mut stream, &f, Instant::now() + Duration::from_millis(500)) {
                break;
            }
            continue;
        }

        if last_ping.elapsed() >= Duration::from_millis(2000) {
            let f = build_frame(0x9, b"");
            if !write_bounded(&mut stream, &f, Instant::now() + Duration::from_millis(500)) {
                break;
            }
            last_ping = Instant::now();
            continue;
        }

        let item = {
            let mut q = client.q.lock().unwrap();
            if let Some(it) = q.items.pop_front() {
                if it.is_msg {
                    q.queued_msgs = q.queued_msgs.saturating_sub(1);
                    q.queued_data = q.queued_data.saturating_sub(it.data_bytes);
                }
                q.queued_frames = q.queued_frames.saturating_sub(it.frame.len());
                Some(it)
            } else {
                None
            }
        };
        if let Some(it) = item {
            current = Some((it.frame, 0));
            continue;
        }

        {
            // Re-check under the lock so a wakeup between the pop above and
            // this wait cannot be lost (it would otherwise add up to 100ms).
            let q = client.q.lock().unwrap();
            if q.items.is_empty() && q.control.is_empty() && !q.closing {
                let _ = client
                    .cv
                    .wait_timeout(q, Duration::from_millis(100))
                    .unwrap();
            }
        }
    }

    // Half-close so any just-written close frame is delivered, then briefly
    // drain what the peer already sent. Closing with unread data can make the
    // OS send an RST, which may discard the close frame before the client sees
    // it.
    let _ = stream.shutdown(Shutdown::Write);
    drain_quietly(&mut stream);
    let _ = stream.shutdown(Shutdown::Both);
    client.closed.store(true, Ordering::SeqCst);
    cleanup(&state, &client, id);
}

// ---------------------------------------------------------------- websocket

fn handle_text(state: &SharedState, id: u64, client: &Arc<Client>, payload: &[u8]) {
    let text = match std::str::from_utf8(payload) {
        Ok(s) => s,
        Err(_) => {
            client.initiate_close(1007, "utf8");
            return;
        }
    };
    let j = match json::parse(text) {
        Ok(v) => v,
        Err(_) => {
            client.initiate_close(1008, "json");
            return;
        }
    };
    let obj = match j {
        J::Obj(o) => o,
        _ => {
            client.initiate_close(1008, "json");
            return;
        }
    };
    if obj.len() != 1 {
        client.initiate_close(1008, "json");
        return;
    }
    let (key, val) = &obj[0];
    let topic = match val {
        J::Str(s) => s.as_str(),
        _ => {
            client.initiate_close(1008, "json");
            return;
        }
    };
    if !valid_topic(topic) {
        client.initiate_close(1008, "topic");
        return;
    }
    match key.as_str() {
        "sub" => {
            let mut st = state.lock().unwrap();
            match st.subscribe(id, topic) {
                SubOutcome::TooMany => {
                    drop(st);
                    client.initiate_close(1008, "too many topics");
                }
                _ => {}
            }
        }
        "unsub" => {
            let mut st = state.lock().unwrap();
            st.unsubscribe(id, topic);
        }
        _ => client.initiate_close(1008, "json"),
    }
}

fn ws_session(
    mut stream: TcpStream,
    mut buf: ConnBuf,
    state: SharedState,
    hello: &str,
    id: u64,
    client: Arc<Client>,
) {
    let hello_text = format!("{{\"hello\":{}}}", json_str(hello));
    let _ = client.enqueue(Arc::new(build_frame(0x1, hello_text.as_bytes())), 0, false);

    let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
    let wstream = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => {
            client.initiate_stop();
            cleanup(&state, &client, id);
            return;
        }
    };
    let cw = client.clone();
    let sw = state.clone();
    let spawned = thread::Builder::new()
        .stack_size(128 * 1024)
        .spawn(move || writer_loop(wstream, cw, sw, id));
    if spawned.is_err() {
        client.initiate_stop();
        cleanup(&state, &client, id);
        return;
    }

    let mut last_recv = Instant::now();
    let mut frag: Option<Vec<u8>> = None;

    loop {
        if client.closed.load(Ordering::SeqCst) {
            break;
        }
        if client.is_closing() {
            break;
        }
        if last_recv.elapsed() > Duration::from_secs(10) {
            client.initiate_close(1001, "timeout");
            break;
        }

        let frag_active = frag.is_some();
        let max_len = match &frag {
            Some(v) => MAX_WS_MESSAGE.saturating_sub(v.len()),
            None => MAX_WS_MESSAGE,
        };
        match read_frame(&mut stream, &mut buf, &mut last_recv, frag_active, max_len) {
            Ok(None) => continue,
            Ok(Some(f)) => match f.opcode {
                8 => {
                    if f.payload.len() == 1 {
                        client.initiate_close(1002, "bad close");
                    } else {
                        client.initiate_close_raw(f.payload);
                    }
                    break;
                }
                9 => {
                    client.send_control(build_frame(0xA, &f.payload));
                }
                10 => {}
                1 => {
                    if f.fin {
                        handle_text(&state, id, &client, &f.payload);
                    } else {
                        frag = Some(f.payload);
                    }
                }
                0 => {
                    if let Some(mut data) = frag.take() {
                        data.extend_from_slice(&f.payload);
                        if f.fin {
                            handle_text(&state, id, &client, &data);
                        } else {
                            frag = Some(data);
                        }
                    } else {
                        client.initiate_close(1002, "bad continuation");
                        break;
                    }
                }
                _ => {
                    client.initiate_close(1002, "bad opcode");
                    break;
                }
            },
            Err(FrameErr::Protocol(code)) => {
                let reason = match code {
                    1002 => "protocol",
                    1003 => "binary",
                    1007 => "utf8",
                    1009 => "too big",
                    _ => "error",
                };
                client.initiate_close(code, reason);
                break;
            }
            Err(FrameErr::Eof) | Err(FrameErr::Io) => {
                client.initiate_stop();
                break;
            }
        }
    }
    // The writer owns cleanup: it runs only after any close frame has been
    // written and the socket is shut down.
}

// ---------------------------------------------------------------- http

struct Request {
    method: String,
    target: String,
    http11: bool,
    headers: HashMap<String, String>,
    body: Vec<u8>,
    too_large: bool,
}

enum ReqError {
    Malformed,
}

fn find_hdr_end(b: &[u8]) -> Option<usize> {
    if b.len() < 4 {
        return None;
    }
    let mut i = 0;
    while i + 3 < b.len() {
        if b[i] == b'\r' && b[i + 1] == b'\n' && b[i + 2] == b'\r' && b[i + 3] == b'\n' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn parse_head(
    text: &str,
) -> Result<(String, String, bool, HashMap<String, String>), ReqError> {
    let mut lines = text.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split(' ').filter(|s| !s.is_empty());
    let method = parts.next().ok_or(ReqError::Malformed)?.to_string();
    let target = parts.next().ok_or(ReqError::Malformed)?.to_string();
    let version = parts.next().ok_or(ReqError::Malformed)?.to_string();
    if parts.next().is_some() {
        return Err(ReqError::Malformed);
    }
    if !version.starts_with("HTTP/1.") {
        return Err(ReqError::Malformed);
    }
    let http11 = version == "HTTP/1.1";
    let mut headers: HashMap<String, String> = HashMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let idx = line.find(':').ok_or(ReqError::Malformed)?;
        let name = line[..idx].trim().to_ascii_lowercase();
        let value = line[idx + 1..].trim().to_string();
        if name.is_empty() {
            return Err(ReqError::Malformed);
        }
        if let Some(v) = headers.get_mut(&name) {
            v.push_str(", ");
            v.push_str(&value);
        } else {
            headers.insert(name, value);
        }
    }
    Ok((method, target, http11, headers))
}

fn read_request(
    stream: &mut TcpStream,
    buf: &mut ConnBuf,
) -> Result<Option<Request>, ReqError> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut last = Instant::now();

    let (method, target, http11, headers) = loop {
        if let Some(rel) = find_hdr_end(&buf.data[buf.pos..]) {
            let hlen = rel + 4;
            let raw = buf.data[buf.pos..buf.pos + hlen].to_vec();
            buf.consume(hlen);
            let text = std::str::from_utf8(&raw).map_err(|_| ReqError::Malformed)?;
            break parse_head(text)?;
        }
        if Instant::now() >= deadline {
            return Ok(None);
        }
        if buf.avail() > 65536 {
            return Err(ReqError::Malformed);
        }
        match buf.fill(stream, &mut last) {
            Ok(0) => return Ok(None),
            Ok(_) => {}
            Err(e) if is_timeout(&e) => {}
            Err(_) => return Ok(None),
        }
    };

    if headers
        .get("transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false)
    {
        return Err(ReqError::Malformed);
    }

    let cl = match headers.get("content-length") {
        Some(v) => match v.trim().parse::<usize>() {
            Ok(n) => n,
            Err(_) => return Err(ReqError::Malformed),
        },
        None => 0,
    };

    let mut too_large = false;
    let mut body = Vec::new();
    if cl > MAX_BODY {
        too_large = true;
    } else if cl > 0 {
        if headers
            .get("expect")
            .map(|v| v.to_ascii_lowercase().contains("100-continue"))
            .unwrap_or(false)
        {
            let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
        }
        loop {
            if buf.avail() >= cl {
                break;
            }
            if Instant::now() >= deadline {
                return Ok(None);
            }
            match buf.fill(stream, &mut last) {
                Ok(0) => return Ok(None),
                Ok(_) => {}
                Err(e) if is_timeout(&e) => {}
                Err(_) => return Ok(None),
            }
        }
        body = buf.data[buf.pos..buf.pos + cl].to_vec();
        buf.consume(cl);
    }

    Ok(Some(Request {
        method,
        target,
        http11,
        headers,
        body,
        too_large,
    }))
}

fn reason(status: u16) -> &'static str {
    match status {
        101 => "Switching Protocols",
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        _ => "Error",
    }
}

fn respond(stream: &mut TcpStream, status: u16, body: &str, close: bool) -> io::Result<()> {
    let hdr = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n",
        status,
        reason(status),
        body.len(),
        if close { "close" } else { "keep-alive" }
    );
    stream.write_all(hdr.as_bytes())?;
    stream.write_all(body.as_bytes())?;
    stream.flush()
}

fn header_token(value: &str, token: &str) -> bool {
    value
        .split(',')
        .any(|p| p.trim().eq_ignore_ascii_case(token))
}

fn valid_upgrade(req: &Request) -> bool {
    let up = req.headers.get("upgrade").map(|s| s.as_str()).unwrap_or("");
    let conn = req
        .headers
        .get("connection")
        .map(|s| s.as_str())
        .unwrap_or("");
    let key = req
        .headers
        .get("sec-websocket-key")
        .map(|s| s.trim())
        .unwrap_or("");
    let ver = req
        .headers
        .get("sec-websocket-version")
        .map(|s| s.trim())
        .unwrap_or("");
    req.http11
        && up.split(',').any(|p| p.trim().eq_ignore_ascii_case("websocket"))
        && header_token(conn, "upgrade")
        && !key.is_empty()
        && ver == "13"
}

enum PubResult {
    Ok(String, String),
    Bad,
    TooLong,
}

fn parse_publish(body: &str) -> PubResult {
    let j = match json::parse(body) {
        Ok(v) => v,
        Err(_) => return PubResult::Bad,
    };
    let obj = match j {
        J::Obj(o) => o,
        _ => return PubResult::Bad,
    };
    let mut topic: Option<String> = None;
    let mut data: Option<String> = None;
    for (k, v) in obj {
        match k.as_str() {
            "topic" => {
                if let J::Str(s) = v {
                    topic = Some(s);
                } else {
                    return PubResult::Bad;
                }
            }
            "data" => {
                if let J::Str(s) = v {
                    data = Some(s);
                } else {
                    return PubResult::Bad;
                }
            }
            _ => {}
        }
    }
    let (t, d) = match (topic, data) {
        (Some(t), Some(d)) => (t, d),
        _ => return PubResult::Bad,
    };
    if !valid_topic(&t) {
        return PubResult::Bad;
    }
    if d.chars().count() > MAX_DATA_CHARS {
        return PubResult::TooLong;
    }
    PubResult::Ok(t, d)
}

fn handle_conn(mut stream: TcpStream, state: SharedState, hello: Arc<String>) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let mut buf = ConnBuf::new();

    loop {
        let req = match read_request(&mut stream, &mut buf) {
            Ok(Some(r)) => r,
            Ok(None) => return,
            Err(ReqError::Malformed) => {
                let _ = respond(&mut stream, 400, "{\"error\":\"bad request\"}", true);
                return;
            }
        };

        let path = req.target.split('?').next().unwrap_or("").to_string();
        let conn_val = req
            .headers
            .get("connection")
            .cloned()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let mut close = conn_val.split(',').any(|t| t.trim() == "close");
        if !req.http11 && !conn_val.contains("keep-alive") {
            close = true;
        }
        if req.too_large {
            close = true;
        }

        if path == "/ws" {
            if req.method != "GET" {
                let _ = respond(&mut stream, 405, "{\"error\":\"method\"}", close);
                if close {
                    return;
                }
                continue;
            }
            if req.too_large {
                // We did not consume the body, so the connection cannot be
                // switched to WebSocket framing.
                let _ = respond(&mut stream, 400, "{\"error\":\"bad request\"}", true);
                return;
            }
            if !valid_upgrade(&req) {
                let _ = respond(&mut stream, 400, "{\"error\":\"upgrade\"}", close);
                if close {
                    return;
                }
                continue;
            }
            let key = req
                .headers
                .get("sec-websocket-key")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let mut concat = key;
            concat.push_str("258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
            let accept = base64(&sha1(concat.as_bytes()));
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
                accept
            );
            if stream.write_all(resp.as_bytes()).is_err() {
                return;
            }

            let id = NEXT_CLIENT.fetch_add(1, Ordering::SeqCst);
            let client = Arc::new(Client::new());
            {
                let mut st = state.lock().unwrap();
                st.clients.insert(
                    id,
                    ClientReg {
                        client: client.clone(),
                        topics: HashSet::new(),
                    },
                );
            }
            ws_session(stream, buf, state, hello.as_str(), id, client);
            return;
        }

        if path == "/publish" {
            if req.method != "POST" {
                let _ = respond(&mut stream, 405, "{\"error\":\"method\"}", close);
                if close {
                    return;
                }
                continue;
            }
            if req.too_large {
                let _ = respond(&mut stream, 413, "{\"error\":\"too large\"}", true);
                let _ = stream.shutdown(Shutdown::Write);
                drain_quietly(&mut stream);
                return;
            }
            let body = match std::str::from_utf8(&req.body) {
                Ok(s) => s,
                Err(_) => {
                    let _ = respond(&mut stream, 400, "{\"error\":\"json\"}", close);
                    if close {
                        return;
                    }
                    continue;
                }
            };
            match parse_publish(body) {
                PubResult::Ok(topic, data) => {
                    let n = publish(&state, &topic, &data);
                    let _ = respond(&mut stream, 200, &format!("{{\"n\":{}}}", n), close);
                }
                PubResult::Bad => {
                    let _ = respond(&mut stream, 400, "{\"error\":\"json\"}", close);
                }
                PubResult::TooLong => {
                    let _ = respond(&mut stream, 413, "{\"error\":\"too large\"}", close);
                }
            }
            if close {
                return;
            }
            continue;
        }

        if path == "/stats" {
            if req.method != "GET" {
                let _ = respond(&mut stream, 405, "{\"error\":\"method\"}", close);
                if close {
                    return;
                }
                continue;
            }
            let (clients, dropped) = {
                let st = state.lock().unwrap();
                (st.clients.len() as u64, st.dropped)
            };
            let _ = respond(
                &mut stream,
                200,
                &format!("{{\"clients\":{},\"dropped\":{}}}", clients, dropped),
                close,
            );
            if close {
                return;
            }
            continue;
        }

        let _ = respond(&mut stream, 404, "{\"error\":\"not found\"}", close);
        if close {
            return;
        }
    }
}

// ---------------------------------------------------------------- process

fn make_hello() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id() as u128;
    let counter = NEXT_CLIENT.fetch_add(1, Ordering::SeqCst) as u128;
    format!("{:x}{:x}{:x}", nanos, pid, counter)
}

extern "C" {
    fn signal(signum: i32, handler: extern "C" fn(i32)) -> usize;
}

extern "C" fn on_term(_: i32) {
    SHUTDOWN.store(true, Ordering::SeqCst);
}

fn install_shutdown(state: SharedState) {
    unsafe {
        signal(15, on_term);
        signal(2, on_term);
    }
    thread::spawn(move || {
        while !SHUTDOWN.load(Ordering::SeqCst) {
            thread::sleep(Duration::from_millis(50));
        }
        let clients: Vec<Arc<Client>> = {
            let st = state.lock().unwrap();
            st.clients.values().map(|r| r.client.clone()).collect()
        };
        for c in clients {
            c.initiate_close(1001, "shutdown");
        }
        let start = Instant::now();
        loop {
            let n = {
                let st = state.lock().unwrap();
                st.clients.len()
            };
            if n == 0 || start.elapsed() >= Duration::from_millis(2400) {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        std::process::exit(0);
    });
}

fn main() {
    let port = env::var("PORT")
        .ok()
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(8080);
    let listener = match TcpListener::bind(("127.0.0.1", port)) {
        Ok(l) => l,
        Err(_) => std::process::exit(1),
    };
    let state: SharedState = Arc::new(Mutex::new(State::default()));
    let hello = Arc::new(make_hello());
    install_shutdown(state.clone());

    for conn in listener.incoming() {
        if SHUTDOWN.load(Ordering::SeqCst) {
            // The shutdown monitor owns the close-with-1001 sequence and will
            // call exit(0); do not race it by returning from main.
            loop {
                thread::sleep(Duration::from_millis(100));
            }
        }
        match conn {
            Ok(stream) => {
                let st = state.clone();
                let h = hello.clone();
                let _ = thread::Builder::new()
                    .stack_size(128 * 1024)
                    .spawn(move || handle_conn(stream, st, h));
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(10));
            }
        }
    }
}
