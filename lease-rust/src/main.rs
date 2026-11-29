use std::collections::HashMap;
use std::env;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_BODY: u64 = 64 * 1024;
const MAX_NAME_CHARS: usize = 200;
const MAX_TTL_MS: u64 = 86_400_000;
const CRLF: &[u8] = b"\r\n";
const LF: &[u8] = b"\n";

// ---------------------------------------------------------------------------
// Persistent state
// ---------------------------------------------------------------------------

#[derive(Default)]
struct CameraState {
    /// Highest token ever issued for this camera. Never decreases.
    max_token: u64,
    /// Current holder, if the camera has ever been acquired.
    holder: Option<String>,
    /// Token of the current lease.
    token: u64,
    /// Absolute expiry in milliseconds since the Unix epoch.
    expiry_ms: u64,
}

fn lease_held(c: &CameraState, now: u64) -> bool {
    c.holder.is_some() && c.expiry_ms > now
}

fn now_ms() -> u64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_millis() as u64,
        Err(_) => 0,
    }
}

// FNV-1a 64 bit, used only to detect torn or corrupt log records.
fn fnv1a(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn append_record(log: &mut String, json: &str) {
    let h = fnv1a(json.as_bytes());
    log.push_str(&format!("{:016x} {}\n", h, json));
}

// Replay the append-only log. A record is only accepted when its checksum
// matches. The first invalid record (normally a torn tail left by kill -9)
// truncates the file so later appends start from a clean boundary.
fn load_state(file: &mut File) -> HashMap<String, CameraState> {
    let mut state: HashMap<String, CameraState> = HashMap::new();
    if file.seek(SeekFrom::Start(0)).is_err() {
        eprintln!("cannot seek log");
        std::process::exit(2);
    }
    let mut bytes = Vec::new();
    if file.read_to_end(&mut bytes).is_err() {
        eprintln!("cannot read log");
        std::process::exit(2);
    }

    let mut last_good: usize = 0;
    let mut pos: usize = 0;
    while pos < bytes.len() {
        match bytes[pos..].iter().position(|&b| b == b'\n') {
            Some(rel) => {
                let end = pos + rel;
                if apply_record(&bytes[pos..end], &mut state) {
                    last_good = end + 1;
                    pos = end + 1;
                } else {
                    break;
                }
            }
            None => break,
        }
    }

    if last_good < bytes.len() {
        if file.set_len(last_good as u64).is_err() {
            eprintln!("cannot truncate torn log tail");
            std::process::exit(2);
        }
        let _ = file.sync_all();
    }
    state
}

fn apply_record(line: &[u8], state: &mut HashMap<String, CameraState>) -> bool {
    if line.len() < 18 {
        return false;
    }
    if line[16] != b' ' {
        return false;
    }
    let hash_str = match std::str::from_utf8(&line[..16]) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let expect = match u64::from_str_radix(hash_str, 16) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let json_bytes = &line[17..];
    if fnv1a(json_bytes) != expect {
        return false;
    }
    let json_str = match std::str::from_utf8(json_bytes) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let value = match json_parse(json_str) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let obj = match value {
        Json::Obj(o) => o,
        _ => return false,
    };
    apply_record_obj(&obj, state)
}

fn apply_record_obj(obj: &[(String, Json)], state: &mut HashMap<String, CameraState>) -> bool {
    let op = match json_get_str(obj, "op") {
        Some(s) => s,
        None => return false,
    };
    match op {
        "acquire" => {
            let camera = match json_get_str(obj, "camera") {
                Some(s) => s,
                None => return false,
            };
            let holder = match json_get_str(obj, "holder") {
                Some(s) => s,
                None => return false,
            };
            let token = match json_get_u64(obj, "token") {
                Some(v) => v,
                None => return false,
            };
            let expiry = match json_get_u64(obj, "expiry") {
                Some(v) => v,
                None => return false,
            };
            let e = state
                .entry(camera.to_string())
                .or_insert_with(CameraState::default);
            if token > e.max_token {
                e.max_token = token;
            }
            e.holder = Some(holder.to_string());
            e.token = token;
            e.expiry_ms = expiry;
            true
        }
        "renew" => {
            let camera = match json_get_str(obj, "camera") {
                Some(s) => s,
                None => return false,
            };
            let holder = match json_get_str(obj, "holder") {
                Some(s) => s,
                None => return false,
            };
            let token = match json_get_u64(obj, "token") {
                Some(v) => v,
                None => return false,
            };
            let expiry = match json_get_u64(obj, "expiry") {
                Some(v) => v,
                None => return false,
            };
            if let Some(e) = state.get_mut(camera) {
                if token > e.max_token {
                    e.max_token = token;
                }
                if e.token == token && e.holder.as_deref() == Some(holder) {
                    e.expiry_ms = expiry;
                }
            }
            true
        }
        "release" => {
            let camera = match json_get_str(obj, "camera") {
                Some(s) => s,
                None => return false,
            };
            let holder = match json_get_str(obj, "holder") {
                Some(s) => s,
                None => return false,
            };
            let token = match json_get_u64(obj, "token") {
                Some(v) => v,
                None => return false,
            };
            if let Some(e) = state.get_mut(camera) {
                if token > e.max_token {
                    e.max_token = token;
                }
                if e.token == token && e.holder.as_deref() == Some(holder) {
                    e.holder = None;
                    e.token = 0;
                    e.expiry_ms = 0;
                }
            }
            true
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Writer thread: every mutation is decided and logged by one thread, so
// concurrent acquires are linearised and exactly one can win.
// ---------------------------------------------------------------------------

struct Resp {
    status: u16,
    body: String,
}

enum Cmd {
    Acquire {
        camera: String,
        holder: String,
        ttl_ms: u64,
        reply: Sender<Resp>,
    },
    Renew {
        camera: String,
        holder: String,
        token: u64,
        ttl_ms: u64,
        reply: Sender<Resp>,
    },
    Release {
        camera: String,
        holder: String,
        token: u64,
        reply: Sender<Resp>,
    },
    Lease {
        camera: String,
        reply: Sender<Resp>,
    },
    Write {
        camera: String,
        token: u64,
        reply: Sender<Resp>,
    },
}

fn writer_loop(rx: Receiver<Cmd>, mut file: File) {
    let mut state = load_state(&mut file);
    loop {
        let first = match rx.recv() {
            Ok(c) => c,
            Err(_) => break,
        };
        let mut batch = vec![first];
        loop {
            match rx.try_recv() {
                Ok(c) => batch.push(c),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => break,
            }
        }

        let mut log = String::new();
        let mut replies: Vec<(Sender<Resp>, Resp)> = Vec::with_capacity(batch.len());
        for cmd in batch {
            replies.push(process(cmd, &mut state, &mut log));
        }

        // Do not acknowledge anything until the whole batch is on stable
        // storage. Only then are the HTTP responses released.
        if !log.is_empty() {
            if file.write_all(log.as_bytes()).is_err() {
                std::process::exit(1);
            }
            // fdatasync is sufficient for appended data and its file size;
            // fall back to a full fsync on platforms that reject it.
            if file.sync_data().is_err() && file.sync_all().is_err() {
                std::process::exit(1);
            }
        }
        for (tx, resp) in replies {
            let _ = tx.send(resp);
        }
    }
}

fn process(cmd: Cmd, state: &mut HashMap<String, CameraState>, log: &mut String) -> (Sender<Resp>, Resp) {
    match cmd {
        Cmd::Acquire {
            camera,
            holder,
            ttl_ms,
            reply,
        } => {
            let now = now_ms();
            let held_now = match state.get(&camera) {
                Some(c) => lease_held(c, now),
                None => false,
            };
            if held_now {
                let current = state
                    .get(&camera)
                    .and_then(|c| c.holder.clone())
                    .unwrap_or_default();
                let body = format!("{{\"holder\":{}}}", json_quote(&current));
                (reply, Resp { status: 409, body })
            } else {
                let new_token;
                let expiry;
                {
                    let e = state
                        .entry(camera.clone())
                        .or_insert_with(CameraState::default);
                    new_token = e.max_token.saturating_add(1);
                    expiry = now.saturating_add(ttl_ms);
                    e.max_token = new_token;
                    e.holder = Some(holder.clone());
                    e.token = new_token;
                    e.expiry_ms = expiry;
                }
                let record = format!(
                    "{{\"op\":\"acquire\",\"camera\":{},\"holder\":{},\"token\":{},\"expiry\":{}}}",
                    json_quote(&camera),
                    json_quote(&holder),
                    new_token,
                    expiry
                );
                append_record(log, &record);
                let body = format!("{{\"token\":{}}}", new_token);
                (reply, Resp { status: 200, body })
            }
        }
        Cmd::Renew {
            camera,
            holder,
            token,
            ttl_ms,
            reply,
        } => {
            let now = now_ms();
            let mut ok = false;
            if let Some(e) = state.get_mut(&camera) {
                if e.token == token
                    && e.holder.as_deref() == Some(holder.as_str())
                    && e.expiry_ms > now
                {
                    let expiry = now.saturating_add(ttl_ms);
                    e.expiry_ms = expiry;
                    let record = format!(
                        "{{\"op\":\"renew\",\"camera\":{},\"holder\":{},\"token\":{},\"expiry\":{}}}",
                        json_quote(&camera),
                        json_quote(&holder),
                        token,
                        expiry
                    );
                    append_record(log, &record);
                    ok = true;
                }
            }
            let status = if ok { 200 } else { 409 };
            (reply, Resp { status, body: "{}".to_string() })
        }
        Cmd::Release {
            camera,
            holder,
            token,
            reply,
        } => {
            let now = now_ms();
            let mut ok = false;
            if let Some(e) = state.get_mut(&camera) {
                if e.token == token
                    && e.holder.as_deref() == Some(holder.as_str())
                    && e.expiry_ms > now
                {
                    e.holder = None;
                    e.token = 0;
                    e.expiry_ms = 0;
                    let record = format!(
                        "{{\"op\":\"release\",\"camera\":{},\"holder\":{},\"token\":{}}}",
                        json_quote(&camera),
                        json_quote(&holder),
                        token
                    );
                    append_record(log, &record);
                    ok = true;
                }
            }
            let status = if ok { 200 } else { 409 };
            (reply, Resp { status, body: "{}".to_string() })
        }
        Cmd::Lease { camera, reply } => {
            let now = now_ms();
            let resp = match state.get(&camera) {
                Some(c) if lease_held(c, now) => {
                    let holder = c.holder.as_deref().unwrap_or("");
                    Resp {
                        status: 200,
                        body: format!(
                            "{{\"holder\":{},\"token\":{}}}",
                            json_quote(holder),
                            c.token
                        ),
                    }
                }
                _ => Resp {
                    status: 404,
                    body: "{}".to_string(),
                },
            };
            (reply, resp)
        }
        Cmd::Write {
            camera,
            token,
            reply,
        } => {
            let ok = match state.get(&camera) {
                Some(c) => c.max_token == token && c.max_token >= 1,
                None => false,
            };
            let status = if ok { 200 } else { 409 };
            (reply, Resp { status, body: "{}".to_string() })
        }
    }
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

enum BodyError {
    TooLarge,
    Bad,
}

fn handle_conn(mut stream: TcpStream, tx: Sender<Cmd>) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

    let read_stream = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut reader = BufReader::new(read_stream);

    let mut header_bytes: Vec<u8> = Vec::new();
    loop {
        let mut line = Vec::new();
        match reader.read_until(b'\n', &mut line) {
            Ok(0) => return,
            Ok(_) => {}
            Err(_) => return,
        }
        if header_bytes.len() + line.len() > 16384 {
            send_response(&mut stream, 400, "{}");
            return;
        }
        let done = line.as_slice() == CRLF || line.as_slice() == LF;
        header_bytes.extend_from_slice(&line);
        if done {
            break;
        }
    }

    let header_text = match std::str::from_utf8(&header_bytes) {
        Ok(s) => s,
        Err(_) => {
            send_response(&mut stream, 400, "{}");
            return;
        }
    };

    let mut lines_iter = header_text.split('\n');
    let request_line = lines_iter.next().unwrap_or("").trim_end_matches('\r');
    let mut parts = request_line.split_whitespace();
    let method = match parts.next() {
        Some(m) => m,
        None => {
            send_response(&mut stream, 400, "{}");
            return;
        }
    };
    let target = match parts.next() {
        Some(t) => t,
        None => {
            send_response(&mut stream, 400, "{}");
            return;
        }
    };
    let version = match parts.next() {
        Some(v) => v,
        None => {
            send_response(&mut stream, 400, "{}");
            return;
        }
    };
    if !version.starts_with("HTTP/") {
        send_response(&mut stream, 400, "{}");
        return;
    }

    let mut headers: Vec<(String, String)> = Vec::new();
    for raw in lines_iter {
        let line = raw.trim_end_matches('\r');
        if line.is_empty() {
            break;
        }
        match line.split_once(':') {
            Some((k, v)) => headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string())),
            None => {
                send_response(&mut stream, 400, "{}");
                return;
            }
        }
    }

    let mut te_chunked = false;
    let mut content_length: Option<u64> = None;
    let mut content_length_invalid = false;
    for (k, v) in &headers {
        if k.as_str() == "transfer-encoding" {
            if v.to_ascii_lowercase()
                .split(',')
                .any(|p| p.trim() == "chunked")
            {
                te_chunked = true;
            }
        } else if k.as_str() == "content-length" {
            match v.trim().parse::<u64>() {
                Ok(n) => content_length = Some(n),
                Err(_) => content_length_invalid = true,
            }
        }
    }

    let expects_continue = headers
        .iter()
        .any(|(k, v)| k.as_str() == "expect" && v.to_ascii_lowercase().contains("100-continue"));
    if expects_continue {
        let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
        let _ = stream.flush();
    }

    let body: Vec<u8>;
    if te_chunked {
        match read_chunked(&mut reader) {
            Ok(b) => body = b,
            Err(BodyError::TooLarge) => {
                send_response(&mut stream, 413, "{}");
                return;
            }
            Err(BodyError::Bad) => {
                send_response(&mut stream, 400, "{}");
                return;
            }
        }
    } else if content_length_invalid {
        send_response(&mut stream, 400, "{}");
        return;
    } else if let Some(n) = content_length {
        if n > MAX_BODY {
            send_response(&mut stream, 413, "{}");
            drain_body(&mut reader, n);
            return;
        }
        let mut b = vec![0u8; n as usize];
        if reader.read_exact(&mut b).is_err() {
            send_response(&mut stream, 400, "{}");
            return;
        }
        body = b;
    } else {
        body = Vec::new();
    }

    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };
    let known = matches!(
        path,
        "/acquire" | "/renew" | "/release" | "/lease" | "/write"
    );
    if !known {
        send_response(&mut stream, 404, "{}");
        return;
    }

    let resp = match (method, path) {
        ("POST", "/acquire") => handle_acquire(&body, &tx),
        ("POST", "/renew") => handle_renew(&body, &tx),
        ("POST", "/release") => handle_release(&body, &tx),
        ("POST", "/write") => handle_write(&body, &tx),
        ("GET", "/lease") => handle_lease(query, &tx),
        _ => Resp {
            status: 405,
            body: "{}".to_string(),
        },
    };
    send_response(&mut stream, resp.status, &resp.body);
}

fn send_response(stream: &mut TcpStream, status: u16, body: &str) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status,
        reason,
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body.as_bytes());
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Write);
}

fn drain_body<R: Read>(reader: &mut R, n: u64) {
    // Best effort: consume a bounded amount so the client can read the 413
    // instead of getting a reset because unread data was still queued.
    let mut remaining = n.min(8 * 1024 * 1024);
    let mut buf = [0u8; 8192];
    while remaining > 0 {
        let take = remaining.min(buf.len() as u64) as usize;
        match reader.read(&mut buf[..take]) {
            Ok(0) => break,
            Ok(k) => remaining -= k as u64,
            Err(_) => break,
        }
    }
}

fn read_chunked<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, BodyError> {
    let mut out: Vec<u8> = Vec::new();
    loop {
        let mut line = Vec::new();
        let n = reader
            .read_until(b'\n', &mut line)
            .map_err(|_| BodyError::Bad)?;
        if n == 0 || line.len() > 1024 {
            return Err(BodyError::Bad);
        }
        let text = std::str::from_utf8(&line).map_err(|_| BodyError::Bad)?;
        let text = text.trim_end_matches(|c| c == '\r' || c == '\n');
        let size_text = text.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16).map_err(|_| BodyError::Bad)?;

        if size == 0 {
            // Consume trailers up to the blank line.
            loop {
                let mut trailer = Vec::new();
                let m = reader
                    .read_until(b'\n', &mut trailer)
                    .map_err(|_| BodyError::Bad)?;
                if m == 0 {
                    return Err(BodyError::Bad);
                }
                let t = std::str::from_utf8(&trailer).map_err(|_| BodyError::Bad)?;
                if t.trim_end_matches(|c| c == '\r' || c == '\n').is_empty() {
                    break;
                }
            }
            break;
        }

        if out.len().saturating_add(size) > MAX_BODY as usize {
            return Err(BodyError::TooLarge);
        }
        let mut chunk = vec![0u8; size];
        reader.read_exact(&mut chunk).map_err(|_| BodyError::Bad)?;
        out.extend_from_slice(&chunk);

        let mut crlf = Vec::new();
        let m = reader
            .read_until(b'\n', &mut crlf)
            .map_err(|_| BodyError::Bad)?;
        if m == 0 || !(crlf.as_slice() == CRLF || crlf.as_slice() == LF) {
            return Err(BodyError::Bad);
        }
    }
    Ok(out)
}

fn bad() -> Resp {
    Resp {
        status: 400,
        body: "{}".to_string(),
    }
}

fn parse_obj(body: &[u8]) -> Option<Vec<(String, Json)>> {
    let s = std::str::from_utf8(body).ok()?;
    match json_parse(s) {
        Ok(Json::Obj(o)) => Some(o),
        _ => None,
    }
}

fn handle_acquire(body: &[u8], tx: &Sender<Cmd>) -> Resp {
    let obj = match parse_obj(body) {
        Some(o) => o,
        None => return bad(),
    };
    let camera = match json_get_str(&obj, "camera") {
        Some(s) if valid_name(s) => s.to_string(),
        _ => return bad(),
    };
    let holder = match json_get_str(&obj, "holder") {
        Some(s) if valid_name(s) => s.to_string(),
        _ => return bad(),
    };
    let ttl = match json_get_u64(&obj, "ttl_ms") {
        Some(t) if t >= 1 && t <= MAX_TTL_MS => t,
        _ => return bad(),
    };

    let (reply, wait) = mpsc::channel::<Resp>();
    let cmd = Cmd::Acquire {
        camera,
        holder,
        ttl_ms: ttl,
        reply,
    };
    dispatch(tx, cmd, wait)
}

fn handle_renew(body: &[u8], tx: &Sender<Cmd>) -> Resp {
    let obj = match parse_obj(body) {
        Some(o) => o,
        None => return bad(),
    };
    let camera = match json_get_str(&obj, "camera") {
        Some(s) if valid_name(s) => s.to_string(),
        _ => return bad(),
    };
    let holder = match json_get_str(&obj, "holder") {
        Some(s) if valid_name(s) => s.to_string(),
        _ => return bad(),
    };
    let token = match json_get_u64(&obj, "token") {
        Some(t) if t >= 1 => t,
        _ => return bad(),
    };
    let ttl = match json_get_u64(&obj, "ttl_ms") {
        Some(t) if t >= 1 && t <= MAX_TTL_MS => t,
        _ => return bad(),
    };

    let (reply, wait) = mpsc::channel::<Resp>();
    let cmd = Cmd::Renew {
        camera,
        holder,
        token,
        ttl_ms: ttl,
        reply,
    };
    dispatch(tx, cmd, wait)
}

fn handle_release(body: &[u8], tx: &Sender<Cmd>) -> Resp {
    let obj = match parse_obj(body) {
        Some(o) => o,
        None => return bad(),
    };
    let camera = match json_get_str(&obj, "camera") {
        Some(s) if valid_name(s) => s.to_string(),
        _ => return bad(),
    };
    let holder = match json_get_str(&obj, "holder") {
        Some(s) if valid_name(s) => s.to_string(),
        _ => return bad(),
    };
    let token = match json_get_u64(&obj, "token") {
        Some(t) if t >= 1 => t,
        _ => return bad(),
    };

    let (reply, wait) = mpsc::channel::<Resp>();
    let cmd = Cmd::Release {
        camera,
        holder,
        token,
        reply,
    };
    dispatch(tx, cmd, wait)
}

fn handle_write(body: &[u8], tx: &Sender<Cmd>) -> Resp {
    let obj = match parse_obj(body) {
        Some(o) => o,
        None => return bad(),
    };
    let camera = match json_get_str(&obj, "camera") {
        Some(s) if valid_name(s) => s.to_string(),
        _ => return bad(),
    };
    let token = match json_get_u64(&obj, "token") {
        Some(t) if t >= 1 => t,
        _ => return bad(),
    };
    // seq is deliberately ignored.

    let (reply, wait) = mpsc::channel::<Resp>();
    let cmd = Cmd::Write {
        camera,
        token,
        reply,
    };
    dispatch(tx, cmd, wait)
}

fn handle_lease(query: &str, tx: &Sender<Cmd>) -> Resp {
    let camera = match get_camera(query) {
        Ok(Some(c)) => c,
        _ => return bad(),
    };
    if !valid_name(&camera) {
        return bad();
    }

    let (reply, wait) = mpsc::channel::<Resp>();
    let cmd = Cmd::Lease { camera, reply };
    dispatch(tx, cmd, wait)
}

fn dispatch(tx: &Sender<Cmd>, cmd: Cmd, wait: Receiver<Resp>) -> Resp {
    if tx.send(cmd).is_err() {
        return Resp {
            status: 500,
            body: "{}".to_string(),
        };
    }
    match wait.recv_timeout(Duration::from_secs(60)) {
        Ok(r) => r,
        Err(_) => Resp {
            status: 500,
            body: "{}".to_string(),
        },
    }
}

fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.chars().count() <= MAX_NAME_CHARS
}

fn get_camera(query: &str) -> Result<Option<String>, ()> {
    let mut found: Option<String> = None;
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = match pair.split_once('=') {
            Some(kv) => kv,
            None => continue,
        };
        let decoded_key = percent_decode(key).ok_or(())?;
        if decoded_key == "camera" {
            let decoded_value = percent_decode(value).ok_or(())?;
            if found.is_none() {
                found = Some(decoded_value);
            }
        }
    }
    Ok(found)
}

fn percent_decode(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len() {
                    return None;
                }
                let hi = hex_value(bytes[i + 1])?;
                let lo = hex_value(bytes[i + 2])?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Minimal JSON
// ---------------------------------------------------------------------------

#[allow(dead_code)]
enum Json {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

fn json_get<'a>(obj: &'a [(String, Json)], key: &str) -> Option<&'a Json> {
    let mut i = obj.len();
    while i > 0 {
        i -= 1;
        if obj[i].0.as_str() == key {
            return Some(&obj[i].1);
        }
    }
    None
}

fn json_get_str<'a>(obj: &'a [(String, Json)], key: &str) -> Option<&'a str> {
    match json_get(obj, key)? {
        Json::Str(s) => Some(s.as_str()),
        _ => None,
    }
}

fn json_get_u64(obj: &[(String, Json)], key: &str) -> Option<u64> {
    match json_get(obj, key)? {
        Json::Num(s) => parse_uint(s),
        _ => None,
    }
}

fn parse_uint(s: &str) -> Option<u64> {
    if s.is_empty() || s.starts_with('-') {
        return None;
    }
    if s.contains('.') || s.contains('e') || s.contains('E') {
        return None;
    }
    s.parse::<u64>().ok()
}

fn json_parse(s: &str) -> Result<Json, ()> {
    let mut p = JsonParser {
        s,
        i: 0,
        depth: 0,
    };
    p.skip_ws();
    let value = p.parse_value()?;
    p.skip_ws();
    if p.i != s.len() {
        return Err(());
    }
    Ok(value)
}

struct JsonParser<'a> {
    s: &'a str,
    i: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn peek(&self) -> Option<u8> {
        self.s.as_bytes().get(self.i).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(c) = self.peek() {
            if c == b' ' || c == b'\t' || c == b'\n' || c == b'\r' {
                self.i += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self) -> Result<Json, ()> {
        self.skip_ws();
        match self.peek().ok_or(())? {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => {
                let s = self.parse_string()?;
                Ok(Json::Str(s))
            }
            b't' => {
                self.expect_lit("true")?;
                Ok(Json::Bool(true))
            }
            b'f' => {
                self.expect_lit("false")?;
                Ok(Json::Bool(false))
            }
            b'n' => {
                self.expect_lit("null")?;
                Ok(Json::Null)
            }
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(()),
        }
    }

    fn expect_lit(&mut self, lit: &str) -> Result<(), ()> {
        if self.s[self.i..].starts_with(lit) {
            self.i += lit.len();
            Ok(())
        } else {
            Err(())
        }
    }

    fn parse_object(&mut self) -> Result<Json, ()> {
        self.i += 1; // {
        self.depth += 1;
        if self.depth > 64 {
            return Err(());
        }
        let mut out: Vec<(String, Json)> = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            self.depth -= 1;
            return Ok(Json::Obj(out));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(());
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(());
            }
            self.i += 1;
            let value = self.parse_value()?;
            out.push((key, value));
            self.skip_ws();
            match self.peek() {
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
        self.depth -= 1;
        Ok(Json::Obj(out))
    }

    fn parse_array(&mut self) -> Result<Json, ()> {
        self.i += 1; // [
        self.depth += 1;
        if self.depth > 64 {
            return Err(());
        }
        let mut out: Vec<Json> = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.i += 1;
            self.depth -= 1;
            return Ok(Json::Arr(out));
        }
        loop {
            let value = self.parse_value()?;
            out.push(value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.i += 1;
                }
                Some(b']') => {
                    self.i += 1;
                    break;
                }
                _ => return Err(()),
            }
        }
        self.depth -= 1;
        Ok(Json::Arr(out))
    }

    fn parse_string(&mut self) -> Result<String, ()> {
        self.i += 1; // opening quote
        let mut out = String::new();
        loop {
            let c = self.peek().ok_or(())?;
            match c {
                b'"' => {
                    self.i += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.i += 1;
                    self.parse_escape(&mut out)?;
                }
                0x00..=0x1f => return Err(()),
                _ => {
                    let ch = self.s[self.i..].chars().next().ok_or(())?;
                    out.push(ch);
                    self.i += ch.len_utf8();
                }
            }
        }
    }

    fn parse_escape(&mut self, out: &mut String) -> Result<(), ()> {
        let e = self.peek().ok_or(())?;
        self.i += 1;
        match e {
            b'"' => out.push('"'),
            b'\\' => out.push('\\'),
            b'/' => out.push('/'),
            b'b' => out.push('\u{0008}'),
            b'f' => out.push('\u{000c}'),
            b'n' => out.push('\n'),
            b'r' => out.push('\r'),
            b't' => out.push('\t'),
            b'u' => {
                let u = self.parse_hex4()?;
                if (0xD800..=0xDBFF).contains(&u) {
                    if self.peek() != Some(b'\\') {
                        return Err(());
                    }
                    self.i += 1;
                    if self.peek() != Some(b'u') {
                        return Err(());
                    }
                    self.i += 1;
                    let lo = self.parse_hex4()?;
                    if !(0xDC00..=0xDFFF).contains(&lo) {
                        return Err(());
                    }
                    let cp = 0x10000u32 + ((u - 0xD800) << 10) + (lo - 0xDC00);
                    let ch = char::from_u32(cp).ok_or(())?;
                    out.push(ch);
                } else if (0xDC00..=0xDFFF).contains(&u) {
                    return Err(());
                } else {
                    let ch = char::from_u32(u).ok_or(())?;
                    out.push(ch);
                }
            }
            _ => return Err(()),
        }
        Ok(())
    }

    fn parse_hex4(&mut self) -> Result<u32, ()> {
        let mut v: u32 = 0;
        for _ in 0..4 {
            let c = self.peek().ok_or(())?;
            let d = hex_value(c).ok_or(())?;
            v = (v << 4) | (d as u32);
            self.i += 1;
        }
        Ok(v)
    }

    fn parse_number(&mut self) -> Result<Json, ()> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.i += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(());
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.i += 1;
                }
            }
            _ => return Err(()),
        }
        if self.peek() == Some(b'.') {
            self.i += 1;
            let mut any = false;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.i += 1;
                any = true;
            }
            if !any {
                return Err(());
            }
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                self.i += 1;
            }
            let mut any = false;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.i += 1;
                any = true;
            }
            if !any {
                return Err(());
            }
        }
        let text = &self.s[start..self.i];
        Ok(Json::Num(text.to_string()))
    }
}

fn json_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

// ---------------------------------------------------------------------------
// Startup
// ---------------------------------------------------------------------------

fn main() {
    let port: u16 = match env::var("PORT") {
        Ok(v) => match v.parse::<u16>() {
            Ok(p) => p,
            Err(_) => {
                eprintln!("PORT must be a valid u16");
                std::process::exit(2);
            }
        },
        Err(_) => {
            eprintln!("PORT is required");
            std::process::exit(2);
        }
    };

    let data_dir = match env::var("DATA_DIR") {
        Ok(v) => PathBuf::from(v),
        Err(_) => {
            eprintln!("DATA_DIR is required");
            std::process::exit(2);
        }
    };
    if let Err(e) = std::fs::create_dir_all(&data_dir) {
        eprintln!("cannot create DATA_DIR: {}", e);
        std::process::exit(2);
    }

    // Bind first so the port is reachable immediately; connections queue in
    // the kernel backlog while the log is opened and replayed.
    let listener = match TcpListener::bind(("127.0.0.1", port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("cannot bind: {}", e);
            std::process::exit(2);
        }
    };

    let log_path = data_dir.join("lease.log");
    let file = match OpenOptions::new()
        .create(true)
        .read(true)
        .append(true)
        .open(&log_path)
    {
        Ok(f) => f,
        Err(e) => {
            eprintln!("cannot open log: {}", e);
            std::process::exit(2);
        }
    };

    // Make the new directory entry durable where the platform allows it.
    if let Ok(dir) = File::open(&data_dir) {
        let _ = dir.sync_all();
    }

    let (tx, rx) = mpsc::channel::<Cmd>();
    if thread::Builder::new()
        .spawn(move || writer_loop(rx, file))
        .is_err()
    {
        eprintln!("cannot start writer thread");
        std::process::exit(2);
    }

    for conn in listener.incoming() {
        match conn {
            Ok(stream) => {
                let tx = tx.clone();
                let _ = thread::Builder::new().spawn(move || handle_conn(stream, tx));
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(5));
            }
        }
    }
}
