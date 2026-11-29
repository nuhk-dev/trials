use std::collections::HashMap;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_BODY: u64 = 64 * 1024;
const MAX_HEADER_LINE: usize = 8192;
const MAX_HEADERS: usize = 16384;
const MAX_NAME_CHARS: usize = 200;
const MAX_TTL_MS: u64 = 86_400_000;

#[derive(Clone)]
struct Lease {
    holder: String,
    token: u64,
    expires_at_ms: u64,
}

#[derive(Default)]
struct Camera {
    max_token: u64,
    lease: Option<Lease>,
}

struct Reply {
    status: u16,
    body: String,
}

enum Op {
    Acquire {
        camera: String,
        holder: String,
        ttl_ms: u64,
    },
    Renew {
        camera: String,
        holder: String,
        token: u64,
        ttl_ms: u64,
    },
    Release {
        camera: String,
        holder: String,
        token: u64,
    },
    Get {
        camera: String,
    },
    Write {
        camera: String,
        token: u64,
    },
}

struct Job {
    op: Op,
    reply: Sender<Reply>,
}

fn main() {
    let port: u16 = match env::var("PORT").ok().and_then(|s| s.trim().parse::<u16>().ok()) {
        Some(p) => p,
        None => {
            eprintln!("PORT must be set to a valid port");
            std::process::exit(1);
        }
    };
    let data_dir = match env::var("DATA_DIR") {
        Ok(d) if !d.is_empty() => PathBuf::from(d),
        _ => {
            eprintln!("DATA_DIR must be set");
            std::process::exit(1);
        }
    };

    // Bind first so connections can be accepted as soon as possible. Retry
    // briefly in case a previous instance is still releasing the port.
    let listener = match bind_listener(port) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("cannot bind 127.0.0.1:{}: {}", port, e);
            std::process::exit(1);
        }
    };

    let dir_existed = data_dir.exists();
    if let Err(e) = fs::create_dir_all(&data_dir) {
        eprintln!("cannot create DATA_DIR: {}", e);
        std::process::exit(1);
    }
    if !dir_existed {
        if let Some(parent) = data_dir.parent() {
            if let Ok(d) = File::open(parent) {
                let _ = d.sync_all();
            }
        }
    }

    let log_path = data_dir.join("lease.log");
    let (tx, rx) = mpsc::channel::<Job>();

    // Replay inside the engine thread so the listener accepts connections
    // immediately, even if the log is large.
    thread::spawn(move || {
        let log_existed = log_path.exists();
        let cameras = replay(&log_path);
        let file = match OpenOptions::new().create(true).append(true).open(&log_path) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("cannot open log: {}", e);
                std::process::exit(1);
            }
        };
        if !log_existed {
            let _ = file.sync_all();
            if let Ok(d) = File::open(&data_dir) {
                let _ = d.sync_all();
            }
        }
        engine_loop(file, cameras, rx);
    });

    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let tx = tx.clone();
                thread::spawn(move || handle_connection(stream, tx));
            }
            Err(_) => {}
        }
    }
}

fn bind_listener(port: u16) -> io::Result<TcpListener> {
    let mut last_err = None;
    for _ in 0..50 {
        match TcpListener::bind(("127.0.0.1", port)) {
            Ok(listener) => return Ok(listener),
            Err(e) => {
                last_err = Some(e);
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::new(io::ErrorKind::Other, "bind failed")))
}

fn now_ms() -> u64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_millis() as u64,
        Err(_) => 0,
    }
}

fn replay(path: &Path) -> HashMap<String, Camera> {
    let mut cameras: HashMap<String, Camera> = HashMap::new();
    let data = match fs::read(path) {
        Ok(d) => d,
        Err(_) => return cameras,
    };
    let mut start = 0usize;
    let mut i = 0usize;
    while i < data.len() {
        if data[i] == b'\n' {
            let line = &data[start..i];
            start = i + 1;
            if !line.is_empty() {
                match parse_record(line) {
                    Some((kind, camera, holder, token, expires)) => {
                        apply_record(&mut cameras, kind, camera, holder, token, expires);
                    }
                    // A complete line that does not parse means the tail is not
                    // trustworthy; keep only the consistent prefix.
                    None => break,
                }
            }
        }
        i += 1;
    }
    // Any bytes after the last newline are a torn append and are ignored.
    cameras
}

fn parse_record(line: &[u8]) -> Option<(u8, String, String, u64, u64)> {
    let obj = match parse_json(line)? {
        Json::Object(o) => o,
        _ => return None,
    };
    let kind = match field(&obj, "t").and_then(json_str)? {
        "A" => b'A',
        "R" => b'R',
        "X" => b'X',
        _ => return None,
    };
    let camera = field(&obj, "c").and_then(json_str)?.to_string();
    let holder = field(&obj, "h").and_then(json_str).unwrap_or("").to_string();
    let token = field(&obj, "k").and_then(whole_u64)?;
    let expires = field(&obj, "e").and_then(whole_u64).unwrap_or(0);
    Some((kind, camera, holder, token, expires))
}

fn apply_record(
    cameras: &mut HashMap<String, Camera>,
    kind: u8,
    camera: String,
    holder: String,
    token: u64,
    expires: u64,
) {
    let cam = cameras.entry(camera).or_default();
    if token > cam.max_token {
        cam.max_token = token;
    }
    match kind {
        b'A' => {
            cam.lease = Some(Lease {
                holder,
                token,
                expires_at_ms: expires,
            });
        }
        b'R' => {
            let valid = match cam.lease.as_ref() {
                Some(l) => l.token == token && l.holder == holder,
                None => false,
            };
            if valid {
                cam.lease = Some(Lease {
                    holder,
                    token,
                    expires_at_ms: expires,
                });
            }
        }
        b'X' => {
            let valid = match cam.lease.as_ref() {
                Some(l) => l.token == token && l.holder == holder,
                None => false,
            };
            if valid {
                cam.lease = None;
            }
        }
        _ => {}
    }
}

fn engine_loop(mut file: File, mut cameras: HashMap<String, Camera>, rx: Receiver<Job>) {
    loop {
        let first = match rx.recv() {
            Ok(j) => j,
            Err(_) => return,
        };
        let mut jobs = Vec::with_capacity(16);
        jobs.push(first);
        while jobs.len() < 1024 {
            match rx.try_recv() {
                Ok(j) => jobs.push(j),
                Err(_) => break,
            }
        }

        let now = now_ms();
        let mut logbuf: Vec<u8> = Vec::new();
        let mut replies: Vec<(Sender<Reply>, Reply)> = Vec::with_capacity(jobs.len());

        for job in jobs {
            let Job {
                op,
                reply: reply_tx,
            } = job;
            let (reply, record) = process(op, &mut cameras, now);
            if let Some(record) = record {
                logbuf.extend_from_slice(record.as_bytes());
                logbuf.push(b'\n');
            }
            replies.push((reply_tx, reply));
        }

        // Group commit: one append and one fdatasync covers the whole batch.
        // Replies are sent only after the records are durable.
        if !logbuf.is_empty() {
            if file.write_all(&logbuf).is_err() {
                std::process::exit(1);
            }
            if file.sync_data().is_err() {
                std::process::exit(1);
            }
        }

        for (reply_tx, reply) in replies {
            let _ = reply_tx.send(reply);
        }
    }
}

fn process(op: Op, cameras: &mut HashMap<String, Camera>, now: u64) -> (Reply, Option<String>) {
    match op {
        Op::Acquire {
            camera,
            holder,
            ttl_ms,
        } => {
            let cam = cameras.entry(camera.clone()).or_default();
            let current_holder = match &cam.lease {
                Some(l) if now < l.expires_at_ms => Some(l.holder.clone()),
                _ => None,
            };
            if let Some(current_holder) = current_holder {
                let body = format!("{{\"holder\":{}}}", json_string(&current_holder));
                return (Reply { status: 409, body }, None);
            }
            cam.max_token += 1;
            let token = cam.max_token;
            let expires = now.saturating_add(ttl_ms);
            cam.lease = Some(Lease {
                holder: holder.clone(),
                token,
                expires_at_ms: expires,
            });
            let record = format!(
                "{{\"t\":\"A\",\"c\":{},\"h\":{},\"k\":{},\"e\":{}}}",
                json_string(&camera),
                json_string(&holder),
                token,
                expires
            );
            (
                Reply {
                    status: 200,
                    body: format!("{{\"token\":{}}}", token),
                },
                Some(record),
            )
        }
        Op::Renew {
            camera,
            holder,
            token,
            ttl_ms,
        } => {
            let mut ok = false;
            let mut record = None;
            if let Some(cam) = cameras.get_mut(&camera) {
                let valid = match cam.lease.as_ref() {
                    Some(l) => now < l.expires_at_ms && l.token == token && l.holder == holder,
                    None => false,
                };
                if valid {
                    let expires = now.saturating_add(ttl_ms);
                    cam.lease = Some(Lease {
                        holder: holder.clone(),
                        token,
                        expires_at_ms: expires,
                    });
                    record = Some(format!(
                        "{{\"t\":\"R\",\"c\":{},\"h\":{},\"k\":{},\"e\":{}}}",
                        json_string(&camera),
                        json_string(&holder),
                        token,
                        expires
                    ));
                    ok = true;
                }
            }
            (
                Reply {
                    status: if ok { 200 } else { 409 },
                    body: "{}".to_string(),
                },
                record,
            )
        }
        Op::Release {
            camera,
            holder,
            token,
        } => {
            let mut ok = false;
            let mut record = None;
            if let Some(cam) = cameras.get_mut(&camera) {
                let valid = match cam.lease.as_ref() {
                    Some(l) => now < l.expires_at_ms && l.token == token && l.holder == holder,
                    None => false,
                };
                if valid {
                    cam.lease = None;
                    record = Some(format!(
                        "{{\"t\":\"X\",\"c\":{},\"h\":{},\"k\":{}}}",
                        json_string(&camera),
                        json_string(&holder),
                        token
                    ));
                    ok = true;
                }
            }
            (
                Reply {
                    status: if ok { 200 } else { 409 },
                    body: "{}".to_string(),
                },
                record,
            )
        }
        Op::Get { camera } => {
            let (status, body) = match cameras.get(&camera) {
                Some(cam) => match &cam.lease {
                    Some(l) if now < l.expires_at_ms => (
                        200,
                        format!(
                            "{{\"holder\":{},\"token\":{}}}",
                            json_string(&l.holder),
                            l.token
                        ),
                    ),
                    _ => (404, "{}".to_string()),
                },
                None => (404, "{}".to_string()),
            };
            (Reply { status, body }, None)
        }
        Op::Write { camera, token } => {
            let ok = match cameras.get(&camera) {
                Some(cam) => token == cam.max_token,
                None => false,
            };
            (
                Reply {
                    status: if ok { 200 } else { 409 },
                    body: "{}".to_string(),
                },
                None,
            )
        }
    }
}

fn handle_connection(mut stream: TcpStream, tx: Sender<Job>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

    let read_stream = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut reader = BufReader::new(read_stream);

    let head = match read_head(&mut reader) {
        Ok(Some(h)) => h,
        Ok(None) => return,
        Err(status) => {
            let _ = write_response(&mut stream, status, "{\"error\":\"bad request\"}");
            return;
        }
    };
    let (method, target, headers) = head;

    let chunked = match headers.get("transfer-encoding") {
        Some(v) => {
            let value = v.trim();
            if value.eq_ignore_ascii_case("chunked") {
                true
            } else if value.eq_ignore_ascii_case("identity") {
                false
            } else {
                let _ = write_response(&mut stream, 400, "{\"error\":\"bad request\"}");
                return;
            }
        }
        None => false,
    };

    let content_length = match headers.get("content-length") {
        Some(v) => match v.trim().parse::<u64>() {
            Ok(n) => Some(n),
            Err(_) => {
                let _ = write_response(&mut stream, 400, "{\"error\":\"bad request\"}");
                return;
            }
        },
        None => None,
    };

    if !chunked {
        if let Some(n) = content_length {
            if n > MAX_BODY {
                let _ = write_response(&mut stream, 413, "{\"error\":\"payload too large\"}");
                let _ = stream.flush();
                let _ = stream.shutdown(Shutdown::Write);
                let _ = reader
                    .get_ref()
                    .set_read_timeout(Some(Duration::from_secs(2)));
                drain(&mut reader);
                return;
            }
        }
    }

    if let Some(v) = headers.get("expect") {
        if v.trim().eq_ignore_ascii_case("100-continue") {
            let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
            let _ = stream.flush();
        }
    }

    let body: Vec<u8> = if chunked {
        match read_chunked(&mut reader) {
            Ok(b) => b,
            Err(status) => {
                if status == 413 {
                    let _ = write_response(
                        &mut stream,
                        status,
                        "{\"error\":\"payload too large\"}",
                    );
                    let _ = stream.flush();
                    let _ = stream.shutdown(Shutdown::Write);
                    let _ = reader
                        .get_ref()
                        .set_read_timeout(Some(Duration::from_secs(2)));
                    drain(&mut reader);
                } else {
                    let _ = write_response(&mut stream, status, "{\"error\":\"bad request\"}");
                }
                return;
            }
        }
    } else {
        match content_length {
            Some(0) | None => Vec::new(),
            Some(n) => {
                let mut b = vec![0u8; n as usize];
                if reader.read_exact(&mut b).is_err() {
                    let _ = write_response(&mut stream, 400, "{\"error\":\"bad request\"}");
                    return;
                }
                b
            }
        }
    };

    let reply = dispatch(&method, &target, &body, &tx);
    let _ = write_response(&mut stream, reply.status, &reply.body);
}

fn read_chunked(reader: &mut BufReader<TcpStream>) -> Result<Vec<u8>, u16> {
    let mut body: Vec<u8> = Vec::new();
    loop {
        let line = match read_raw_line(reader, MAX_HEADER_LINE) {
            Ok(Some(l)) => l,
            _ => return Err(400),
        };
        let line = match std::str::from_utf8(&line) {
            Ok(s) => s,
            Err(_) => return Err(400),
        };
        let size_text = match line.split(';').next() {
            Some(s) => s.trim(),
            None => return Err(400),
        };
        let size = match u64::from_str_radix(size_text, 16) {
            Ok(n) => n,
            Err(_) => return Err(400),
        };
        if size == 0 {
            // Consume optional trailers up to the terminating empty line.
            loop {
                match read_raw_line(reader, MAX_HEADER_LINE) {
                    Ok(Some(l)) => {
                        if l.is_empty() {
                            return Ok(body);
                        }
                    }
                    _ => return Err(400),
                }
            }
        }
        if size > MAX_BODY || body.len() as u64 + size > MAX_BODY {
            return Err(413);
        }
        let mut chunk = vec![0u8; size as usize];
        if reader.read_exact(&mut chunk).is_err() {
            return Err(400);
        }
        let mut crlf = [0u8; 2];
        if reader.read_exact(&mut crlf).is_err() {
            return Err(400);
        }
        if crlf != [b'\r', b'\n'] {
            return Err(400);
        }
        body.extend_from_slice(&chunk);
    }
}

fn read_head(
    reader: &mut BufReader<TcpStream>,
) -> Result<Option<(String, String, HashMap<String, String>)>, u16> {
    let first = match read_raw_line(reader, MAX_HEADER_LINE) {
        Ok(Some(l)) => l,
        Ok(None) => return Ok(None),
        Err(_) => return Err(400),
    };
    let line = String::from_utf8(first).map_err(|_| 400u16)?;
    let mut parts = line.split_whitespace();
    let method = parts.next().ok_or(400u16)?.to_string();
    let target = parts.next().ok_or(400u16)?.to_string();
    let version = parts.next().ok_or(400u16)?;
    if parts.next().is_some() || !version.starts_with("HTTP/1.") {
        return Err(400);
    }

    let mut headers: HashMap<String, String> = HashMap::new();
    let mut total = line.len();
    loop {
        let raw = match read_raw_line(reader, MAX_HEADER_LINE) {
            Ok(Some(l)) => l,
            Ok(None) => return Err(400),
            Err(_) => return Err(400),
        };
        if raw.is_empty() {
            break;
        }
        total += raw.len();
        if total > MAX_HEADERS {
            return Err(400);
        }
        let header = String::from_utf8(raw).map_err(|_| 400u16)?;
        if header.starts_with(' ') || header.starts_with('\t') {
            return Err(400);
        }
        let idx = header.find(':').ok_or(400u16)?;
        let name = header[..idx].trim().to_ascii_lowercase();
        if name.is_empty() {
            return Err(400);
        }
        let value = header[idx + 1..].trim().to_string();
        headers.insert(name, value);
    }
    Ok(Some((method, target, headers)))
}

fn read_raw_line(reader: &mut BufReader<TcpStream>, max: usize) -> Result<Option<Vec<u8>>, ()> {
    let mut buf: Vec<u8> = Vec::new();
    loop {
        let (consume_n, complete) = {
            let available = reader.fill_buf().map_err(|_| ())?;
            if available.is_empty() {
                if buf.is_empty() {
                    return Ok(None);
                }
                return Err(());
            }
            match available.iter().position(|&b| b == b'\n') {
                Some(pos) => {
                    if buf.len() + pos + 1 > max {
                        return Err(());
                    }
                    buf.extend_from_slice(&available[..pos]);
                    (pos + 1, true)
                }
                None => {
                    if buf.len() + available.len() > max {
                        return Err(());
                    }
                    buf.extend_from_slice(available);
                    (available.len(), false)
                }
            }
        };
        reader.consume(consume_n);
        if complete {
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return Ok(Some(buf));
        }
    }
}

fn drain(reader: &mut BufReader<TcpStream>) {
    let mut buf = [0u8; 8192];
    let mut total = 0usize;
    while total < 1024 * 1024 {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(_) => break,
        }
    }
}

fn write_response(stream: &mut TcpStream, status: u16, body: &str) -> io::Result<()> {
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status,
        reason(status),
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body.as_bytes())?;
    stream.flush()
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        _ => "Error",
    }
}

fn dispatch(method: &str, target: &str, body: &[u8], tx: &Sender<Job>) -> Reply {
    let (path, query) = split_target(target);
    match path {
        "/acquire" => {
            if method != "POST" {
                return method_not_allowed();
            }
            handle_acquire(body, tx)
        }
        "/renew" => {
            if method != "POST" {
                return method_not_allowed();
            }
            handle_renew(body, tx)
        }
        "/release" => {
            if method != "POST" {
                return method_not_allowed();
            }
            handle_release(body, tx)
        }
        "/lease" => {
            if method != "GET" {
                return method_not_allowed();
            }
            handle_lease(query, tx)
        }
        "/write" => {
            if method != "POST" {
                return method_not_allowed();
            }
            handle_write(body, tx)
        }
        _ => Reply {
            status: 404,
            body: "{}".to_string(),
        },
    }
}

fn handle_acquire(body: &[u8], tx: &Sender<Job>) -> Reply {
    let obj = match parse_object(body) {
        Some(o) => o,
        None => return bad_request(),
    };
    let camera = match field(&obj, "camera").and_then(json_str) {
        Some(s) if valid_name(s) => s.to_string(),
        _ => return bad_request(),
    };
    let holder = match field(&obj, "holder").and_then(json_str) {
        Some(s) if valid_name(s) => s.to_string(),
        _ => return bad_request(),
    };
    let ttl_ms = match field(&obj, "ttl_ms").and_then(whole_u64) {
        Some(n) if n >= 1 && n <= MAX_TTL_MS => n,
        _ => return bad_request(),
    };
    call(
        tx,
        Op::Acquire {
            camera,
            holder,
            ttl_ms,
        },
    )
}

fn handle_renew(body: &[u8], tx: &Sender<Job>) -> Reply {
    let obj = match parse_object(body) {
        Some(o) => o,
        None => return bad_request(),
    };
    let camera = match field(&obj, "camera").and_then(json_str) {
        Some(s) if valid_name(s) => s.to_string(),
        _ => return bad_request(),
    };
    let holder = match field(&obj, "holder").and_then(json_str) {
        Some(s) if valid_name(s) => s.to_string(),
        _ => return bad_request(),
    };
    let token = match field(&obj, "token").and_then(whole_u64) {
        Some(n) if n >= 1 => n,
        _ => return bad_request(),
    };
    let ttl_ms = match field(&obj, "ttl_ms").and_then(whole_u64) {
        Some(n) if n >= 1 && n <= MAX_TTL_MS => n,
        _ => return bad_request(),
    };
    call(
        tx,
        Op::Renew {
            camera,
            holder,
            token,
            ttl_ms,
        },
    )
}

fn handle_release(body: &[u8], tx: &Sender<Job>) -> Reply {
    let obj = match parse_object(body) {
        Some(o) => o,
        None => return bad_request(),
    };
    let camera = match field(&obj, "camera").and_then(json_str) {
        Some(s) if valid_name(s) => s.to_string(),
        _ => return bad_request(),
    };
    let holder = match field(&obj, "holder").and_then(json_str) {
        Some(s) if valid_name(s) => s.to_string(),
        _ => return bad_request(),
    };
    let token = match field(&obj, "token").and_then(whole_u64) {
        Some(n) if n >= 1 => n,
        _ => return bad_request(),
    };
    call(tx, Op::Release { camera, holder, token })
}

fn handle_write(body: &[u8], tx: &Sender<Job>) -> Reply {
    let obj = match parse_object(body) {
        Some(o) => o,
        None => return bad_request(),
    };
    let camera = match field(&obj, "camera").and_then(json_str) {
        Some(s) if valid_name(s) => s.to_string(),
        _ => return bad_request(),
    };
    let token = match field(&obj, "token").and_then(whole_u64) {
        Some(n) if n >= 1 => n,
        _ => return bad_request(),
    };
    // seq is deliberately ignored.
    call(tx, Op::Write { camera, token })
}

fn handle_lease(query: &str, tx: &Sender<Job>) -> Reply {
    let camera = match query_param(query, "camera") {
        Some(c) if valid_name(&c) => c,
        _ => return bad_request(),
    };
    call(tx, Op::Get { camera })
}

fn call(tx: &Sender<Job>, op: Op) -> Reply {
    let (reply_tx, reply_rx) = mpsc::channel();
    if tx.send(Job { op, reply: reply_tx }).is_err() {
        return Reply {
            status: 500,
            body: "{}".to_string(),
        };
    }
    match reply_rx.recv_timeout(Duration::from_secs(60)) {
        Ok(reply) => reply,
        Err(_) => Reply {
            status: 500,
            body: "{}".to_string(),
        },
    }
}

fn bad_request() -> Reply {
    Reply {
        status: 400,
        body: "{\"error\":\"bad request\"}".to_string(),
    }
}

fn method_not_allowed() -> Reply {
    Reply {
        status: 405,
        body: "{}".to_string(),
    }
}

fn split_target(target: &str) -> (&str, &str) {
    let target = if let Some(rest) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
    {
        match rest.find('/') {
            Some(i) => &rest[i..],
            None => "/",
        }
    } else {
        target
    };
    match target.find('?') {
        Some(i) => (&target[..i], &target[i + 1..]),
        None => (target, ""),
    }
}

fn query_param(query: &str, key: &str) -> Option<String> {
    for part in query.split('&') {
        if part.is_empty() {
            continue;
        }
        let (k, v) = match part.find('=') {
            Some(i) => (&part[..i], &part[i + 1..]),
            None => (part, ""),
        };
        let k = match url_decode(k) {
            Some(k) => k,
            None => continue,
        };
        if k == key {
            return url_decode(v);
        }
    }
    None
}

fn url_decode(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return None;
                }
                let hi = hex_val(bytes[i + 1])?;
                let lo = hex_val(bytes[i + 2])?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.chars().count() <= MAX_NAME_CHARS
}

fn field<'a>(obj: &'a [(String, Json)], key: &str) -> Option<&'a Json> {
    obj.iter().rev().find(|(k, _)| k.as_str() == key).map(|(_, v)| v)
}

fn json_str(v: &Json) -> Option<&str> {
    match v {
        Json::Str(s) => Some(s),
        _ => None,
    }
}

fn whole_u64(v: &Json) -> Option<u64> {
    match v {
        Json::Number(s) => {
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            s.parse::<u64>().ok()
        }
        _ => None,
    }
}

fn parse_object(body: &[u8]) -> Option<Vec<(String, Json)>> {
    match parse_json(body)? {
        Json::Object(o) => Some(o),
        _ => None,
    }
}

fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[allow(dead_code)]
enum Json {
    Null,
    Bool(bool),
    Number(String),
    Str(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

fn parse_json(input: &[u8]) -> Option<Json> {
    let mut p = JsonParser { b: input, i: 0 };
    let value = p.value(0)?;
    p.ws();
    if p.i != p.b.len() {
        return None;
    }
    Some(value)
}

struct JsonParser<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> JsonParser<'a> {
    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let c = self.peek()?;
        self.i += 1;
        Some(c)
    }

    fn ws(&mut self) {
        while let Some(c) = self.peek() {
            if c == b' ' || c == b'\t' || c == b'\n' || c == b'\r' {
                self.i += 1;
            } else {
                break;
            }
        }
    }

    fn value(&mut self, depth: usize) -> Option<Json> {
        if depth > 128 {
            return None;
        }
        self.ws();
        match self.peek()? {
            b'{' => self.object(depth),
            b'[' => self.array(depth),
            b'"' => self.string().map(Json::Str),
            b't' => {
                self.literal(b"true")?;
                Some(Json::Bool(true))
            }
            b'f' => {
                self.literal(b"false")?;
                Some(Json::Bool(false))
            }
            b'n' => {
                self.literal(b"null")?;
                Some(Json::Null)
            }
            b'-' | b'0'..=b'9' => self.number(),
            _ => None,
        }
    }

    fn literal(&mut self, lit: &[u8]) -> Option<()> {
        if self.b.len() >= self.i + lit.len() && &self.b[self.i..self.i + lit.len()] == lit {
            self.i += lit.len();
            Some(())
        } else {
            None
        }
    }

    fn object(&mut self, depth: usize) -> Option<Json> {
        self.i += 1; // '{'
        let mut out: Vec<(String, Json)> = Vec::new();
        self.ws();
        if self.peek()? == b'}' {
            self.i += 1;
            return Some(Json::Object(out));
        }
        loop {
            self.ws();
            if self.peek()? != b'"' {
                return None;
            }
            let key = self.string()?;
            self.ws();
            if self.bump()? != b':' {
                return None;
            }
            let value = self.value(depth + 1)?;
            out.push((key, value));
            self.ws();
            match self.bump()? {
                b',' => continue,
                b'}' => break,
                _ => return None,
            }
        }
        Some(Json::Object(out))
    }

    fn array(&mut self, depth: usize) -> Option<Json> {
        self.i += 1; // '['
        let mut out: Vec<Json> = Vec::new();
        self.ws();
        if self.peek()? == b']' {
            self.i += 1;
            return Some(Json::Array(out));
        }
        loop {
            let value = self.value(depth + 1)?;
            out.push(value);
            self.ws();
            match self.bump()? {
                b',' => continue,
                b']' => break,
                _ => return None,
            }
        }
        Some(Json::Array(out))
    }

    fn number(&mut self) -> Option<Json> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        match self.peek()? {
            b'0' => {
                self.i += 1;
            }
            b'1'..=b'9' => {
                self.i += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.i += 1;
                }
            }
            _ => return None,
        }
        if self.peek() == Some(b'.') {
            self.i += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return None;
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.i += 1;
            }
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                self.i += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return None;
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.i += 1;
            }
        }
        let text = std::str::from_utf8(&self.b[start..self.i]).ok()?;
        Some(Json::Number(text.to_string()))
    }

    fn string(&mut self) -> Option<String> {
        if self.bump()? != b'"' {
            return None;
        }
        let mut out: Vec<u8> = Vec::new();
        loop {
            let c = self.bump()?;
            match c {
                b'"' => break,
                b'\\' => {
                    let esc = self.bump()?;
                    match esc {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0c),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let cp = self.hex4()?;
                            if (0xD800..=0xDBFF).contains(&cp) {
                                if self.bump()? != b'\\' || self.bump()? != b'u' {
                                    return None;
                                }
                                let lo = self.hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&lo) {
                                    return None;
                                }
                                let scalar = 0x10000u32
                                    + (((cp as u32 - 0xD800) << 10) | (lo as u32 - 0xDC00));
                                let ch = char::from_u32(scalar)?;
                                let mut tmp = [0u8; 4];
                                let encoded = ch.encode_utf8(&mut tmp);
                                out.extend_from_slice(encoded.as_bytes());
                            } else if (0xDC00..=0xDFFF).contains(&cp) {
                                return None;
                            } else {
                                let ch = char::from_u32(cp as u32)?;
                                let mut tmp = [0u8; 4];
                                let encoded = ch.encode_utf8(&mut tmp);
                                out.extend_from_slice(encoded.as_bytes());
                            }
                        }
                        _ => return None,
                    }
                }
                0x00..=0x1f => return None,
                _ => out.push(c),
            }
        }
        String::from_utf8(out).ok()
    }

    fn hex4(&mut self) -> Option<u16> {
        let mut value: u16 = 0;
        for _ in 0..4 {
            let c = self.bump()?;
            let digit = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => return None,
            };
            value = (value << 4) | digit as u16;
        }
        Some(value)
    }
}
