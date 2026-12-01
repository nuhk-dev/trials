mod json;
mod store;

use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{mpsc, Arc};
use std::time::Duration;

use json::Json;
use store::{Out, Shared, Store, WriteReq};

const MAX_BODY: usize = 1 << 20;

struct Ctx {
    shared: Arc<Shared>,
    log_read: Arc<std::fs::File>,
}

fn main() {
    let port: u16 = match std::env::var("PORT").ok().and_then(|s| s.parse().ok()) {
        Some(p) => p,
        None => {
            eprintln!("PORT is required");
            std::process::exit(1);
        }
    };
    let data_dir = match std::env::var("DATA_DIR") {
        Ok(d) => d,
        Err(_) => {
            eprintln!("DATA_DIR is required");
            std::process::exit(1);
        }
    };
    let dir = std::path::PathBuf::from(data_dir);
    if let Err(e) = std::fs::create_dir_all(&dir) {
        eprintln!("cannot create data dir: {}", e);
        std::process::exit(1);
    }

    // Bind before recovery so clients can connect while the log is scanned.
    let listener = match TcpListener::bind(("127.0.0.1", port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("cannot bind: {}", e);
            std::process::exit(1);
        }
    };

    let (store, log_read, shared) = match Store::open(&dir) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("cannot open store: {}", e);
            std::process::exit(1);
        }
    };

    let (tx, rx) = mpsc::channel::<WriteReq>();
    let shared_w = shared.clone();
    if std::thread::Builder::new()
        .name("writer".into())
        .spawn(move || store::writer_loop(store, rx, shared_w))
        .is_err()
    {
        eprintln!("cannot start writer");
        std::process::exit(1);
    }

    let ctx = Arc::new(Ctx { shared, log_read });

    for conn in listener.incoming() {
        match conn {
            Ok(stream) => {
                let c = ctx.clone();
                let txc = tx.clone();
                let _ = std::thread::Builder::new()
                    .stack_size(512 * 1024)
                    .spawn(move || handle_conn(stream, c, txc));
            }
            Err(_) => std::thread::sleep(Duration::from_millis(10)),
        }
    }
}

fn read_line<R: BufRead>(r: &mut R, max: usize) -> io::Result<Option<String>> {
    let mut buf: Vec<u8> = Vec::new();
    loop {
        let mut b = [0u8; 1];
        let n = match r.read(&mut b) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if b[0] == b'\n' {
            break;
        }
        buf.push(b[0]);
        if buf.len() > max {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
        }
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    match String::from_utf8(buf) {
        Ok(s) => Ok(Some(s)),
        Err(_) => Err(io::Error::new(io::ErrorKind::InvalidData, "bad utf8")),
    }
}

fn handle_conn(stream: TcpStream, ctx: Arc<Ctx>, tx: mpsc::Sender<WriteReq>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(120)));
    let _ = stream.set_nodelay(true);

    let mut reader = BufReader::new(&stream);

    let line = match read_line(&mut reader, 16 * 1024) {
        Ok(Some(l)) => l,
        Ok(None) => return,
        Err(_) => {
            respond(&stream, 400, "Bad Request", "{\"error\":\"bad request\"}");
            return;
        }
    };
    if line.is_empty() {
        return;
    }

    let mut parts = line.split_whitespace();
    let method = parts.next();
    let target = parts.next();
    let version = parts.next();
    if method.is_none() || target.is_none() || version.is_none() || parts.next().is_some() {
        respond(&stream, 400, "Bad Request", "{\"error\":\"bad request\"}");
        return;
    }
    let method = method.unwrap();
    let target = target.unwrap();
    let version = version.unwrap();
    if version != "HTTP/1.0" && version != "HTTP/1.1" {
        respond(&stream, 400, "Bad Request", "{\"error\":\"bad request\"}");
        return;
    }

    let mut content_length: Option<usize> = None;
    let mut expect_continue = false;
    let mut header_count = 0usize;
    loop {
        let h = match read_line(&mut reader, 16 * 1024) {
            Ok(Some(h)) => h,
            Ok(None) => return,
            Err(_) => {
                respond(&stream, 400, "Bad Request", "{\"error\":\"bad request\"}");
                return;
            }
        };
        if h.is_empty() {
            break;
        }
        header_count += 1;
        if header_count > 200 {
            respond(&stream, 400, "Bad Request", "{\"error\":\"bad request\"}");
            return;
        }
        let colon = match h.find(':') {
            Some(i) => i,
            None => {
                respond(&stream, 400, "Bad Request", "{\"error\":\"bad request\"}");
                return;
            }
        };
        let name = h[..colon].trim();
        let value = h[colon + 1..].trim();
        if name.eq_ignore_ascii_case("content-length") {
            match value.parse::<usize>() {
                Ok(v) => content_length = Some(v),
                Err(_) => {
                    respond(&stream, 400, "Bad Request", "{\"error\":\"bad request\"}");
                    return;
                }
            }
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if !value.eq_ignore_ascii_case("identity") {
                respond(&stream, 400, "Bad Request", "{\"error\":\"bad request\"}");
                return;
            }
        } else if name.eq_ignore_ascii_case("expect") {
            if value.eq_ignore_ascii_case("100-continue") {
                expect_continue = true;
            }
        }
    }

    let (path, query) = match target.find('?') {
        Some(i) => (&target[..i], &target[i + 1..]),
        None => (target, ""),
    };

    match path {
        "/put" => {
            if method != "POST" {
                respond(&stream, 405, "Method Not Allowed", "{\"error\":\"method\"}");
                return;
            }
            if expect_continue {
                write_raw(&stream, b"HTTP/1.1 100 Continue\r\n\r\n");
            }
            let body = match read_body(&mut reader, content_length) {
                Ok(b) => b,
                Err(BodyErr::TooBig) => {
                    respond(
                        &stream,
                        413,
                        "Payload Too Large",
                        "{\"error\":\"payload too large\"}",
                    );
                    return;
                }
                Err(BodyErr::Bad) => {
                    respond(&stream, 400, "Bad Request", "{\"error\":\"bad request\"}");
                    return;
                }
            };
            handle_put(&stream, &ctx, &tx, &body);
        }
        "/remove" => {
            if method != "POST" {
                respond(&stream, 405, "Method Not Allowed", "{\"error\":\"method\"}");
                return;
            }
            if expect_continue {
                write_raw(&stream, b"HTTP/1.1 100 Continue\r\n\r\n");
            }
            let body = match read_body(&mut reader, content_length) {
                Ok(b) => b,
                Err(BodyErr::TooBig) => {
                    respond(
                        &stream,
                        413,
                        "Payload Too Large",
                        "{\"error\":\"payload too large\"}",
                    );
                    return;
                }
                Err(BodyErr::Bad) => {
                    respond(&stream, 400, "Bad Request", "{\"error\":\"bad request\"}");
                    return;
                }
            };
            handle_remove(&stream, &ctx, &tx, &body);
        }
        "/since" => {
            if method != "GET" {
                respond(&stream, 405, "Method Not Allowed", "{\"error\":\"method\"}");
                return;
            }
            handle_since(&stream, &ctx, query);
        }
        _ => {
            respond(&stream, 404, "Not Found", "{\"error\":\"not found\"}");
        }
    }
}

enum BodyErr {
    TooBig,
    Bad,
}

fn read_body<R: BufRead>(r: &mut R, cl: Option<usize>) -> Result<Vec<u8>, BodyErr> {
    let n = match cl {
        Some(n) => n,
        None => return Err(BodyErr::Bad),
    };
    if n > MAX_BODY {
        return Err(BodyErr::TooBig);
    }
    let mut buf = vec![0u8; n];
    r.read_exact(&mut buf).map_err(|_| BodyErr::Bad)?;
    Ok(buf)
}

fn obj_str<'a>(o: &'a [(String, Json)], k: &str) -> Option<&'a str> {
    o.iter()
        .rev()
        .find(|(kk, _)| kk.as_str() == k)
        .and_then(|(_, v)| match v {
            Json::Str(s) => Some(s.as_str()),
            _ => None,
        })
}

fn handle_put(stream: &TcpStream, _ctx: &Ctx, tx: &mpsc::Sender<WriteReq>, body: &[u8]) {
    let v = match json::parse(body) {
        Ok(v) => v,
        Err(_) => {
            respond(stream, 400, "Bad Request", "{\"error\":\"bad request\"}");
            return;
        }
    };
    let obj = match v {
        Json::Obj(o) => o,
        _ => {
            respond(stream, 400, "Bad Request", "{\"error\":\"bad request\"}");
            return;
        }
    };
    let id = match obj_str(&obj, "id") {
        Some(s) => s,
        None => {
            respond(stream, 400, "Bad Request", "{\"error\":\"bad request\"}");
            return;
        }
    };
    let key = match obj_str(&obj, "key") {
        Some(s) => s,
        None => {
            respond(stream, 400, "Bad Request", "{\"error\":\"bad request\"}");
            return;
        }
    };
    let data = match obj_str(&obj, "data") {
        Some(s) => s,
        None => {
            respond(stream, 400, "Bad Request", "{\"error\":\"bad request\"}");
            return;
        }
    };
    if id.is_empty() || id.chars().count() > 200 {
        respond(stream, 400, "Bad Request", "{\"error\":\"bad request\"}");
        return;
    }
    if key.is_empty() || key.chars().count() > 200 {
        respond(stream, 400, "Bad Request", "{\"error\":\"bad request\"}");
        return;
    }
    if data.chars().count() > 32768 {
        respond(
            stream,
            413,
            "Payload Too Large",
            "{\"error\":\"payload too large\"}",
        );
        return;
    }
    submit(
        stream,
        tx,
        0,
        id.to_string(),
        key.to_string(),
        data.to_string(),
    );
}

fn handle_remove(stream: &TcpStream, _ctx: &Ctx, tx: &mpsc::Sender<WriteReq>, body: &[u8]) {
    let v = match json::parse(body) {
        Ok(v) => v,
        Err(_) => {
            respond(stream, 400, "Bad Request", "{\"error\":\"bad request\"}");
            return;
        }
    };
    let obj = match v {
        Json::Obj(o) => o,
        _ => {
            respond(stream, 400, "Bad Request", "{\"error\":\"bad request\"}");
            return;
        }
    };
    let id = match obj_str(&obj, "id") {
        Some(s) => s,
        None => {
            respond(stream, 400, "Bad Request", "{\"error\":\"bad request\"}");
            return;
        }
    };
    let key = match obj_str(&obj, "key") {
        Some(s) => s,
        None => {
            respond(stream, 400, "Bad Request", "{\"error\":\"bad request\"}");
            return;
        }
    };
    if id.is_empty() || id.chars().count() > 200 {
        respond(stream, 400, "Bad Request", "{\"error\":\"bad request\"}");
        return;
    }
    if key.is_empty() || key.chars().count() > 200 {
        respond(stream, 400, "Bad Request", "{\"error\":\"bad request\"}");
        return;
    }
    submit(stream, tx, 1, id.to_string(), key.to_string(), String::new());
}

// Constructs a one-shot channel for the request and waits for the writer.
fn submit(
    stream: &TcpStream,
    tx: &mpsc::Sender<WriteReq>,
    op: u8,
    id: String,
    key: String,
    data: String,
) {
    let (rtx, rrx) = mpsc::sync_channel::<Out>(1);
    let req = WriteReq {
        op,
        id,
        key,
        data,
        resp: rtx,
    };
    if tx.send(req).is_err() {
        respond(
            stream,
            500,
            "Internal Server Error",
            "{\"error\":\"internal\"}",
        );
        return;
    }
    match rrx.recv() {
        Ok(out) => send_out(stream, out),
        Err(_) => respond(
            stream,
            500,
            "Internal Server Error",
            "{\"error\":\"internal\"}",
        ),
    }
}

fn send_out(stream: &TcpStream, out: Out) {
    match out {
        Out::Ok(n) => respond(stream, 200, "OK", &format!("{{\"n\":{}}}", n)),
        Out::Conflict => respond(stream, 409, "Conflict", "{\"error\":\"conflict\"}"),
        Out::NotFound => respond(stream, 404, "Not Found", "{\"error\":\"not found\"}"),
        Out::Full => respond(
            stream,
            507,
            "Insufficient Storage",
            "{\"error\":\"insufficient storage\"}",
        ),
        Out::Error => respond(
            stream,
            500,
            "Internal Server Error",
            "{\"error\":\"internal\"}",
        ),
    }
}

fn handle_since(stream: &TcpStream, ctx: &Ctx, query: &str) {
    let mut n_val: Option<&str> = None;
    let mut limit_val: Option<&str> = None;
    let mut wait_val: Option<&str> = None;
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.find('=') {
            Some(i) => (&pair[..i], &pair[i + 1..]),
            None => (pair, ""),
        };
        match k {
            "n" => n_val = Some(v),
            "limit" => limit_val = Some(v),
            "wait_ms" => wait_val = Some(v),
            _ => {}
        }
    }

    let n = match n_val.and_then(|v| v.parse::<u64>().ok()) {
        Some(n) => n,
        None => {
            respond(stream, 400, "Bad Request", "{\"error\":\"bad request\"}");
            return;
        }
    };
    let limit = match limit_val {
        None => 100u64,
        Some(v) => match v.parse::<u64>() {
            Ok(x) if x >= 1 && x <= 1000 => x,
            _ => {
                respond(stream, 400, "Bad Request", "{\"error\":\"bad request\"}");
                return;
            }
        },
    };
    let wait_ms = match wait_val {
        None => 0u64,
        Some(v) => match v.parse::<u64>() {
            Ok(x) if x <= 30000 => x,
            _ => {
                respond(stream, 400, "Bad Request", "{\"error\":\"bad request\"}");
                return;
            }
        },
    };

    let committed = match ctx.shared.wait_snapshot(n, wait_ms) {
        Some(c) => c,
        None => {
            respond(stream, 410, "Gone", "{\"error\":\"gone\"}");
            return;
        }
    };

    let from_n = n.saturating_add(1);
    let to_n = committed.min(n.saturating_add(limit));

    let mut w = BufWriter::with_capacity(64 * 1024, stream);
    let head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
    if w.write_all(head.as_bytes()).is_err() {
        return;
    }
    if write_chunk(&mut w, b"{\"changes\":[").is_err() {
        return;
    }

    if from_n <= to_n {
        let block = ((from_n - 1) / store::CHECKPOINT_EVERY) as usize;
        let (start_off, start_n) = ctx.shared.checkpoint(block).unwrap_or((0, 1));
        let mut first = true;
        let res = store::scan_from(
            &*ctx.log_read,
            start_off,
            start_n,
            from_n,
            to_n,
            |ch| {
                let mut s = String::new();
                if !first {
                    s.push(',');
                }
                first = false;
                s.push_str("{\"n\":");
                s.push_str(&ch.n.to_string());
                s.push_str(",\"id\":");
                json::escape_into(&ch.id, &mut s);
                if ch.op == 0 {
                    s.push_str(",\"op\":\"put\",\"data\":");
                    json::escape_into(&ch.data, &mut s);
                } else {
                    s.push_str(",\"op\":\"remove\"");
                }
                s.push('}');
                write_chunk(&mut w, s.as_bytes())
            },
        );
        if res.is_err() {
            // Abort the chunked body; the client sees a truncated response.
            return;
        }
    }

    let suffix = format!("],\"last\":{}}}", committed);
    if write_chunk(&mut w, suffix.as_bytes()).is_err() {
        return;
    }
    let _ = w.write_all(b"0\r\n\r\n");
    let _ = w.flush();
}

fn write_chunk<W: Write>(w: &mut W, data: &[u8]) -> io::Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    write!(w, "{:x}\r\n", data.len())?;
    w.write_all(data)?;
    w.write_all(b"\r\n")
}

fn write_raw(stream: &TcpStream, data: &[u8]) {
    let mut s = stream;
    let _ = s.write_all(data);
}

fn respond(stream: &TcpStream, status: u16, reason: &str, body: &str) {
    let mut out = String::with_capacity(body.len() + 128);
    out.push_str("HTTP/1.1 ");
    out.push_str(&status.to_string());
    out.push(' ');
    out.push_str(reason);
    out.push_str("\r\nContent-Type: application/json\r\nContent-Length: ");
    out.push_str(&body.len().to_string());
    out.push_str("\r\nConnection: close\r\n\r\n");
    out.push_str(body);
    let mut s = stream;
    let _ = s.write_all(out.as_bytes());
    let _ = s.flush();
}
