//! Minimal HTTP/1.1 server: one thread per connection, keep-alive, timeouts.

use std::fmt::Write as FmtWrite;
use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use crate::store::{self, Reply, Shared, SinceErr, WriteReq, OP_PUT, OP_REMOVE};

const MAX_HEAD: usize = 16 * 1024;
const MAX_BODY: usize = 1 << 20;
const MAX_DISCARD: u64 = 64 << 20;
const MAX_LINE: usize = 8 * 1024;
const REQ_DEADLINE: Duration = Duration::from_secs(30);
const IDLE_LIMIT: Duration = Duration::from_secs(120);
const MAX_DATA_CHARS: usize = 32768;
const MAX_NAME_CHARS: usize = 200;

enum ReadErr {
    Close,
    Respond(u16, &'static str),
}

struct Request {
    method: String,
    path: String,
    query: String,
    body: Vec<u8>,
    close: bool,
}

struct Resp {
    status: u16,
    body: String,
    allow: Option<&'static str>,
}

impl Resp {
    fn json(status: u16, body: String) -> Resp {
        Resp { status, body, allow: None }
    }
    fn error(status: u16, msg: &str) -> Resp {
        Resp::json(status, format!("{{\"error\":{}}}", json_str(msg)))
    }
    fn method(allow: &'static str) -> Resp {
        Resp {
            status: 405,
            body: "{\"error\":\"method not allowed\"}".to_string(),
            allow: Some(allow),
        }
    }
}

fn json_str(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        410 => "Gone",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        507 => "Insufficient Storage",
        _ => "Unknown",
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

fn bad() -> ReadErr {
    ReadErr::Respond(400, "bad request")
}

struct Conn {
    s: TcpStream,
    buf: Vec<u8>,
    started: Option<Instant>,
    idle_since: Instant,
}

impl Conn {
    /// Reads at least one more byte into `buf`.
    fn more(&mut self) -> Result<(), ReadErr> {
        let mut tmp = [0u8; 16384];
        loop {
            match self.s.read(&mut tmp) {
                Ok(0) => return Err(ReadErr::Close),
                Ok(k) => {
                    self.buf.extend_from_slice(&tmp[..k]);
                    match self.started {
                        None => self.started = Some(Instant::now()),
                        Some(t) => {
                            if t.elapsed() > REQ_DEADLINE {
                                return Err(ReadErr::Close);
                            }
                        }
                    }
                    return Ok(());
                }
                Err(e) => match e.kind() {
                    ErrorKind::Interrupted => continue,
                    ErrorKind::WouldBlock | ErrorKind::TimedOut => match self.started {
                        Some(t) => {
                            if t.elapsed() > REQ_DEADLINE {
                                return Err(ReadErr::Close);
                            }
                        }
                        None => {
                            if self.idle_since.elapsed() > IDLE_LIMIT {
                                return Err(ReadErr::Close);
                            }
                        }
                    },
                    _ => return Err(ReadErr::Close),
                },
            }
        }
    }

    fn send_continue(&mut self) -> Result<(), ReadErr> {
        self.s
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .map_err(|_| ReadErr::Close)
    }

    fn read_line(&mut self) -> Result<String, ReadErr> {
        loop {
            if let Some(i) = find(&self.buf, b"\r\n") {
                let line = String::from_utf8_lossy(&self.buf[..i]).into_owned();
                self.buf.drain(..i + 2);
                return Ok(line);
            }
            if self.buf.len() > MAX_LINE {
                return Err(bad());
            }
            self.more()?;
        }
    }

    fn discard(&mut self, mut left: u64) -> Result<(), ReadErr> {
        loop {
            let k = (self.buf.len() as u64).min(left) as usize;
            self.buf.drain(..k);
            left -= k as u64;
            if left == 0 {
                return Ok(());
            }
            self.more()?;
        }
    }

    fn read_chunked(&mut self) -> Result<Vec<u8>, ReadErr> {
        let mut body = Vec::new();
        loop {
            let line = self.read_line()?;
            let size_str = line.split(';').next().unwrap_or("").trim();
            let size = match usize::from_str_radix(size_str, 16) {
                Ok(s) => s,
                Err(_) => return Err(bad()),
            };
            if size == 0 {
                loop {
                    let l = self.read_line()?;
                    if l.is_empty() {
                        break;
                    }
                }
                return Ok(body);
            }
            if size > MAX_BODY - body.len() {
                return Err(ReadErr::Respond(413, "request body too large"));
            }
            while self.buf.len() < size + 2 {
                self.more()?;
            }
            if &self.buf[size..size + 2] != b"\r\n" {
                return Err(bad());
            }
            body.extend_from_slice(&self.buf[..size]);
            self.buf.drain(..size + 2);
        }
    }

    fn read_request(&mut self) -> Result<Request, ReadErr> {
        self.idle_since = Instant::now();
        self.started = if self.buf.is_empty() {
            None
        } else {
            Some(Instant::now())
        };
        let head_end = loop {
            if let Some(i) = find(&self.buf, b"\r\n\r\n") {
                break i + 4;
            }
            if self.buf.len() > MAX_HEAD {
                return Err(ReadErr::Respond(431, "headers too large"));
            }
            self.more()?;
        };
        let head = match String::from_utf8(self.buf[..head_end].to_vec()) {
            Ok(h) => h,
            Err(_) => return Err(bad()),
        };
        self.buf.drain(..head_end);

        let mut lines = head.split("\r\n");
        let reqline = lines.next().unwrap_or("");
        let mut parts = reqline.split(' ');
        let method = parts.next().unwrap_or("");
        let target = parts.next().unwrap_or("");
        let version = parts.next().unwrap_or("");
        if parts.next().is_some() || method.is_empty() || target.is_empty() || !version.starts_with("HTTP/1.") {
            return Err(bad());
        }

        let mut content_length: Option<u64> = None;
        let mut chunked = false;
        let mut conn_close = false;
        let mut conn_keep = false;
        let mut expect_continue = false;
        for line in lines {
            if line.is_empty() {
                continue;
            }
            let (name, value) = match line.split_once(':') {
                Some(x) => x,
                None => return Err(bad()),
            };
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim();
            let lower = value.to_ascii_lowercase();
            match name.as_str() {
                "content-length" => {
                    let v = match value.parse::<u64>() {
                        Ok(v) => v,
                        Err(_) => return Err(bad()),
                    };
                    if let Some(c) = content_length {
                        if c != v {
                            return Err(bad());
                        }
                    }
                    content_length = Some(v);
                }
                "transfer-encoding" => {
                    if lower.contains("chunked") {
                        chunked = true;
                    }
                }
                "connection" => {
                    if lower.contains("close") {
                        conn_close = true;
                    }
                    if lower.contains("keep-alive") {
                        conn_keep = true;
                    }
                }
                "expect" => {
                    if lower.contains("100-continue") {
                        expect_continue = true;
                    }
                }
                _ => {}
            }
        }
        let close = conn_close || (version == "HTTP/1.0" && !conn_keep);
        let (path, query) = match target.split_once('?') {
            Some((p, q)) => (p, q),
            None => (target, ""),
        };

        let body = if chunked {
            if expect_continue {
                self.send_continue()?;
            }
            self.read_chunked()?
        } else {
            let cl = content_length.unwrap_or(0);
            if cl > MAX_BODY as u64 {
                if !expect_continue && cl <= MAX_DISCARD {
                    let _ = self.discard(cl);
                }
                return Err(ReadErr::Respond(413, "request body too large"));
            }
            let cl = cl as usize;
            if expect_continue && self.buf.len() < cl {
                self.send_continue()?;
            }
            while self.buf.len() < cl {
                self.more()?;
            }
            self.buf.drain(..cl).collect()
        };

        Ok(Request {
            method: method.to_string(),
            path: path.to_string(),
            query: query.to_string(),
            body,
            close,
        })
    }
}

fn write_response(s: &mut TcpStream, resp: &Resp, close: bool) -> std::io::Result<()> {
    let mut out = String::with_capacity(resp.body.len() + 200);
    let _ = write!(
        out,
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        resp.status,
        reason(resp.status),
        resp.body.len()
    );
    if let Some(a) = resp.allow {
        let _ = write!(out, "Allow: {}\r\n", a);
    }
    if close {
        out.push_str("Connection: close\r\n");
    }
    out.push_str("\r\n");
    out.push_str(&resp.body);
    s.write_all(out.as_bytes())?;
    s.flush()
}

pub fn serve(s: TcpStream, shared: Arc<Shared>, tx: mpsc::Sender<WriteReq>) {
    let _ = s.set_nodelay(true);
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(30)));
    let mut c = Conn {
        s,
        buf: Vec::new(),
        started: None,
        idle_since: Instant::now(),
    };
    loop {
        match c.read_request() {
            Ok(req) => {
                let resp = route(&req, &shared, &tx);
                if write_response(&mut c.s, &resp, req.close).is_err() || req.close {
                    return;
                }
            }
            Err(ReadErr::Close) => return,
            Err(ReadErr::Respond(code, msg)) => {
                let _ = write_response(&mut c.s, &Resp::error(code, msg), true);
                return;
            }
        }
    }
}

fn route(req: &Request, shared: &Shared, tx: &mpsc::Sender<WriteReq>) -> Resp {
    match req.path.as_str() {
        "/put" => {
            if req.method != "POST" {
                Resp::method("POST")
            } else {
                do_write(req, tx, OP_PUT)
            }
        }
        "/remove" => {
            if req.method != "POST" {
                Resp::method("POST")
            } else {
                do_write(req, tx, OP_REMOVE)
            }
        }
        "/since" => {
            if req.method != "GET" {
                Resp::method("GET")
            } else {
                do_since(req, shared)
            }
        }
        _ => Resp::error(404, "not found"),
    }
}

fn name_field(v: Option<&serde_json::Value>) -> Option<String> {
    let s = v?.as_str()?;
    if s.is_empty() || s.chars().count() > MAX_NAME_CHARS {
        return None;
    }
    Some(s.to_string())
}

fn do_write(req: &Request, tx: &mpsc::Sender<WriteReq>, op: u8) -> Resp {
    let v: serde_json::Value = match serde_json::from_slice(&req.body) {
        Ok(v) => v,
        Err(_) => return Resp::error(400, "invalid json"),
    };
    let obj = match v.as_object() {
        Some(o) => o,
        None => return Resp::error(400, "expected an object"),
    };
    let id = match name_field(obj.get("id")) {
        Some(s) => s,
        None => return Resp::error(400, "invalid id"),
    };
    let key = match name_field(obj.get("key")) {
        Some(s) => s,
        None => return Resp::error(400, "invalid key"),
    };
    let data = if op == OP_PUT {
        match obj.get("data").and_then(|d| d.as_str()) {
            Some(d) => d.to_string(),
            None => return Resp::error(400, "invalid data"),
        }
    } else {
        String::new()
    };
    if data.chars().count() > MAX_DATA_CHARS {
        return Resp::error(413, "data too long");
    }
    let (rtx, rrx) = mpsc::channel();
    let wr = WriteReq {
        op,
        id,
        key,
        data,
        reply: rtx,
    };
    if tx.send(wr).is_err() {
        return Resp::error(500, "writer unavailable");
    }
    match rrx.recv() {
        Ok(Reply::Ok(n)) => Resp::json(200, format!("{{\"n\":{}}}", n)),
        Ok(Reply::NotFound) => Resp::error(404, "no such id"),
        Ok(Reply::Conflict) => Resp::error(409, "key used for a different request"),
        Ok(Reply::Full) => Resp::error(507, "disk full"),
        Ok(Reply::Error) | Err(_) => Resp::error(500, "internal error"),
    }
}

fn do_since(req: &Request, shared: &Shared) -> Resp {
    let mut n: Option<u64> = None;
    let mut limit: u64 = 100;
    let mut wait_ms: u64 = 0;
    for part in req.query.split('&') {
        if part.is_empty() {
            continue;
        }
        let (k, v) = part.split_once('=').unwrap_or((part, ""));
        let parsed = match k {
            "n" | "limit" | "wait_ms" => match v.parse::<u64>() {
                Ok(x) => x,
                Err(_) => return Resp::error(400, "bad number"),
            },
            _ => continue,
        };
        match k {
            "n" => n = Some(parsed),
            "limit" => {
                if !(1..=1000).contains(&parsed) {
                    return Resp::error(400, "limit out of range");
                }
                limit = parsed;
            }
            _ => {
                if parsed > 30000 {
                    return Resp::error(400, "wait_ms out of range");
                }
                wait_ms = parsed;
            }
        }
    }
    let n = match n {
        Some(n) => n,
        None => return Resp::error(400, "n is required"),
    };
    match store::since(shared, n, limit, wait_ms) {
        Ok((recs, last)) => {
            let mut out = String::from("{\"changes\":[");
            for (i, r) in recs.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                let opname = if r.op == OP_PUT { "put" } else { "remove" };
                let _ = write!(
                    out,
                    "{{\"n\":{},\"id\":{},\"op\":\"{}\"",
                    r.n,
                    json_str(&r.id),
                    opname
                );
                if r.op == OP_PUT {
                    out.push_str(",\"data\":");
                    out.push_str(&json_str(&r.data));
                }
                out.push('}');
            }
            let _ = write!(out, "],\"last\":{}}}", last);
            Resp::json(200, out)
        }
        Err(SinceErr::Gone) => Resp::error(410, "n is beyond the feed"),
        Err(SinceErr::Io) => Resp::error(500, "read error"),
    }
}
