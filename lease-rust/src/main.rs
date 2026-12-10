// Lease service: decides who holds each camera. Std-only HTTP/1.1 server with a
// durable append-only log in $DATA_DIR. State survives kill -9 because every
// operation answered 200 is fsynced to the log before the response is sent.
// The HTTP reader is deliberately forgiving: CRLF or bare-LF lines, chunked
// bodies, Expect: 100-continue, absolute-form or version-less request lines.
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_BODY: usize = 65_536;
const HEADER_CAP: usize = 65_536;
const MAX_TTL: i128 = 86_400_000;
const MAX_FIELD: usize = 200;

// ---------------- tiny JSON ----------------

#[derive(Debug, Clone, PartialEq)]
enum JV {
    Str(String),
    Int(i128),
    Float,
    Bool,
    Null,
    Discard,
}

fn json_escape(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn esc(s: &str) -> String {
    let mut o = String::new();
    json_escape(s, &mut o);
    o
}

struct P<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> P<'a> {
    fn new(s: &'a str) -> Self {
        P { b: s.as_bytes(), i: 0 }
    }
    fn ws(&mut self) {
        while self.i < self.b.len()
            && (self.b[self.i] == b' ' || self.b[self.i] == b'\t' || self.b[self.i] == b'\r' || self.b[self.i] == b'\n')
        {
            self.i += 1;
        }
    }
    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }
    fn object(&mut self) -> Option<HashMap<String, JV>> {
        self.ws();
        if self.peek()? != b'{' {
            return None;
        }
        self.i += 1;
        let mut m = HashMap::new();
        self.ws();
        if self.peek()? == b'}' {
            self.i += 1;
            return Some(m);
        }
        loop {
            self.ws();
            if self.peek()? != b'"' {
                return None;
            }
            let k = self.string()?;
            self.ws();
            if self.peek()? != b':' {
                return None;
            }
            self.i += 1;
            let v = self.value()?;
            m.insert(k, v);
            self.ws();
            match self.peek()? {
                b',' => self.i += 1,
                b'}' => {
                    self.i += 1;
                    return Some(m);
                }
                _ => return None,
            }
        }
    }
    fn string(&mut self) -> Option<String> {
        if self.peek()? != b'"' {
            return None;
        }
        self.i += 1;
        let mut out = String::new();
        loop {
            let c = *self.b.get(self.i)?;
            self.i += 1;
            match c {
                b'"' => return Some(out),
                b'\\' => {
                    let e = *self.b.get(self.i)?;
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            let mut cp = hi;
                            if (0xD800..0xDC00).contains(&hi) {
                                if *self.b.get(self.i)? != b'\\' || *self.b.get(self.i + 1)? != b'u' {
                                    return None;
                                }
                                self.i += 2;
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return None;
                                }
                                cp = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                            } else if (0xDC00..0xE000).contains(&hi) {
                                return None;
                            }
                            out.push(char::from_u32(cp)?);
                        }
                        _ => return None,
                    }
                }
                c if c < 0x20 => return None,
                c => {
                    let len = if c < 0x80 {
                        1
                    } else if c >> 5 == 0b110 {
                        2
                    } else if c >> 4 == 0b1110 {
                        3
                    } else if c >> 3 == 0b11110 {
                        4
                    } else {
                        return None
                    };
                    self.i -= 1;
                    let slice = self.b.get(self.i..self.i + len)?;
                    out.push_str(std::str::from_utf8(slice).ok()?);
                    self.i += len;
                }
            }
        }
    }
    fn hex4(&mut self) -> Option<u32> {
        let s = self.b.get(self.i..self.i + 4)?;
        let mut v: u32 = 0;
        for &c in s {
            let d = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => return None,
            };
            v = v * 16 + d as u32;
        }
        self.i += 4;
        Some(v)
    }
    fn value(&mut self) -> Option<JV> {
        // Skip whitespace between ':' and the value. Clients like Python's
        // json.dumps emit `{"k": v}` with a space after every colon; without
        // this the whole body fails to parse and every POST gets a 400.
        self.ws();
        match self.peek()? {
            b'"' => self.string().map(JV::Str),
            b'{' | b'[' => {
                self.skip_nested()?;
                Some(JV::Discard)
            }
            b't' => self.lit("true").map(|_| JV::Bool),
            b'f' => self.lit("false").map(|_| JV::Bool),
            b'n' => self.lit("null").map(|_| JV::Null),
            _ => self.number(),
        }
    }
    fn lit(&mut self, w: &str) -> Option<()> {
        if self.b.len() >= self.i + w.len() && &self.b[self.i..self.i + w.len()] == w.as_bytes() {
            self.i += w.len();
            Some(())
        } else {
            None
        }
    }
    fn number(&mut self) -> Option<JV> {
        let start = self.i;
        if self.peek()? == b'-' {
            self.i += 1;
        }
        let ds = self.i;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.i += 1;
        }
        if self.i == ds {
            self.i = start;
            return None;
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.i += 1;
            let ds = self.i;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.i += 1;
            }
            if self.i == ds {
                return None;
            }
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            is_float = true;
            self.i += 1;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                self.i += 1;
            }
            let ds = self.i;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.i += 1;
            }
            if self.i == ds {
                return None;
            }
        }
        if is_float {
            Some(JV::Float)
        } else {
            let txt = std::str::from_utf8(&self.b[start..self.i]).ok()?;
            Some(JV::Int(txt.parse::<i128>().ok()?))
        }
    }
    fn skip_nested(&mut self) -> Option<()> {
        let mut depth = 0usize;
        let mut in_str = false;
        while let Some(c) = self.peek() {
            self.i += 1;
            if in_str {
                if c == b'\\' {
                    self.i += 1;
                } else if c == b'"' {
                    in_str = false;
                }
                continue;
            }
            match c {
                b'"' => in_str = true,
                b'{' | b'[' => depth += 1,
                b'}' | b']' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return Some(());
                    }
                }
                _ => {}
            }
        }
        None
    }
}

fn parse_object(s: &str) -> Option<HashMap<String, JV>> {
    let s = s.strip_prefix('\u{feff}').unwrap_or(s); // tolerate a UTF-8 BOM
    let mut p = P::new(s);
    let m = p.object()?;
    p.ws();
    if p.i != p.b.len() {
        return None;
    }
    Some(m)
}

fn get_str<'x>(m: &'x HashMap<String, JV>, k: &str) -> Option<&'x str> {
    match m.get(k) {
        Some(JV::Str(s)) => Some(s.as_str()),
        _ => None,
    }
}

fn valid_field(s: &str) -> bool {
    !s.is_empty() && s.chars().count() <= MAX_FIELD
}

fn get_ttl(m: &HashMap<String, JV>) -> Option<u64> {
    match m.get("ttl_ms") {
        Some(JV::Int(v)) if *v >= 1 && *v <= MAX_TTL => Some(*v as u64),
        _ => None,
    }
}

fn get_token(m: &HashMap<String, JV>) -> Option<u64> {
    match m.get("token") {
        Some(JV::Int(v)) if *v >= 1 && *v <= u64::MAX as i128 => Some(*v as u64),
        _ => None,
    }
}

// ---------------- durable store ----------------

#[derive(Debug, Clone, PartialEq)]
struct Lease {
    holder: String,
    token: u64,
    expires_ms: u64,
}

struct Store {
    leases: HashMap<String, Lease>,
    max_token: HashMap<String, u64>,
    log: File,
}

fn record_line(t: &str, c: &str, h: Option<&str>, tok: u64, e: Option<u64>) -> String {
    let mut s = String::new();
    s.push_str("{\"t\":\"");
    s.push_str(t);
    s.push('"');
    s.push_str(",\"c\":");
    json_escape(c, &mut s);
    if let Some(h) = h {
        s.push_str(",\"h\":");
        json_escape(h, &mut s);
    }
    s.push_str(&format!(",\"tok\":{}", tok));
    if let Some(e) = e {
        s.push_str(&format!(",\"e\":{}", e));
    }
    s.push('}');
    s
}

fn apply(
    leases: &mut HashMap<String, Lease>,
    max_token: &mut HashMap<String, u64>,
    rec: &HashMap<String, JV>,
) {
    let t = match rec.get("t") {
        Some(JV::Str(s)) => s.clone(),
        _ => return,
    };
    let c = match rec.get("c") {
        Some(JV::Str(s)) => s.clone(),
        _ => return,
    };
    let tok = match rec.get("tok") {
        Some(JV::Int(v)) if *v >= 1 && *v <= u64::MAX as i128 => *v as u64,
        _ => return,
    };
    let e = match rec.get("e") {
        Some(JV::Int(v)) if *v >= 0 && *v <= u64::MAX as i128 => Some(*v as u64),
        _ => None,
    };
    match t.as_str() {
        "a" => {
            let h = match rec.get("h") {
                Some(JV::Str(s)) => s.clone(),
                _ => return,
            };
            let ex = match e {
                Some(ex) => ex,
                None => return,
            };
            let m = max_token.entry(c.clone()).or_insert(0);
            if tok > *m {
                *m = tok;
            }
            leases.insert(c, Lease { holder: h, token: tok, expires_ms: ex });
        }
        "r" => {
            if let Some(l) = leases.get_mut(&c) {
                if l.token == tok {
                    if let Some(ex) = e {
                        l.expires_ms = ex;
                    }
                }
            }
        }
        "x" => {
            let m = max_token.entry(c.clone()).or_insert(0);
            if tok > *m {
                *m = tok;
            }
            if leases.get(&c).map(|l| l.token) == Some(tok) {
                leases.remove(&c);
            }
        }
        _ => {}
    }
}

impl Store {
    fn open(dir: &Path) -> std::io::Result<Store> {
        let log_path = dir.join("state.log");
        let mut leases = HashMap::new();
        let mut max_token = HashMap::new();
        if let Ok(bytes) = fs::read(&log_path) {
            let text = String::from_utf8_lossy(&bytes);
            let mut lines: Vec<&str> = text.split('\n').collect();
            if !text.ends_with('\n') {
                lines.pop(); // torn tail from a crash: never a complete record
            }
            for t in lines.iter().map(|l| l.trim()) {
                if t.is_empty() {
                    continue;
                }
                if let Some(rec) = parse_object(t) {
                    apply(&mut leases, &mut max_token, &rec);
                }
            }
        }
        // Compact: rewrite the log as a snapshot so it stays small across restarts.
        // tmp + fsync + rename + dir fsync, so a crash never loses the previous log.
        let mut snap = String::new();
        for (c, l) in &leases {
            snap.push_str(&record_line("a", c, Some(&l.holder), l.token, Some(l.expires_ms)));
            snap.push('\n');
        }
        for (c, tok) in &max_token {
            if !leases.contains_key(c) {
                snap.push_str(&record_line("x", c, None, *tok, None));
                snap.push('\n');
            }
        }
        let tmp = dir.join("state.log.tmp");
        let mut f = File::create(&tmp)?;
        f.write_all(snap.as_bytes())?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, &log_path)?;
        if let Ok(d) = File::open(dir) {
            let _ = d.sync_all(); // make the rename durable
        }
        let log = OpenOptions::new().append(true).open(&log_path)?;
        Ok(Store { leases, max_token, log })
    }

    fn append(&mut self, line: &str) -> std::io::Result<()> {
        self.log.write_all(line.as_bytes())?;
        self.log.write_all(b"\n")?;
        self.log.sync_all()
    }

    fn acquire(&mut self, c: &str, h: &str, ttl: u64, now: u64) -> std::io::Result<Result<u64, String>> {
        if let Some(l) = self.leases.get(c) {
            if l.expires_ms > now {
                return Ok(Err(l.holder.clone()));
            }
        }
        let tok = self.max_token.get(c).copied().unwrap_or(0) + 1;
        let ex = now + ttl;
        self.append(&record_line("a", c, Some(h), tok, Some(ex)))?;
        self.leases.insert(c.to_string(), Lease { holder: h.to_string(), token: tok, expires_ms: ex });
        self.max_token.insert(c.to_string(), tok);
        Ok(Ok(tok))
    }

    fn renew(&mut self, c: &str, h: &str, tok: u64, ttl: u64, now: u64) -> std::io::Result<bool> {
        let ok = matches!(self.leases.get(c), Some(l) if l.token == tok && l.holder == h && l.expires_ms > now);
        if !ok {
            return Ok(false);
        }
        let ex = now + ttl;
        self.append(&record_line("r", c, None, tok, Some(ex)))?;
        self.leases.get_mut(c).unwrap().expires_ms = ex;
        Ok(true)
    }

    fn release(&mut self, c: &str, h: &str, tok: u64, now: u64) -> std::io::Result<bool> {
        let ok = matches!(self.leases.get(c), Some(l) if l.token == tok && l.holder == h && l.expires_ms > now);
        if !ok {
            return Ok(false);
        }
        self.append(&record_line("x", c, None, tok, None))?;
        self.leases.remove(c);
        Ok(true)
    }

    fn get(&self, c: &str, now: u64) -> Option<(String, u64)> {
        self.leases.get(c).filter(|l| l.expires_ms > now).map(|l| (l.holder.clone(), l.token))
    }

    fn write_ok(&self, c: &str, tok: u64) -> bool {
        self.max_token.get(c) == Some(&tok)
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

// ---------------- HTTP ----------------

/// Position just after the header block (an empty line), accepting CRLF or bare LF.
fn find_hdr_end(b: &[u8]) -> Option<usize> {
    let mut start = 0usize;
    for i in 0..b.len() {
        if b[i] == b'\n' {
            let content_end = if i > start && b[i - 1] == b'\r' { i - 1 } else { i };
            if content_end == start {
                return Some(i + 1);
            }
            start = i + 1;
        }
    }
    None
}

fn err400() -> (u16, String) {
    (400, "{}".to_string())
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Content Too Large",
        _ => "Internal Server Error",
    }
}

fn respond(s: &mut TcpStream, status: u16, body: &str) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status,
        reason(status),
        body.len()
    );
    s.write_all(head.as_bytes())?;
    s.write_all(body.as_bytes())
}

fn hexval(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn percent_decode(v: &str) -> Option<String> {
    let b = v.as_bytes();
    let mut out: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                if i + 3 > b.len() {
                    return None;
                }
                let h1 = hexval(b[i + 1])?;
                let h2 = hexval(b[i + 2])?;
                out.push(h1 * 16 + h2);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

/// Buffered stream: bytes read past what the current parse needs stay in `buf`.
struct Conn {
    s: TcpStream,
    buf: Vec<u8>,
}

impl Conn {
    fn new(s: TcpStream) -> Conn {
        let _ = s.set_read_timeout(Some(Duration::from_secs(30)));
        let _ = s.set_write_timeout(Some(Duration::from_secs(10)));
        Conn { s, buf: Vec::new() }
    }
    fn timeout(&mut self, t: Option<Duration>) {
        let _ = self.s.set_read_timeout(t);
    }
    fn fill(&mut self) -> std::io::Result<usize> {
        let mut tmp = [0u8; 8192];
        let n = self.s.read(&mut tmp)?;
        self.buf.extend_from_slice(&tmp[..n]);
        Ok(n)
    }
    /// One header/chunk-size line, without the line ending. None on clean EOF.
    fn read_line(&mut self, cap: usize) -> std::io::Result<Option<Vec<u8>>> {
        loop {
            if let Some(p) = self.buf.iter().position(|&b| b == b'\n') {
                let mut line: Vec<u8> = self.buf.drain(..=p).collect();
                while line.ends_with(b"\n") || line.ends_with(b"\r") {
                    line.pop();
                }
                return Ok(Some(line));
            }
            if self.buf.len() > cap {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "line too long"));
            }
            if self.fill()? == 0 {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                return Ok(Some(std::mem::take(&mut self.buf))); // EOF mid-line: lenient
            }
        }
    }
    /// Up to n bytes; fewer only on EOF.
    fn read_n(&mut self, n: usize) -> std::io::Result<Vec<u8>> {
        let mut out = Vec::new();
        while out.len() < n {
            if self.buf.is_empty() && self.fill()? == 0 {
                break;
            }
            let take = (n - out.len()).min(self.buf.len());
            out.extend(self.buf.drain(..take));
        }
        Ok(out)
    }
    fn skip_eol(&mut self) -> std::io::Result<()> {
        if self.buf.is_empty() {
            let _ = self.fill()?;
        }
        if self.buf.starts_with(b"\r\n") {
            self.buf.drain(..2);
        } else if self.buf.starts_with(b"\n") {
            self.buf.drain(..1);
        }
        Ok(())
    }
    /// Read on briefly so a still-writing sender can get our reply: used before
    /// answering 413 so the response is not lost in a reset. Never blocks long.
    fn drain_for(&mut self, dur: Duration) {
        let start = Instant::now();
        self.timeout(Some(Duration::from_millis(200)));
        while start.elapsed() < dur {
            match self.fill() {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if self.buf.len() > 1 << 20 {
                        break;
                    }
                }
            }
        }
    }
}

struct Req {
    method: String,
    path: String,
    body: Vec<u8>,
}

fn read_chunked(c: &mut Conn, body: &mut Vec<u8>) -> Result<(), (u16, String)> {
    loop {
        let line = match c.read_line(1024) {
            Ok(Some(l)) => l,
            Ok(None) => break, // EOF: use whatever chunks arrived
            Err(_) => return Err(err400()),
        };
        let hex: Vec<u8> = line.iter().copied().take_while(|&b| b != b';').collect();
        let txt = String::from_utf8_lossy(&hex);
        let size = match usize::from_str_radix(txt.trim(), 16) {
            Ok(s) => s,
            Err(_) => return Err(err400()),
        };
        if size == 0 {
            c.timeout(Some(Duration::from_millis(500)));
            loop {
                match c.read_line(4096) {
                    Ok(Some(l)) if !l.is_empty() => continue,
                    _ => break,
                }
            }
            c.timeout(Some(Duration::from_secs(30)));
            break;
        }
        if body.len() + size > MAX_BODY {
            return Err((413, "{}".to_string()));
        }
        let data = c.read_n(size).map_err(|_| err400())?;
        let short = data.len() < size;
        body.extend_from_slice(&data);
        if short {
            break;
        }
        c.skip_eol().map_err(|_| err400())?;
    }
    Ok(())
}

fn read_request(c: &mut Conn) -> Result<Req, (u16, String)> {
    let hdr_end = loop {
        if let Some(p) = find_hdr_end(&c.buf) {
            break p;
        }
        if c.buf.len() > HEADER_CAP {
            return Err(err400());
        }
        match c.fill() {
            Ok(0) | Err(_) => return Err(err400()),
            Ok(_) => {}
        }
    };
    let head = String::from_utf8_lossy(&c.buf[..hdr_end]).replace("\r\n", "\n");
    c.buf.drain(..hdr_end);
    let mut lines = head.split('\n');
    let reqline = lines.next().unwrap_or("").trim().to_string();
    let mut toks = reqline.split(' ').filter(|t| !t.is_empty());
    let method = toks.next().unwrap_or("").to_string();
    let mut path = toks.next().unwrap_or("").to_string();
    if method.is_empty() || path.is_empty() {
        return Err(err400());
    }
    if let Some(pos) = path.find("://") {
        // absolute-form: http://host[:port]/path?query -> /path?query
        let rest = &path[pos + 3..];
        path = match rest.find('/') {
            Some(i) => rest[i..].to_string(),
            None => "/".to_string(),
        };
    }
    if !path.starts_with('/') {
        return Err(err400());
    }
    let mut cl: Option<u64> = None;
    let mut chunked = false;
    let mut expect = false;
    for l in lines {
        let (k, v) = match l.split_once(':') {
            Some(kv) => kv,
            None => continue, // ignore malformed header lines
        };
        match k.trim().to_ascii_lowercase().as_str() {
            "content-length" => {
                if let Ok(n) = v.trim().parse::<u64>() {
                    cl = Some(n); // last valid value wins
                }
            }
            "transfer-encoding" => {
                if v.to_ascii_lowercase().split(',').any(|t| t.trim() == "chunked") {
                    chunked = true;
                }
            }
            "expect" => {
                if v.to_ascii_lowercase().contains("100-continue") {
                    expect = true;
                }
            }
            _ => {}
        }
    }
    let is_probe = !chunked && cl.is_none() && !method.eq_ignore_ascii_case("GET") && !method.eq_ignore_ascii_case("HEAD");
    let wants_body = chunked || cl.map(|n| n > 0).unwrap_or(false) || is_probe;
    if expect && wants_body {
        let _ = c.s.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
        let _ = c.s.flush();
    }
    if let Some(n) = cl {
        if n > MAX_BODY as u64 {
            c.drain_for(Duration::from_secs(3));
            return Err((413, "{}".to_string()));
        }
    }
    let mut body: Vec<u8> = Vec::new();
    if chunked {
        if let Err(e) = read_chunked(c, &mut body) {
            if e.0 == 413 {
                c.drain_for(Duration::from_secs(2));
            }
            return Err(e);
        }
    } else if let Some(n) = cl {
        body = c.read_n(n as usize).map_err(|_| err400())?;
    } else if is_probe {
        // No Content-Length and not chunked: take what has arrived, then probe
        // briefly for an EOF or more bytes instead of deadlocking.
        loop {
            body.extend(c.buf.drain(..));
            if body.len() > MAX_BODY {
                c.drain_for(Duration::from_secs(2));
                return Err((413, "{}".to_string()));
            }
            c.timeout(Some(Duration::from_secs(1)));
            match c.fill() {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
        c.timeout(Some(Duration::from_secs(30)));
    }
    Ok(Req { method, path, body })
}

/// Decide the answer while holding the store lock only as long as needed: the
/// lock is dropped before anything is written to the socket.
fn decide(req: &Req, store: &Arc<Mutex<Store>>) -> (u16, String) {
    let (route, query): (&str, &str) = match req.path.split_once('?') {
        Some((r, q)) => (r, q),
        None => (&req.path, ""),
    };
    let is_get = req.method.eq_ignore_ascii_case("GET");
    let is_post = req.method.eq_ignore_ascii_case("POST");
    match route {
        "/lease" => {
            if !is_get {
                return (405, "{}".to_string());
            }
            let mut camera: Option<String> = None;
            for pair in query.split('&') {
                if pair.is_empty() {
                    continue;
                }
                let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                if k == "camera" {
                    camera = percent_decode(v);
                    break;
                }
            }
            let camera = match camera {
                Some(c) => c,
                None => return err400(),
            };
            if !valid_field(&camera) {
                return err400();
            }
            let st = match store.lock() {
                Ok(st) => st,
                Err(_) => return (500, "{}".to_string()),
            };
            match st.get(&camera, now_ms()) {
                Some((holder, token)) => (200, format!("{{\"holder\":{},\"token\":{}}}", esc(&holder), token)),
                None => (404, "{}".to_string()),
            }
        }
        "/acquire" | "/renew" | "/release" | "/write" => {
            if !is_post {
                return (405, "{}".to_string());
            }
            let text = String::from_utf8_lossy(&req.body).into_owned();
            let m = match parse_object(&text) {
                Some(m) => m,
                None => return err400(),
            };
            let camera = match get_str(&m, "camera") {
                Some(c) => c.to_string(),
                None => return err400(),
            };
            if !valid_field(&camera) {
                return err400();
            }
            let now = now_ms();
            let mut st = match store.lock() {
                Ok(st) => st,
                Err(_) => return (500, "{}".to_string()),
            };
            match route {
                "/acquire" => {
                    let holder = match get_str(&m, "holder") {
                        Some(h) => h.to_string(),
                        None => return err400(),
                    };
                    if !valid_field(&holder) {
                        return err400();
                    }
                    let ttl = match get_ttl(&m) {
                        Some(t) => t,
                        None => return err400(),
                    };
                    match st.acquire(&camera, &holder, ttl, now) {
                        Ok(Ok(token)) => (200, format!("{{\"token\":{}}}", token)),
                        Ok(Err(h)) => (409, format!("{{\"holder\":{}}}", esc(&h))),
                        Err(_) => (500, "{}".to_string()),
                    }
                }
                "/renew" => {
                    let holder = match get_str(&m, "holder") {
                        Some(h) => h.to_string(),
                        None => return err400(),
                    };
                    if !valid_field(&holder) {
                        return err400();
                    }
                    let token = match get_token(&m) {
                        Some(t) => t,
                        None => return err400(),
                    };
                    let ttl = match get_ttl(&m) {
                        Some(t) => t,
                        None => return err400(),
                    };
                    match st.renew(&camera, &holder, token, ttl, now) {
                        Ok(true) => (200, "{}".to_string()),
                        Ok(false) => (409, "{}".to_string()),
                        Err(_) => (500, "{}".to_string()),
                    }
                }
                "/release" => {
                    let holder = match get_str(&m, "holder") {
                        Some(h) => h.to_string(),
                        None => return err400(),
                    };
                    if !valid_field(&holder) {
                        return err400();
                    }
                    let token = match get_token(&m) {
                        Some(t) => t,
                        None => return err400(),
                    };
                    match st.release(&camera, &holder, token, now) {
                        Ok(true) => (200, "{}".to_string()),
                        Ok(false) => (409, "{}".to_string()),
                        Err(_) => (500, "{}".to_string()),
                    }
                }
                _ => {
                    // /write : token must be the newest token ever issued for this camera.
                    let token = match get_token(&m) {
                        Some(t) => t,
                        None => return err400(),
                    };
                    if st.write_ok(&camera, token) {
                        (200, "{}".to_string())
                    } else {
                        (409, "{}".to_string())
                    }
                }
            }
        }
        _ => (404, "{}".to_string()),
    }
}

fn handle_conn(s: TcpStream, store: Arc<Mutex<Store>>) {
    let mut c = Conn::new(s);
    let out = match read_request(&mut c) {
        Ok(req) => decide(&req, &store),
        Err(e) => e,
    };
    let _ = respond(&mut c.s, out.0, &out.1);
    let _ = c.s.flush();
    let _ = c.s.shutdown(std::net::Shutdown::Write);
}

#[cfg(test)]
fn spawn_server(data_dir: std::path::PathBuf) -> u16 {
    let store = Arc::new(Mutex::new(Store::open(&data_dir).expect("cannot open store")));
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("cannot bind");
    let port = listener.local_addr().expect("addr").port();
    thread::spawn(move || {
        for c in listener.incoming() {
            if let Ok(s) = c {
                let st = store.clone();
                thread::spawn(move || handle_conn(s, st));
            }
        }
    });
    port
}

fn main() {
    let port: u16 = std::env::var("PORT").ok().and_then(|p| p.trim().parse().ok()).unwrap_or(8080);
    let data_dir = std::env::var("DATA_DIR").unwrap_or_else(|_| ".".to_string());
    fs::create_dir_all(&data_dir).expect("cannot create DATA_DIR");
    let store = Arc::new(Mutex::new(Store::open(Path::new(&data_dir)).expect("cannot open store")));
    let mut listeners: Vec<TcpListener> = Vec::new();
    match TcpListener::bind(("127.0.0.1", port)) {
        Ok(l) => listeners.push(l),
        Err(e) => panic!("cannot bind 127.0.0.1:{}: {}", port, e),
    }
    // Also listen on ::1 so clients resolving `localhost` to IPv6 still work.
    if let Ok(l) = TcpListener::bind(("::1", port)) {
        listeners.push(l);
    }
    println!("listening on 127.0.0.1:{}", port);
    let mut handles = Vec::new();
    for l in listeners {
        let st = store.clone();
        handles.push(thread::spawn(move || {
            for c in l.incoming() {
                if let Ok(s) = c {
                    let st = st.clone();
                    thread::spawn(move || handle_conn(s, st));
                }
            }
        }));
    }
    for h in handles {
        let _ = h.join();
    }
}

// ---------------- tests ----------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    static COUNTER: AtomicU32 = AtomicU32::new(0);

    fn tmpdir(tag: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let d = std::env::temp_dir().join(format!("leasetest-{}-{}-{}", tag, std::process::id(), n));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn json_parse() {
        let m = parse_object("{\"camera\":\"a\\\"b\",\"ttl_ms\":5,\"x\":[1,{\"y\":2}],\"f\":1.5,\"t\":true}").unwrap();
        assert_eq!(get_str(&m, "camera"), Some("a\"b"));
        assert_eq!(get_ttl(&m), Some(5));
        assert_eq!(m.get("x"), Some(&JV::Discard));
        assert_eq!(m.get("f"), Some(&JV::Float));
        assert_eq!(m.get("t"), Some(&JV::Bool));
        assert!(parse_object("{}").unwrap().is_empty());
        assert!(parse_object("").is_none());
        assert!(parse_object("nope").is_none());
        assert!(parse_object("{\"a\":1} x").is_none());
        assert!(parse_object("{\"c\":\"\\ud83d\\ude00\"}").unwrap().get("c") == Some(&JV::Str("😀".to_string())));
        assert!(parse_object("\u{feff}{\"a\":1}").is_some()); // BOM tolerated
    }

    fn acq(st: &mut Store, c: &str, h: &str, ttl: u64, now: u64) -> Result<u64, String> {
        st.acquire(c, h, ttl, now).expect("io error")
    }

    #[test]
    fn acquire_conflict_expiry() {
        let d = tmpdir("a1");
        let mut st = Store::open(&d).unwrap();
        assert_eq!(acq(&mut st, "cam", "h1", 1000, 100), Ok(1));
        assert_eq!(acq(&mut st, "cam", "h2", 1000, 200), Err("h1".to_string()));
        // even the same holder gets 409 while it holds
        assert_eq!(acq(&mut st, "cam", "h1", 1000, 200), Err("h1".to_string()));
        // expired: acquired again, token rises
        assert_eq!(acq(&mut st, "cam", "h2", 1000, 2000), Ok(2));
        assert_eq!(st.get("cam", 2500), Some(("h2".to_string(), 2)));
        assert_eq!(st.get("cam", 3000), None); // expiry is absolute
    }

    #[test]
    fn renew_release_write() {
        let d = tmpdir("a2");
        let mut st = Store::open(&d).unwrap();
        st.acquire("c", "h", 1000, 0).unwrap().unwrap();
        assert!(!st.renew("c", "h", 2, 1000, 10).unwrap()); // wrong token
        assert!(!st.renew("c", "other", 1, 1000, 10).unwrap()); // wrong holder
        assert!(st.renew("c", "h", 1, 1000, 900).unwrap());
        assert_eq!(st.get("c", 1800), Some(("h".to_string(), 1))); // extended to 1900
        assert!(!st.renew("c", "h", 1, 1000, 1900).unwrap()); // expired
        assert!(st.write_ok("c", 1));
        st.acquire("c", "h2", 1000, 2000).unwrap().unwrap();
        assert!(!st.write_ok("c", 1)); // token 1 is no longer the newest
        assert!(st.write_ok("c", 2));
        assert!(!st.write_ok("nope", 1));
        assert!(!st.release("c", "h2", 1, 2100).unwrap()); // stale token
        assert!(st.release("c", "h2", 2, 2100).unwrap());
        assert_eq!(st.get("c", 2100), None);
        assert!(st.write_ok("c", 2)); // newest ever, still true after release
    }

    #[test]
    fn persistence_restart() {
        let d = tmpdir("p1");
        {
            let mut st = Store::open(&d).unwrap();
            st.acquire("c", "h", 60_000, 1000).unwrap().unwrap();
            st.acquire("gone", "g", 50, 1000).unwrap().unwrap();
            st.release("gone", "g", 1, 1000).unwrap();
        }
        let mut st2 = Store::open(&d).unwrap();
        assert_eq!(st2.get("c", 2000), Some(("h".to_string(), 1))); // survived
        // restart did not lengthen the lease: same absolute expiry
        assert_eq!(st2.get("c", 1000 + 60_000 + 1), None);
        assert_eq!(acq(&mut st2, "c", "x", 1000, 2000), Err("h".to_string()));
        // tokens only rise for the life of the folder
        assert_eq!(acq(&mut st2, "gone", "g2", 1000, 2000), Ok(2));
        assert!(st2.write_ok("gone", 2));
        assert!(!st2.write_ok("gone", 1));
    }

    #[test]
    fn torn_last_line_ignored() {
        let d = tmpdir("t1");
        fs::write(
            d.join("state.log"),
            "{\"t\":\"a\",\"c\":\"c\",\"h\":\"h\",\"tok\":7,\"e\":999999999999}\n{\"t\":\"a\",\"c\":\"d\",\"h\"",
        )
        .unwrap();
        let st = Store::open(&d).unwrap();
        assert_eq!(st.get("c", 1), Some(("h".to_string(), 7)));
        assert_eq!(st.get("d", 1), None);
    }

    fn http_request(port: u16, head: &str, body: &str) -> (u16, String) {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        let req = format!("{}Content-Length: {}\r\nConnection: close\r\n\r\n{}", head, body.len(), body);
        s.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        let code: u16 = resp.split(' ').nth(1).unwrap().parse().unwrap();
        let idx = resp.find("\r\n\r\n").unwrap();
        (code, resp[idx + 4..].to_string())
    }

    fn post(port: u16, path: &str, body: &str) -> (u16, String) {
        http_request(port, &format!("POST {} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n", path), body)
    }

    fn get(port: u16, path: &str) -> (u16, String) {
        http_request(port, &format!("GET {} HTTP/1.1\r\nHost: x\r\n", path), "")
    }

    #[test]
    fn http_api() {
        let d = tmpdir("h1");
        let port = spawn_server(d);
        let (code, body) = post(port, "/acquire", "{\"camera\":\"c\",\"holder\":\"a\",\"ttl_ms\":60000}");
        assert_eq!(code, 200);
        assert_eq!(body, "{\"token\":1}");
        let (code, body) = post(port, "/acquire", "{\"camera\":\"c\",\"holder\":\"b\",\"ttl_ms\":60000}");
        assert_eq!(code, 409);
        assert_eq!(body, "{\"holder\":\"a\"}");
        let (code, body) = get(port, "/lease?camera=c");
        assert_eq!(code, 200);
        assert_eq!(body, "{\"holder\":\"a\",\"token\":1}");
        assert_eq!(get(port, "/lease?camera=nope").0, 404);
        assert_eq!(post(port, "/renew", "{\"camera\":\"c\",\"holder\":\"a\",\"token\":2,\"ttl_ms\":1}").0, 409);
        assert_eq!(post(port, "/renew", "{\"camera\":\"c\",\"holder\":\"a\",\"token\":1,\"ttl_ms\":60000}").0, 200);
        assert_eq!(post(port, "/write", "{\"camera\":\"c\",\"token\":1,\"seq\":5}").0, 200);
        assert_eq!(post(port, "/release", "{\"camera\":\"c\",\"holder\":\"a\",\"token\":1}").0, 200);
        assert_eq!(get(port, "/lease?camera=c").0, 404);
        assert_eq!(post(port, "/write", "{\"camera\":\"c\",\"token\":1}").0, 200); // newest ever
        // routing errors
        assert_eq!(get(port, "/nope").0, 404);
        assert_eq!(post(port, "/nope", "{}").0, 404);
        assert_eq!(get(port, "/acquire").0, 405);
        assert_eq!(post(port, "/lease", "").0, 405);
        // validation errors
        assert_eq!(post(port, "/acquire", "not json").0, 400);
        assert_eq!(post(port, "/acquire", "").0, 400);
        assert_eq!(post(port, "/acquire", "{").0, 400);
        assert_eq!(post(port, "/acquire", "[]").0, 400);
        assert_eq!(post(port, "/acquire", "null").0, 400);
        assert_eq!(post(port, "/acquire", "{\"holder\":\"a\",\"ttl_ms\":1}").0, 400); // no camera
        assert_eq!(post(port, "/acquire", "{\"camera\":\"\",\"holder\":\"a\",\"ttl_ms\":1}").0, 400);
        let long = "x".repeat(201);
        assert_eq!(post(port, "/acquire", &format!("{{\"camera\":\"{}\",\"holder\":\"a\",\"ttl_ms\":1}}", long)).0, 400);
        assert_eq!(post(port, "/acquire", "{\"camera\":5,\"holder\":\"a\",\"ttl_ms\":1}").0, 400);
        assert_eq!(post(port, "/acquire", "{\"camera\":\"c9\",\"holder\":\"a\",\"ttl_ms\":0}").0, 400);
        assert_eq!(post(port, "/acquire", "{\"camera\":\"c9\",\"holder\":\"a\",\"ttl_ms\":86400001}").0, 400);
        assert_eq!(post(port, "/acquire", "{\"camera\":\"c9\",\"holder\":\"a\",\"ttl_ms\":1.5}").0, 400);
        assert_eq!(post(port, "/acquire", "{\"camera\":\"c9\",\"holder\":\"a\",\"ttl_ms\":-5}").0, 400);
        assert_eq!(post(port, "/acquire", "{\"camera\":\"c9\",\"holder\":\"a\",\"ttl_ms\":\"1000\"}").0, 400);
        assert_eq!(post(port, "/acquire", "{\"camera\":\"c9\",\"holder\":\"a\"}").0, 400); // no ttl
        assert_eq!(post(port, "/write", "{\"camera\":\"c9\",\"token\":0}").0, 400);
        assert_eq!(post(port, "/write", "{\"camera\":\"c9\",\"token\":\"1\"}").0, 400);
        assert_eq!(get(port, "/lease").0, 400); // missing camera param
        assert_eq!(get(port, "/lease?camera=").0, 400); // empty camera
        // odd camera names are just strings
        for cam in ["../../etc/passwd", "a/b", "a b", "ünï", "x';drop table"] {
            let (code, _) = post(port, "/acquire", &format!("{{\"camera\":\"{}\",\"holder\":\"a\",\"ttl_ms\":60000}}", cam));
            assert_eq!(code, 200, "camera {:?}", cam);
            let (code2, body2) = post(port, "/acquire", &format!("{{\"camera\":\"{}\",\"holder\":\"b\",\"ttl_ms\":60000}}", cam));
            assert_eq!((code2, body2.as_str()), (409, "{\"holder\":\"a\"}"), "camera {:?}", cam);
        }
        // unicode + url-encoded camera name works
        let (code, _) = post(port, "/acquire", "{\"camera\":\"日本\",\"holder\":\"a\",\"ttl_ms\":60000}");
        assert_eq!(code, 200);
        assert_eq!(get(port, "/lease?camera=%E6%97%A5%E6%9C%AC").0, 200);
    }

    // Python's json.dumps (used by `requests.post(..., json=...)`) puts a space
    // after every ':' and ','. These tests run the whole API through spaced
    // bodies so a parser regression on that exact format fails loudly.

    fn jstr(v: &str) -> String {
        let mut o = String::from("\"");
        for c in v.chars() {
            match c {
                '"' => o.push_str("\\\""),
                '\\' => o.push_str("\\\\"),
                '\n' => o.push_str("\\n"),
                '\t' => o.push_str("\\t"),
                c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
                c => o.push(c),
            }
        }
        o.push('"');
        o
    }

    fn dumps_acquire(cam: &str, holder: &str, ttl: u64) -> String {
        format!("{{\"camera\": {}, \"holder\": {}, \"ttl_ms\": {}}}", jstr(cam), jstr(holder), ttl)
    }

    fn dumps_release(cam: &str, holder: &str, tok: u64) -> String {
        format!("{{\"camera\": {}, \"holder\": {}, \"token\": {}}}", jstr(cam), jstr(holder), tok)
    }

    fn dumps_write(cam: &str, tok: u64) -> String {
        format!("{{\"camera\": {}, \"token\": {}, \"seq\": {}}}", jstr(cam), tok, tok)
    }

    fn tok_of(body: &str) -> u64 {
        let m = parse_object(body).expect("json body");
        match m.get("token") {
            Some(JV::Int(v)) if *v >= 1 => *v as u64,
            _ => panic!("no token in {:?}", body),
        }
    }

    fn holder_of(body: &str) -> Option<String> {
        let m = parse_object(body)?;
        match m.get("holder") {
            Some(JV::Str(s)) => Some(s.clone()),
            _ => None,
        }
    }

    #[test]
    fn json_parse_with_spaces() {
        let m = parse_object("{\"camera\": \"c1\", \"holder\": \"h0\", \"ttl_ms\": 5000}").unwrap();
        assert_eq!(get_str(&m, "camera"), Some("c1"));
        assert_eq!(get_str(&m, "holder"), Some("h0"));
        assert_eq!(get_ttl(&m), Some(5000));
        let m = parse_object("{\n\t\"ttl_ms\" :\t5 ,\n \"camera\":\r\n \"c\" , \"x\" : [ 1 , { \"y\" : 2 } ] }").unwrap();
        assert_eq!(get_ttl(&m), Some(5));
        assert_eq!(get_str(&m, "camera"), Some("c"));
        // still strict about types
        let m = parse_object("{\"ttl_ms\": \"1000\"}").unwrap();
        assert_eq!(get_ttl(&m), None);
        let m = parse_object("{\"ttl_ms\": 1.5}").unwrap();
        assert_eq!(get_ttl(&m), None);
    }

    #[test]
    fn spaced_bodies_full_api() {
        let d = tmpdir("s1");
        let port = spawn_server(d);
        // get_lease with no lease: 404
        assert_eq!(get(port, "/lease?camera=c1").0, 404);
        // acquire by a: 200, token rises
        let (code, body) = post(port, "/acquire", &dumps_acquire("c1", "a", 400));
        assert_eq!(code, 200, "spaced acquire got {}: {}", code, body);
        let t1 = tok_of(&body);
        assert_eq!(t1, 1);
        // conflict names holder
        let (code, body) = post(port, "/acquire", &dumps_acquire("c1", "b", 400));
        assert_eq!((code, holder_of(&body).as_deref()), (409, Some("a")));
        // same holder cannot take twice
        assert_eq!(post(port, "/acquire", &dumps_acquire("c1", "a", 400)).0, 409);
        // cameras independent
        assert_eq!(post(port, "/acquire", &dumps_acquire("c2", "a", 60000)).0, 200);
        // write with current token ok, older/newer refused (fence + future token)
        assert_eq!(post(port, "/write", &dumps_write("c1", t1)).0, 200);
        assert_eq!(post(port, "/write", &dumps_write("c1", t1 + 1)).0, 409);
        // renew with wrong token 409, right token 200
        assert_eq!(
            post(port, "/renew", &format!("{{\"camera\": \"c1\", \"holder\": \"a\", \"token\": {}, \"ttl_ms\": 60000}}", t1 + 1)).0,
            409
        );
        assert_eq!(
            post(port, "/renew", &format!("{{\"camera\": \"c1\", \"holder\": \"a\", \"token\": {}, \"ttl_ms\": 60000}}", t1)).0,
            200
        );
        // lease_survives-style renew then GET shows the token
        let (code, body) = get(port, "/lease?camera=c1");
        assert_eq!(code, 200);
        assert_eq!(holder_of(&body).as_deref(), Some("a"));
        assert_eq!(tok_of(&body), t1);
        // release by the wrong holder or wrong token: 409, lease still held
        assert_eq!(post(port, "/release", &dumps_release("c1", "b", t1)).0, 409);
        assert_eq!(post(port, "/release", &dumps_release("c1", "a", t1 + 1)).0, 409);
        assert_eq!(post(port, "/acquire", &dumps_acquire("c1", "b", 60000)).0, 409);
        // correct release: 200, camera free
        assert_eq!(post(port, "/release", &dumps_release("c1", "a", t1)).0, 200);
        assert_eq!(get(port, "/lease?camera=c1").0, 404);
        assert_eq!(post(port, "/acquire", &dumps_acquire("c1", "b", 60000)).0, 200);
        // bad input is 400 even in spaced form; normal acquire still works after
        let bad = [
            "",
            "{",
            "[]",
            "null",
            "{\"camera\": \"\", \"holder\": \"a\", \"ttl_ms\": 1000}",
            "{\"camera\": \"c9\", \"holder\": \"\", \"ttl_ms\": 1000}",
            "{\"camera\": \"c9\", \"holder\": \"a\"}",
            "{\"camera\": \"c9\", \"holder\": \"a\", \"ttl_ms\": 0}",
            "{\"camera\": \"c9\", \"holder\": \"a\", \"ttl_ms\": -5}",
            "{\"camera\": \"c9\", \"holder\": \"a\", \"ttl_ms\": \"1000\"}",
            "{\"camera\": \"c9\", \"holder\": \"a\", \"ttl_ms\": 1.5}",
            "{\"camera\": \"c9\", \"holder\": \"a\", \"ttl_ms\": 86400001}",
            "{\"camera\": 5, \"holder\": \"a\", \"ttl_ms\": 1000}",
            &format!("{{\"camera\": \"{}\", \"holder\": \"a\", \"ttl_ms\": 1000}}", "x".repeat(201)),
        ];
        for b in bad {
            assert_eq!(post(port, "/acquire", b).0, 400, "bad body {:?}", b);
        }
        assert_eq!(post(port, "/acquire", &dumps_acquire("ok-after-bad", "a", 60000)).0, 200);
    }

    #[test]
    fn spaced_tokens_only_rise_with_release() {
        let d = tmpdir("s2");
        let port = spawn_server(d);
        let mut prev = 0;
        for i in 0..6 {
            let (code, body) = post(port, "/acquire", &dumps_acquire("c1", &format!("h{}", i), 5000));
            assert_eq!(code, 200);
            let t = tok_of(&body);
            assert!(t > prev, "token {} did not rise past {}", t, prev);
            prev = t;
            assert_eq!(post(port, "/release", &dumps_release("c1", &format!("h{}", i), t)).0, 200);
        }
    }

    #[test]
    fn spaced_odd_names() {
        let d = tmpdir("s3");
        let port = spawn_server(d.clone());
        for cam in ["../../etc/passwd", "a/b", "a b", "ünï", "x';drop table", "\u{0}z", "CON", "."] {
            let (code, _) = post(port, "/acquire", &dumps_acquire(cam, "a", 60000));
            assert_eq!(code, 200, "camera {:?}", cam);
            let (code2, body2) = post(port, "/acquire", &dumps_acquire(cam, "b", 60000));
            assert_eq!((code2, holder_of(&body2).as_deref()), (409, Some("a")), "camera {:?}", cam);
        }
        // durable + safe after reopen from the log
        drop(Store::open(&d)); // simulate restart: replays + compacts
        let st = Store::open(&d).unwrap();
        for cam in ["../../etc/passwd", "a/b", "ünï", "\u{0}z"] {
            assert_eq!(st.get(cam, now_ms()).map(|l| l.0), Some("a".to_string()), "camera {:?}", cam);
        }
    }

    #[test]
    fn many_acquires_spaced() {
        let d = tmpdir("s4");
        let port = spawn_server(d);
        for i in 0..60 {
            let (code, body) = post(port, "/acquire", &dumps_acquire(&format!("m{}", i), "a", 60000));
            assert_eq!(code, 200, "m{}", i);
            assert_eq!(tok_of(&body), 1);
        }
    }

    #[test]
    fn oversize_body_413() {
        let d = tmpdir("h2");
        let port = spawn_server(d);
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        s.write_all(b"POST /acquire HTTP/1.1\r\nHost: x\r\nContent-Length: 200005\r\n\r\n").unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 413"), "got: {}", resp);
        // server still fine afterwards
        let (code, _) = post(port, "/acquire", "{\"camera\":\"c\",\"holder\":\"a\",\"ttl_ms\":60000}");
        assert_eq!(code, 200);
    }

    #[test]
    fn concurrent_acquire_single_winner() {
        let d = tmpdir("h3");
        let port = spawn_server(d);
        let mut handles = Vec::new();
        for i in 0..20 {
            let h = thread::spawn(move || {
                post(port, "/acquire", &dumps_acquire("big", &format!("h{}", i), 60000))
            });
            handles.push(h);
        }
        let oks: Vec<u64> = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|(code, _)| *code == 200)
            .map(|(_, body)| {
                let m = parse_object(&body).unwrap();
                match m.get("token") {
                    Some(JV::Int(v)) => *v as u64,
                    _ => panic!("bad body"),
                }
            })
            .collect();
        assert_eq!(oks, vec![1]);
    }

    // ---- forgiving transport ----

    fn raw_send_read(port: u16, raw: &[u8], close_write: bool) -> String {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
        s.write_all(raw).unwrap();
        if close_write {
            s.shutdown(std::net::Shutdown::Write).unwrap();
        }
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        resp
    }

    fn status_of(resp: &str) -> u16 {
        resp.split(' ').nth(1).unwrap().parse().unwrap()
    }

    #[test]
    fn chunked_body() {
        let d = tmpdir("c1");
        let port = spawn_server(d);
        let body = "{\"camera\":\"ck\",\"holder\":\"a\",\"ttl_ms\":60000}";
        let (a, b) = body.split_at(20);
        let req = format!(
            "POST /acquire HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\nx-trailer: 1\r\n\r\n",
            a.len(),
            a,
            b.len(),
            b
        );
        let resp = raw_send_read(port, req.as_bytes(), false);
        assert_eq!(status_of(&resp), 200, "got: {}", resp);
        assert!(resp.contains("{\"token\":1}"), "got: {}", resp);
        // a second chunked request conflicts as expected
        let req2 = format!(
            "POST /acquire HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            body.len(),
            body
        );
        let resp2 = raw_send_read(port, req2.as_bytes(), false);
        assert_eq!(status_of(&resp2), 409, "got: {}", resp2);
    }

    #[test]
    fn lf_only_request() {
        let d = tmpdir("c2");
        let port = spawn_server(d);
        let body = "{\"camera\":\"lf\",\"holder\":\"a\",\"ttl_ms\":60000}";
        let raw = format!("POST /acquire HTTP/1.1\nHost: x\nContent-Length: {}\n\n{}", body.len(), body);
        let resp = raw_send_read(port, raw.as_bytes(), false);
        assert_eq!(status_of(&resp), 200, "got: {}", resp);
    }

    #[test]
    fn trailing_bytes_after_cl_are_ignored() {
        let d = tmpdir("c3");
        let port = spawn_server(d);
        let body = "{\"camera\":\"pl\",\"holder\":\"a\",\"ttl_ms\":60000}";
        let raw = format!(
            "POST /acquire HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n{}GET /nope HTTP/1.1\r\nHost: x\r\n\r\n",
            body.len(),
            body
        );
        let resp = raw_send_read(port, raw.as_bytes(), false);
        assert_eq!(status_of(&resp), 200, "got: {}", resp);
    }

    #[test]
    fn version_less_and_absolute_form() {
        let d = tmpdir("c4");
        let port = spawn_server(d);
        let body = "{\"camera\":\"v1\",\"holder\":\"a\",\"ttl_ms\":60000}";
        let raw = format!("POST /acquire\r\nHost: x\r\nContent-Length: {}\r\n\r\n{}", body.len(), body);
        assert_eq!(status_of(&raw_send_read(port, raw.as_bytes(), false)), 200);
        let raw2 = format!(
            "POST http://127.0.0.1:{}/acquire HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n{}",
            port,
            body.len(),
            body.replace("v1", "v2")
        );
        assert_eq!(status_of(&raw_send_read(port, raw2.as_bytes(), false)), 200);
    }

    #[test]
    fn expect_continue() {
        let d = tmpdir("c5");
        let port = spawn_server(d);
        let body = "{\"camera\":\"ec\",\"holder\":\"a\",\"ttl_ms\":60000}";
        let head = format!(
            "POST /acquire HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
        s.write_all(head.as_bytes()).unwrap();
        let mut interim = String::new();
        let mut one = [0u8; 1];
        while !interim.ends_with("\r\n\r\n") {
            let n = s.read(&mut one).unwrap();
            if n == 0 {
                break;
            }
            interim.push(one[0] as char);
        }
        assert!(interim.starts_with("HTTP/1.1 100"), "got: {}", interim);
        s.write_all(body.as_bytes()).unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert_eq!(status_of(&resp), 200, "got: {}", resp);
    }

    #[test]
    fn post_no_content_length_reads_to_eof() {
        let d = tmpdir("c6");
        let port = spawn_server(d);
        // body sent with headers, then client half-closes: server must use it
        let body = "{\"camera\":\"ne\",\"holder\":\"a\",\"ttl_ms\":60000}";
        let raw = format!("POST /acquire HTTP/1.1\r\nHost: x\r\n\r\n{}", body);
        let resp = raw_send_read(port, raw.as_bytes(), true);
        assert_eq!(status_of(&resp), 200, "got: {}", resp);
        // no body and no EOF signal: must still answer (400) without deadlocking
        let raw2 = "POST /acquire HTTP/1.1\r\nHost: x\r\n\r\n";
        let t0 = Instant::now();
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
        s.write_all(raw2.as_bytes()).unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert_eq!(status_of(&resp), 400, "got: {}", resp);
        assert!(t0.elapsed() < Duration::from_secs(6), "deadlocked on body-less POST: {:?}", t0.elapsed());
    }

    #[test]
    fn slow_clients_do_not_block_others() {
        let d = tmpdir("c7");
        let port = spawn_server(d);
        let mut stalled = Vec::new();
        for _ in 0..10 {
            let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
            s.write_all(b"POST /acquire HTTP/1.1\r\nHost: x\r\nContent-Length: 50\r\n\r\n{").unwrap();
            stalled.push(s);
        }
        let (code, _) = post(port, "/acquire", "{\"camera\":\"ok\",\"holder\":\"a\",\"ttl_ms\":60000}");
        assert_eq!(code, 200);
        for s in stalled.drain(..) {
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
    }
}
