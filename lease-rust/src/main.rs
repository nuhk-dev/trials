// Lease service: decides who holds each camera. Std-only HTTP/1.1 server with a
// durable append-only log in $DATA_DIR. State survives kill -9 because every
// operation answered 200 is written to the log file before the response is
// sent, and the kernel keeps written data across a process kill.
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_BODY: u64 = 65_536;
const MAX_TTL: i128 = 86_400_000;
const MAX_FIELD: usize = 200;

// ---------------- tiny JSON ----------------

#[derive(Debug, Clone, PartialEq)]
enum JV {
    Str(String),
    Int(i128),
    BigInt { neg: bool },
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
                                if self.b.get(self.i) == Some(&b'\\') && self.b.get(self.i + 1) == Some(&b'u') {
                                    self.i += 2;
                                    let lo = self.hex4()?;
                                    if (0xDC00..0xE000).contains(&lo) {
                                        cp = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                                    } else {
                                        cp = 0xFFFD; // broken pair: replacement, not an error
                                    }
                                } else {
                                    cp = 0xFFFD; // lone surrogate: replacement, not an error
                                }
                            } else if (0xDC00..0xE000).contains(&hi) {
                                cp = 0xFFFD;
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
        // JSON allows whitespace before a value: `{"ttl_ms": 5000}` (the usual
        // output of most JSON encoders) must parse.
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
        let neg = self.peek()? == b'-';
        if neg {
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
            match txt.parse::<i128>() {
                Ok(v) => Some(JV::Int(v)),
                // A valid whole number beyond i128: not a parse error, just huge.
                Err(_) => Some(JV::BigInt { neg }),
            }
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
                    depth -= 1;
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
        _ => None, // Float, BigInt, out of range or wrong type: not a whole number in 1..=86400000
    }
}

// `token` must be a whole number >= 1. A valid token too large to ever have
// been issued is Tok::Huge: accepted input (so not 400) that can never match,
// hence 409 from /write, /renew and /release.
#[derive(Debug, PartialEq)]
enum Tok {
    Bad,
    Small(u64),
    Huge,
}

fn get_token(m: &HashMap<String, JV>) -> Tok {
    match m.get("token") {
        Some(JV::Int(v)) if *v >= 1 && *v <= u64::MAX as i128 => Tok::Small(*v as u64),
        Some(JV::Int(v)) if *v > u64::MAX as i128 => Tok::Huge,
        Some(JV::BigInt { neg: false }) => Tok::Huge,
        _ => Tok::Bad,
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
        // tmp + fsync + rename, so a crash never loses the previous log.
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
        let log = OpenOptions::new().append(true).open(&log_path)?;
        Ok(Store { leases, max_token, log })
    }

    // One write syscall, newline inside it: a torn file can only lose a
    // trailing record, and durability against kill -9 is provided by write()
    // itself (the kernel keeps written data across a process kill). No fsync
    // per op: it would cap throughput at the disk's sync rate, below the
    // required 10 acquires/s on a slow disk.
    fn append(&mut self, line: &str) -> std::io::Result<()> {
        let mut buf = String::with_capacity(line.len() + 1);
        buf.push_str(line);
        buf.push('\n');
        self.log.write_all(buf.as_bytes())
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
        self.max_token.insert(c.to_string(), tok);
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

fn respond(s: &mut TcpStream, status: u16, body: &str, keep: bool) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n",
        status,
        reason(status),
        body.len(),
        if keep { "keep-alive" } else { "close" }
    );
    // One write for head and body: two small writes would hit Nagle's
    // algorithm plus the client's delayed ACK (~40 ms per response).
    let mut out = head.into_bytes();
    out.extend_from_slice(body.as_bytes());
    s.write_all(&out)?;
    s.flush()
}

fn hexval(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

// Percent-decoding of query values. A broken escape stays literal instead of
// failing, so odd but honest camera names still round-trip.
fn percent_decode(v: &str) -> String {
    let b = v.as_bytes();
    let mut out: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 3 <= b.len() => match (hexval(b[i + 1]), hexval(b[i + 2])) {
                (Some(h1), Some(h2)) => {
                    out.push(h1 * 16 + h2);
                    i += 3;
                }
                _ => {
                    out.push(b'%');
                    i += 1;
                }
            },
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
    String::from_utf8_lossy(&out).into_owned()
}

// One connection's buffered reads. Bytes that arrived after the current
// request stay in `buf`, so keep-alive and pipelined requests keep working.
// An error is (Some(code), body) = answer that status and close,
// or (None, _) = the request became unreadable: drop the connection quietly.
struct Conn<'a> {
    s: &'a mut TcpStream,
    buf: Vec<u8>,
}

impl<'a> Conn<'a> {
    fn fill(&mut self) -> std::io::Result<usize> {
        let mut tmp = [0u8; 8192];
        let n = self.s.read(&mut tmp)?;
        self.buf.extend_from_slice(&tmp[..n]);
        Ok(n)
    }
    // One line without its CRLF. Ok(None) = clean EOF while idle between requests.
    fn read_line(&mut self) -> Result<Option<String>, (Option<u16>, String)> {
        let mut line: Vec<u8> = Vec::new();
        loop {
            if let Some(p) = self.buf.iter().position(|&c| c == b'\n') {
                line.extend(self.buf.drain(..p));
                self.buf.drain(..1); // consume the '\n'
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                if line.len() > 8192 {
                    return Err((Some(400), "{}".to_string()));
                }
                return Ok(Some(String::from_utf8_lossy(&line).into_owned()));
            }
            line.extend(self.buf.drain(..));
            if line.len() > 8192 {
                return Err((Some(400), "{}".to_string()));
            }
            if self.fill().map_err(|_| (None, "{}".to_string()))? == 0 {
                if line.is_empty() {
                    return Ok(None);
                }
                return Err((None, "{}".to_string())); // truncated request line
            }
        }
    }
    fn read_exact(&mut self, n: usize) -> Result<Vec<u8>, (Option<u16>, String)> {
        while self.buf.len() < n {
            if self.fill().map_err(|_| (None, "{}".to_string()))? == 0 {
                return Err((None, "{}".to_string()));
            }
        }
        Ok(self.buf.drain(..n).collect())
    }
}

fn read_chunked(c: &mut Conn) -> Result<Vec<u8>, (Option<u16>, String)> {
    let mut out: Vec<u8> = Vec::new();
    loop {
        let line = match c.read_line()? {
            Some(l) => l,
            None => return Err((None, "{}".to_string())),
        };
        let hex = line.split(';').next().unwrap_or("").trim();
        let n = usize::from_str_radix(hex, 16).map_err(|_| (Some(400u16), "{}".to_string()))?;
        if n == 0 {
            loop {
                // trailer lines until the blank one
                match c.read_line()? {
                    Some(t) if !t.is_empty() => {}
                    Some(_) => break,
                    None => return Err((None, "{}".to_string())),
                }
            }
            return Ok(out);
        }
        if out.len() as u64 + n as u64 > MAX_BODY {
            return Err((Some(413), "{}".to_string()));
        }
        out.extend(c.read_exact(n)?);
        c.read_exact(2)?; // trailing CRLF of the chunk
    }
}

// Answer one logical request. Ok(true) = the connection may serve another
// request; Ok(false) = it must close now. Err = answer this status and close
// (or, with None, drop the connection without answering).
fn serve_one(c: &mut Conn, store: &Arc<Mutex<Store>>) -> Result<bool, (Option<u16>, String)> {
    let reqline = match c.read_line()? {
        Some(l) => l,
        None => return Ok(false), // peer closed while idle: done
    };
    if reqline.is_empty() {
        return Ok(true); // stray blank line between keep-alive requests
    }
    let parts: Vec<&str> = reqline.split(' ').collect();
    if parts.len() < 3 || parts[0].is_empty() || !parts[parts.len() - 1].starts_with("HTTP/") {
        return Err((Some(400), "{}".to_string()));
    }
    let method = parts[0].to_string();
    let target = parts[1..parts.len() - 1].join(" "); // lenient: keep any raw spaces in the target
    let version = parts[parts.len() - 1].to_string();
    let mut cl: u64 = 0;
    let mut chunked = false;
    let mut expect100 = false;
    let mut want_close = false;
    let mut want_keep = false;
    loop {
        let l = match c.read_line()? {
            Some(l) => l,
            None => return Err((None, "{}".to_string())), // EOF mid-headers
        };
        if l.is_empty() {
            break;
        }
        if let Some((k, v)) = l.split_once(':') {
            let v = v.trim();
            let kl = k.trim().to_ascii_lowercase();
            if kl == "content-length" {
                cl = v.parse::<u64>().map_err(|_| (Some(400u16), "{}".to_string()))?;
            } else if kl == "transfer-encoding" {
                if v.to_ascii_lowercase().contains("chunked") {
                    chunked = true;
                }
            } else if kl == "expect" {
                if v.to_ascii_lowercase().contains("100-continue") {
                    expect100 = true;
                }
            } else if kl == "connection" {
                for tok in v.split(',') {
                    match tok.trim().to_ascii_lowercase().as_str() {
                        "close" => want_close = true,
                        "keep-alive" => want_keep = true,
                        _ => {}
                    }
                }
            }
        }
    }
    // HTTP/1.1 keeps the connection open unless the client asks to close;
    // HTTP/1.0 keeps it only if explicitly asked.
    let keep = if want_close {
        false
    } else if version.ends_with("1.0") {
        want_keep
    } else {
        true
    };

    // Body. It is fully consumed before answering, so the next request on the
    // same connection starts exactly at the next byte.
    let body: Vec<u8> = if chunked {
        if expect100 {
            let _ = c.s.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
            let _ = c.s.flush();
        }
        read_chunked(c)?
    } else {
        if cl > MAX_BODY {
            return Err((Some(413), "{}".to_string()));
        }
        if expect100 && cl > 0 {
            let _ = c.s.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
            let _ = c.s.flush();
        }
        if cl > 0 {
            c.read_exact(cl as usize)?
        } else {
            Vec::new()
        }
    };

    // The store lock is taken only inside a small block per op, so a slow
    // client reading the response can never block other clients.
    let (status, resp_body) = dispatch(store, &method, &target, &body);
    respond(c.s, status, &resp_body, keep).map_err(|_| (None, "{}".to_string()))?;
    Ok(keep)
}

// Pure routing: turns a parsed request into a status and JSON body.
fn dispatch(store: &Arc<Mutex<Store>>, method: &str, target: &str, body: &[u8]) -> (u16, String) {
    // Absolute-form target (`http://host:port/path?q`): keep only path + query.
    let target = match target.find("://") {
        Some(i) if !target.starts_with('/') => match target[i + 3..].find('/') {
            Some(j) => &target[i + 3 + j..],
            None => "/",
        },
        _ => target,
    };
    let (route_path, query) = match target.split_once('?') {
        Some((r, q)) => (r, q),
        None => (target, ""),
    };
    match route_path {
        "/lease" => {
            if method != "GET" {
                return (405, "{}".to_string());
            }
            let mut camera: Option<String> = None;
            for pair in query.split('&') {
                if pair.is_empty() {
                    continue;
                }
                let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                if k == "camera" {
                    camera = Some(percent_decode(v));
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
            let r = match store.lock() {
                Ok(st) => st.get(&camera, now_ms()),
                Err(_) => return (500, "{}".to_string()),
            };
            match r {
                Some((holder, token)) => (200, format!("{{\"holder\":{},\"token\":{}}}", esc(&holder), token)),
                None => (404, "{}".to_string()),
            }
        }
        "/acquire" | "/renew" | "/release" | "/write" => {
            if method != "POST" {
                return (405, "{}".to_string());
            }
            let text = match std::str::from_utf8(body) {
                Ok(t) => t,
                Err(_) => return err400(),
            };
            let m = match parse_object(text) {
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
            match route_path {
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
                    let r = match store.lock() {
                        Ok(mut st) => st.acquire(&camera, &holder, ttl, now),
                        Err(_) => return (500, "{}".to_string()),
                    };
                    match r {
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
                        Tok::Small(t) => t,
                        Tok::Bad => return err400(),
                        Tok::Huge => return (409, "{}".to_string()),
                    };
                    let ttl = match get_ttl(&m) {
                        Some(t) => t,
                        None => return err400(),
                    };
                    let r = match store.lock() {
                        Ok(mut st) => st.renew(&camera, &holder, token, ttl, now),
                        Err(_) => return (500, "{}".to_string()),
                    };
                    match r {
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
                        Tok::Small(t) => t,
                        Tok::Bad => return err400(),
                        Tok::Huge => return (409, "{}".to_string()),
                    };
                    let r = match store.lock() {
                        Ok(mut st) => st.release(&camera, &holder, token, now),
                        Err(_) => return (500, "{}".to_string()),
                    };
                    match r {
                        Ok(true) => (200, "{}".to_string()),
                        Ok(false) => (409, "{}".to_string()),
                        Err(_) => (500, "{}".to_string()),
                    }
                }
                _ => {
                    // /write : token must be the newest token ever issued.
                    let token = match get_token(&m) {
                        Tok::Small(t) => t,
                        Tok::Bad => return err400(),
                        Tok::Huge => return (409, "{}".to_string()),
                    };
                    let ok = match store.lock() {
                        Ok(st) => st.write_ok(&camera, token),
                        Err(_) => return (500, "{}".to_string()),
                    };
                    if ok {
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

fn handle_conn(mut s: TcpStream, store: Arc<Mutex<Store>>) {
    // Generous per-read timeout: a silent client holds only this one thread,
    // and it never holds the store lock while waiting.
    let _ = s.set_read_timeout(Some(Duration::from_secs(60)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(10)));
    let _ = s.set_nodelay(true);
    let mut drain = false;
    {
        let mut c = Conn { s: &mut s, buf: Vec::new() };
        loop {
            match serve_one(&mut c, &store) {
                Ok(true) => {} // connection stays open for the next request
                Ok(false) => break,
                Err((Some(status), body)) => {
                    let _ = respond(c.s, status, &body, false);
                    drain = true;
                    break;
                }
                Err((None, _)) => break, // unreadable request: drop it quietly
            }
        }
    }
    let _ = s.shutdown(std::net::Shutdown::Write);
    if drain {
        // We answered early (e.g. 413) while the client may still be sending
        // its body. Closing with unread data makes the kernel send RST, which
        // can destroy the answer before the client reads it; so read and
        // discard for a short while first.
        let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        let mut tmp = [0u8; 16384];
        let mut total: usize = 0;
        while std::time::Instant::now() < deadline && total < 16 * 1024 * 1024 {
            match s.read(&mut tmp) {
                Ok(0) | Err(_) => break,
                Ok(n) => total += n,
            }
        }
    }
}

fn accept_loop(listener: TcpListener, store: Arc<Mutex<Store>>) {
    for c in listener.incoming() {
        match c {
            Ok(s) => {
                let st = store.clone();
                thread::spawn(move || handle_conn(s, st));
            }
            // e.g. fd exhaustion in a connect storm: back off instead of spinning
            Err(_) => thread::sleep(Duration::from_millis(2)),
        }
    }
}

#[cfg(test)]
fn spawn_server(data_dir: std::path::PathBuf) -> u16 {
    let store = Arc::new(Mutex::new(Store::open(&data_dir).expect("cannot open store")));
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("cannot bind");
    let port = listener.local_addr().expect("addr").port();
    thread::spawn(move || accept_loop(listener, store));
    port
}

fn main() {
    let port: u16 = std::env::var("PORT").ok().and_then(|p| p.trim().parse().ok()).unwrap_or(8080);
    let data_dir = std::env::var("DATA_DIR").unwrap_or_else(|_| ".".to_string());
    fs::create_dir_all(&data_dir).expect("cannot create DATA_DIR");
    let store = Arc::new(Mutex::new(Store::open(Path::new(&data_dir)).expect("cannot open store")));
    let listener = TcpListener::bind(("127.0.0.1", port)).expect("cannot bind 127.0.0.1");
    // also answer `localhost` where it resolves to the IPv6 loopback
    if let Ok(l6) = TcpListener::bind(("::1", port)) {
        let st = store.clone();
        thread::spawn(move || accept_loop(l6, st));
    }
    {
        // never panic if the stdout pipe is gone
        let _ = writeln!(std::io::stdout(), "listening on 127.0.0.1:{}", port);
        let _ = std::io::stdout().flush();
    }
    accept_loop(listener, store);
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
        // whitespace around values, as Python's json.dumps and others emit
        let m = parse_object("{\"camera\": \"c\", \"holder\" : \"h\",\n \"ttl_ms\":\t5000 , \"x\": [1, 2] }").unwrap();
        assert_eq!(get_str(&m, "camera"), Some("c"));
        assert_eq!(get_str(&m, "holder"), Some("h"));
        assert_eq!(get_ttl(&m), Some(5000));
        assert!(parse_object("{}").unwrap().is_empty());
        assert!(parse_object("").is_none());
        assert!(parse_object("nope").is_none());
        assert!(parse_object("{\"a\":1} x").is_none());
        assert!(parse_object("{\"c\":\"\\ud83d\\ude00\"}").unwrap().get("c") == Some(&JV::Str("😀".to_string())));
        // lone surrogate decodes to U+FFFD instead of failing
        let m = parse_object("{\"c\":\"x\\ud800y\"}").unwrap();
        assert_eq!(m.get("c"), Some(&JV::Str("x\u{FFFD}y".to_string())));
        // integers beyond i128 parse as BigInt, not a failure
        let m = parse_object("{\"n\":999999999999999999999999999999999999999999999}").unwrap();
        assert_eq!(m.get("n"), Some(&JV::BigInt { neg: false }));
        assert_eq!(get_ttl(&m), None);
        let m = parse_object("{\"token\":999999999999999999999999999999999999999999999}").unwrap();
        assert_eq!(get_token(&m), Tok::Huge);
        let m = parse_object("{\"token\":-999999999999999999999999999999999999999999999}").unwrap();
        assert_eq!(get_token(&m), Tok::Bad);
        assert_eq!(get_token(&parse_object("{\"token\":1}").unwrap()), Tok::Small(1));
        assert_eq!(get_token(&parse_object("{\"token\":0}").unwrap()), Tok::Bad);
        assert_eq!(get_token(&parse_object("{\"token\":-1}").unwrap()), Tok::Bad);
        assert_eq!(get_token(&parse_object("{\"token\":1.5}").unwrap()), Tok::Bad);
        assert_eq!(get_token(&parse_object("{\"token\":\"1\"}").unwrap()), Tok::Bad);
        assert_eq!(get_token(&parse_object("{\"token\":null}").unwrap()), Tok::Bad);
        // u64 boundary
        assert_eq!(get_token(&parse_object(&format!("{{\"token\":{}}}", u64::MAX)).unwrap()), Tok::Small(u64::MAX));
        assert_eq!(
            get_token(&parse_object(&format!("{{\"token\":{}}}", u64::MAX as u128 + 1)).unwrap()),
            Tok::Huge
        );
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
        assert_eq!(post(port, "/acquire", "{\"holder\":\"a\",\"ttl_ms\":1}").0, 400); // no camera
        assert_eq!(post(port, "/acquire", "{\"camera\":\"\",\"holder\":\"a\",\"ttl_ms\":1}").0, 400);
        let long = "x".repeat(201);
        assert_eq!(post(port, "/acquire", &format!("{{\"camera\":\"{}\",\"holder\":\"a\",\"ttl_ms\":1}}", long)).0, 400);
        assert_eq!(post(port, "/acquire", "{\"camera\":\"c9\",\"holder\":\"a\",\"ttl_ms\":0}").0, 400);
        assert_eq!(post(port, "/acquire", "{\"camera\":\"c9\",\"holder\":\"a\",\"ttl_ms\":86400001}").0, 400);
        assert_eq!(post(port, "/acquire", "{\"camera\":\"c9\",\"holder\":\"a\",\"ttl_ms\":1.5}").0, 400);
        assert_eq!(post(port, "/acquire", "{\"camera\":\"c9\",\"holder\":\"a\",\"ttl_ms\":-5}").0, 400);
        assert_eq!(post(port, "/write", "{\"camera\":\"c9\",\"token\":0}").0, 400);
        assert_eq!(post(port, "/write", "{\"camera\":\"c9\",\"token\":\"1\"}").0, 400);
        // huge tokens are valid input (>= 1) but can never match: 409, not 400
        assert_eq!(post(port, "/write", "{\"camera\":\"c9\",\"token\":99999999999999999999999999}").0, 409);
        assert_eq!(post(port, "/renew", "{\"camera\":\"c9\",\"holder\":\"a\",\"token\":99999999999999999999999999,\"ttl_ms\":1}").0, 409);
        assert_eq!(post(port, "/release", "{\"camera\":\"c9\",\"holder\":\"a\",\"token\":99999999999999999999999999}").0, 409);
        assert_eq!(get(port, "/lease").0, 400); // missing camera param
        assert_eq!(get(port, "/lease?camera=").0, 400); // empty camera
        // unicode + url-encoded camera name works
        let (code, _) = post(port, "/acquire", "{\"camera\":\"日本\",\"holder\":\"a\",\"ttl_ms\":60000}");
        assert_eq!(code, 200);
        assert_eq!(get(port, "/lease?camera=%E6%97%A5%E6%9C%AC").0, 200);
    }

    #[test]
    fn chunked_and_expect() {
        let d = tmpdir("h3");
        let port = spawn_server(d);
        // chunked POST body
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        // body = {"camera":"ck","holder":"a","ttl_ms":60000} (43 B) in chunks 15+17+5+6
        s.write_all(
            b"POST /acquire HTTP/1.1\r\nHost: x\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n\
              F\r\n{\"camera\":\"ck\",\r\n11\r\n\"holder\":\"a\",\"ttl\r\n5\r\n_ms\":\r\n6\r\n60000}\r\n0\r\n\r\n",
        )
        .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200"), "got: {}", resp);
        // Expect: 100-continue
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let body = "{\"camera\":\"ck\",\"holder\":\"b\",\"ttl_ms\":60000}";
        s.write_all(
            format!(
                "POST /acquire HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {}\r\nExpect: 100-continue\r\n\r\n",
                body.len()
            )
            .as_bytes(),
        )
        .unwrap();
        // wait for the interim response before sending the body
        let mut pre = [0u8; 64];
        let n = s.read(&mut pre).unwrap();
        assert_eq!(&pre[..n], b"HTTP/1.1 100 Continue\r\n\r\n");
        s.write_all(body.as_bytes()).unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.contains("409"), "got: {}", resp); // ck held by a
    }

    #[test]
    fn oversize_body_413() {
        let d = tmpdir("h2");
        let port = spawn_server(d);
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(b"POST /acquire HTTP/1.1\r\nHost: x\r\nContent-Length: 70000\r\n\r\n").unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 413"), "got: {}", resp);
        // chunked body that overflows: 413 as well
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(b"POST /acquire HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n12000\r\n").unwrap();
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        assert!(resp.starts_with("HTTP/1.1 413"), "got: {}", resp);
    }

    #[test]
    fn slow_client_does_not_block_store() {
        // A client that sends a full request but never reads must not block
        // other clients: the response is written after the lock is released.
        let d = tmpdir("h4");
        let port = spawn_server(d);
        let mut slow = TcpStream::connect(("127.0.0.1", port)).unwrap();
        slow.write_all(
            b"POST /acquire HTTP/1.1\r\nHost: x\r\nContent-Length: 39\r\n\r\n{\"camera\":\"zz\",\"holder\":\"a\",\"ttl_ms\":1}",
        )
        .unwrap();
        // give the slow request time to be served (its write would block)
        thread::sleep(Duration::from_millis(100));
        let t = std::time::Instant::now();
        let (code, _) = post(port, "/acquire", "{\"camera\":\"ok\",\"holder\":\"b\",\"ttl_ms\":60000}");
        assert_eq!(code, 200);
        assert!(t.elapsed() < Duration::from_secs(2), "slow client blocked others: {:?}", t.elapsed());
        drop(slow);
    }

    #[test]
    fn concurrent_acquire_single_winner() {
        let d = tmpdir("h5");
        let port = spawn_server(d);
        let mut handles = Vec::new();
        for i in 0..20 {
            let h = thread::spawn(move || {
                post(port, "/acquire", &format!("{{\"camera\":\"big\",\"holder\":\"h{}\",\"ttl_ms\":60000}}", i))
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

    #[test]
    fn keep_alive_single_connection() {
        // One connection, several requests: the server must answer every one.
        let d = tmpdir("h6");
        let port = spawn_server(d);
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut buf = Vec::new();
        for i in 1..=3u64 {
            let body = format!("{{\"camera\":\"ka\",\"holder\":\"h{}\",\"ttl_ms\":60000}}", i);
            s.write_all(
                format!("POST /acquire HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n{}", body.len(), body)
                    .as_bytes(),
            )
            .unwrap();
            let (code, resp) = read_response(&mut s, &mut buf);
            if i == 1 {
                assert_eq!(code, 200);
                assert_eq!(resp, "{\"token\":1}");
            } else {
                assert_eq!(code, 409);
            }
        }
        // pipelined: two requests written together, two answers in order
        s.write_all(
            b"GET /lease?camera=ka HTTP/1.1\r\nHost: x\r\n\r\nGET /lease?camera=nope HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        assert_eq!(read_response(&mut s, &mut buf).0, 200);
        assert_eq!(read_response(&mut s, &mut buf).0, 404);
    }

    // Read one HTTP response (headers + Content-Length bytes) from a possibly
    // partly-buffered keep-alive connection.
    fn read_response(s: &mut TcpStream, buf: &mut Vec<u8>) -> (u16, String) {
        let mut tmp = [0u8; 4096];
        loop {
            if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buf[..p]).to_string();
                buf.drain(..p + 4);
                let code: u16 = head
                    .split("\r\n")
                    .next()
                    .unwrap_or("")
                    .split(' ')
                    .nth(1)
                    .unwrap_or("0")
                    .parse()
                    .unwrap_or(0);
                let cl: usize = head
                    .split("\r\n")
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            v.trim().parse().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);
                while buf.len() < cl {
                    let n = s.read(&mut tmp).unwrap();
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let take = cl.min(buf.len());
                let body = String::from_utf8_lossy(&buf[..take]).to_string();
                buf.drain(..take);
                return (code, body);
            }
            let n = s.read(&mut tmp).unwrap();
            if n == 0 {
                panic!("connection closed mid-headers");
            }
            buf.extend_from_slice(&tmp[..n]);
        }
    }
}
