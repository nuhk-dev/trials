use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_BODY: usize = 64 * 1024;
const MAX_HEADER: usize = 64 * 1024;
const MAX_RECORD: usize = 1024 * 1024;
const MAX_TTL_MS: u64 = 86_400_000;

struct Lease {
    holder: String,
    token: u64,
    expiry_ms: i64,
}

struct CameraState {
    lease: Option<Lease>,
    last_token: u64,
}

struct Inner {
    cameras: HashMap<String, CameraState>,
    log: File,
}

fn now_ms() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(duration) => {
            let ms = duration.as_millis();
            if ms > i64::MAX as u128 {
                i64::MAX
            } else {
                ms as i64
            }
        }
        Err(_) => 0,
    }
}

// ---------------------------------------------------------------------------
// Durable log
//
// Each record is [u32 big-endian length][payload].  A record is written with
// a single write_all and fdatasync'ed before the HTTP 200 is produced.  On
// startup a trailing partial record (kill -9 in the middle of a write) cannot
// be mistaken for a complete one because its length says how many bytes must
// follow.
// ---------------------------------------------------------------------------

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn hex_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    if bytes.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_val(bytes[i])?;
        let lo = hex_val(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    String::from_utf8(out).ok()
}

fn record_acquire(camera: &str, holder: &str, token: u64, expiry_ms: i64) -> Vec<u8> {
    format!(
        "A\t{}\t{}\t{}\t{}",
        hex_encode(camera.as_bytes()),
        hex_encode(holder.as_bytes()),
        token,
        expiry_ms
    )
    .into_bytes()
}

fn record_renew(camera: &str, holder: &str, token: u64, expiry_ms: i64) -> Vec<u8> {
    format!(
        "N\t{}\t{}\t{}\t{}",
        hex_encode(camera.as_bytes()),
        hex_encode(holder.as_bytes()),
        token,
        expiry_ms
    )
    .into_bytes()
}

fn record_release(camera: &str) -> Vec<u8> {
    format!("R\t{}", hex_encode(camera.as_bytes())).into_bytes()
}

fn append_record(log: &mut File, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_RECORD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "record too large",
        ));
    }
    let len = payload.len() as u32;
    let mut buf = Vec::with_capacity(4 + payload.len());
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(payload);
    log.write_all(&buf)?;
    log.sync_data()?;
    Ok(())
}

fn fatal(message: &str) -> ! {
    eprintln!("fatal: {}", message);
    std::process::exit(1)
}

fn apply_record(
    cameras: &mut HashMap<String, CameraState>,
    payload: &[u8],
) -> Result<(), ()> {
    let text = std::str::from_utf8(payload).map_err(|_| ())?;
    let parts: Vec<&str> = text.split('\t').collect();
    match parts.first().copied() {
        Some("A") => {
            if parts.len() != 5 {
                return Err(());
            }
            let camera = hex_decode(parts[1]).ok_or(())?;
            let holder = hex_decode(parts[2]).ok_or(())?;
            let token: u64 = parts[3].parse().map_err(|_| ())?;
            let expiry: i64 = parts[4].parse().map_err(|_| ())?;
            let entry = cameras
                .entry(camera)
                .or_insert_with(|| CameraState {
                    lease: None,
                    last_token: 0,
                });
            if token > entry.last_token {
                entry.last_token = token;
            }
            entry.lease = Some(Lease {
                holder,
                token,
                expiry_ms: expiry,
            });
        }
        Some("N") => {
            if parts.len() != 5 {
                return Err(());
            }
            let camera = hex_decode(parts[1]).ok_or(())?;
            let holder = hex_decode(parts[2]).ok_or(())?;
            let token: u64 = parts[3].parse().map_err(|_| ())?;
            let expiry: i64 = parts[4].parse().map_err(|_| ())?;
            if let Some(entry) = cameras.get_mut(&camera) {
                let matched = match &entry.lease {
                    Some(lease) => lease.token == token && lease.holder == holder,
                    None => false,
                };
                if matched {
                    if let Some(lease) = &mut entry.lease {
                        lease.expiry_ms = expiry;
                    }
                }
            }
        }
        Some("R") => {
            if parts.len() != 2 {
                return Err(());
            }
            let camera = hex_decode(parts[1]).ok_or(())?;
            if let Some(entry) = cameras.get_mut(&camera) {
                entry.lease = None;
            }
        }
        _ => return Err(()),
    }
    Ok(())
}

fn load_state(log_path: &Path) -> io::Result<(HashMap<String, CameraState>, File)> {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .open(log_path)?;
    let mut data = Vec::new();
    file.read_to_end(&mut data)?;

    let mut cameras = HashMap::new();
    let mut off = 0usize;
    let mut valid = 0usize;
    while off + 4 <= data.len() {
        let len = u32::from_be_bytes([
            data[off],
            data[off + 1],
            data[off + 2],
            data[off + 3],
        ]) as usize;
        if len > MAX_RECORD {
            break;
        }
        let start = off + 4;
        if start + len > data.len() {
            break;
        }
        if apply_record(&mut cameras, &data[start..start + len]).is_err() {
            break;
        }
        valid = start + len;
        off = valid;
    }
    if valid < data.len() {
        file.set_len(valid as u64)?;
        file.sync_all()?;
    }
    drop(file);

    let log = OpenOptions::new().create(true).append(true).open(log_path)?;
    Ok((cameras, log))
}

// ---------------------------------------------------------------------------
// Small strict JSON parser (objects, arrays, strings, numbers, literals)
// ---------------------------------------------------------------------------

#[derive(Debug)]
#[allow(dead_code)]
enum Json {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

struct JsonParser<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn peek(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(byte) = self.peek() {
            if byte == b' ' || byte == b'\t' || byte == b'\n' || byte == b'\r' {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<Json, ()> {
        if depth > 64 {
            return Err(());
        }
        self.skip_ws();
        match self.peek() {
            None => Err(()),
            Some(b'{') => self.parse_object(depth),
            Some(b'[') => self.parse_array(depth),
            Some(b'"') => Ok(Json::Str(self.parse_string()?)),
            Some(b't') => {
                self.expect_lit(b"true")?;
                Ok(Json::Bool(true))
            }
            Some(b'f') => {
                self.expect_lit(b"false")?;
                Ok(Json::Bool(false))
            }
            Some(b'n') => {
                self.expect_lit(b"null")?;
                Ok(Json::Null)
            }
            Some(b'-') | Some(b'0'..=b'9') => self.parse_number(),
            _ => Err(()),
        }
    }

    fn expect_lit(&mut self, literal: &[u8]) -> Result<(), ()> {
        if self.data.len() >= self.pos + literal.len()
            && &self.data[self.pos..self.pos + literal.len()] == literal
        {
            self.pos += literal.len();
            Ok(())
        } else {
            Err(())
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<Json, ()> {
        self.pos += 1; // '{'
        let mut out: Vec<(String, Json)> = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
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
            self.pos += 1;
            let value = self.parse_value(depth + 1)?;
            let mut duplicate = false;
            for (existing, _) in out.iter() {
                if existing.as_str() == key.as_str() {
                    duplicate = true;
                    break;
                }
            }
            if duplicate {
                return Err(());
            }
            out.push((key, value));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Json::Obj(out));
                }
                _ => return Err(()),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<Json, ()> {
        self.pos += 1; // '['
        let mut out: Vec<Json> = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Json::Arr(out));
        }
        loop {
            let value = self.parse_value(depth + 1)?;
            out.push(value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Json::Arr(out));
                }
                _ => return Err(()),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, ()> {
        if self.peek() != Some(b'"') {
            return Err(());
        }
        self.pos += 1;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let byte = match self.peek() {
                Some(byte) => byte,
                None => return Err(()),
            };
            match byte {
                b'"' => {
                    self.pos += 1;
                    return String::from_utf8(out).map_err(|_| ());
                }
                b'\\' => {
                    self.pos += 1;
                    let escape = match self.peek() {
                        Some(value) => value,
                        None => return Err(()),
                    };
                    self.pos += 1;
                    match escape {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0c),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if self.peek() != Some(b'\\') {
                                    return Err(());
                                }
                                self.pos += 1;
                                if self.peek() != Some(b'u') {
                                    return Err(());
                                }
                                self.pos += 1;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(());
                                }
                                let scalar = 0x10000u32
                                    + (((code as u32) - 0xD800) << 10)
                                    + ((low as u32) - 0xDC00);
                                let ch = char::from_u32(scalar).ok_or(())?;
                                let mut tmp = [0u8; 4];
                                out.extend_from_slice(ch.encode_utf8(&mut tmp).as_bytes());
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(());
                            } else {
                                let ch = char::from_u32(code as u32).ok_or(())?;
                                let mut tmp = [0u8; 4];
                                out.extend_from_slice(ch.encode_utf8(&mut tmp).as_bytes());
                            }
                        }
                        _ => return Err(()),
                    }
                }
                0x00..=0x1f => return Err(()),
                other => {
                    out.push(other);
                    self.pos += 1;
                }
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, ()> {
        if self.pos + 4 > self.data.len() {
            return Err(());
        }
        let mut value: u16 = 0;
        for _ in 0..4 {
            let byte = self.data[self.pos];
            let digit = match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                b'A'..=b'F' => byte - b'A' + 10,
                _ => return Err(()),
            };
            value = (value << 4) | digit as u16;
            self.pos += 1;
        }
        Ok(value)
    }

    fn parse_number(&mut self) -> Result<Json, ()> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(()),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let raw = std::str::from_utf8(&self.data[start..self.pos]).map_err(|_| ())?;
        Ok(Json::Num(raw.to_string()))
    }
}

fn parse_object_body(body: &[u8]) -> Result<Vec<(String, Json)>, ()> {
    let mut parser = JsonParser::new(body);
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != body.len() {
        return Err(());
    }
    match value {
        Json::Obj(object) => Ok(object),
        _ => Err(()),
    }
}

fn field<'a>(object: &'a [(String, Json)], key: &str) -> Option<&'a Json> {
    for (name, value) in object.iter() {
        if name.as_str() == key {
            return Some(value);
        }
    }
    None
}

fn get_str<'a>(object: &'a [(String, Json)], key: &str) -> Option<&'a str> {
    match field(object, key) {
        Some(Json::Str(value)) => Some(value.as_str()),
        _ => None,
    }
}

fn get_uint(object: &[(String, Json)], key: &str) -> Option<u64> {
    match field(object, key) {
        Some(Json::Num(value)) => json_uint(value),
        _ => None,
    }
}

fn json_uint(text: &str) -> Option<u64> {
    if text.is_empty() {
        return None;
    }
    for byte in text.bytes() {
        if !byte.is_ascii_digit() {
            return None;
        }
    }
    text.parse::<u64>().ok()
}

fn valid_name(text: &str) -> bool {
    !text.is_empty() && text.chars().count() <= 200
}

fn json_quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

struct Response {
    status: u16,
    body: String,
}

impl Response {
    fn json(status: u16, body: String) -> Self {
        Self { status, body }
    }
}

fn bad_request() -> Response {
    Response::json(400, "{}".to_string())
}

fn method_not_allowed() -> Response {
    Response::json(405, "{}".to_string())
}

enum ReadError {
    BadRequest,
    TooLarge,
    Io,
}

struct Request {
    method: String,
    target: String,
    body: Vec<u8>,
}

struct ConnReader<'a> {
    stream: &'a mut TcpStream,
    buf: Vec<u8>,
    pos: usize,
}

impl<'a> ConnReader<'a> {
    fn new(stream: &'a mut TcpStream) -> Self {
        Self {
            stream,
            buf: Vec::new(),
            pos: 0,
        }
    }

    fn fill(&mut self) -> Result<(), ReadError> {
        let mut tmp = [0u8; 8192];
        loop {
            match self.stream.read(&mut tmp) {
                Ok(0) => return Err(ReadError::BadRequest),
                Ok(n) => {
                    self.buf.extend_from_slice(&tmp[..n]);
                    return Ok(());
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return Err(ReadError::Io),
            }
        }
    }

    fn read_line(&mut self, max: usize) -> Result<Vec<u8>, ReadError> {
        loop {
            let newline = self.buf[self.pos..].iter().position(|&b| b == b'\n');
            if let Some(rel) = newline {
                let mut line = self.buf[self.pos..self.pos + rel].to_vec();
                self.pos += rel + 1;
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                if line.len() > max {
                    return Err(ReadError::BadRequest);
                }
                return Ok(line);
            }
            if self.buf.len() - self.pos > max {
                return Err(ReadError::BadRequest);
            }
            self.fill()?;
        }
    }

    fn read_exact_vec(&mut self, n: usize) -> Result<Vec<u8>, ReadError> {
        while self.buf.len() - self.pos < n {
            self.fill()?;
        }
        let out = self.buf[self.pos..self.pos + n].to_vec();
        self.pos += n;
        Ok(out)
    }
}

fn drain_oversized(reader: &mut ConnReader<'_>, length: u64) {
    if length > 2 * 1024 * 1024 {
        return;
    }
    // Best-effort drain so the 413 is not lost to a TCP reset, but never let
    // an oversized/silent sender hold the connection open for long.
    let _ = reader
        .stream
        .set_read_timeout(Some(Duration::from_millis(200)));
    let buffered = (reader.buf.len() - reader.pos) as u64;
    let mut remaining = length.saturating_sub(buffered);
    let mut tmp = [0u8; 8192];
    while remaining > 0 {
        let want = std::cmp::min(remaining as usize, tmp.len());
        match reader.stream.read(&mut tmp[..want]) {
            Ok(0) => break,
            Ok(n) => remaining -= n as u64,
            Err(_) => break,
        }
    }
}

fn read_chunked(reader: &mut ConnReader<'_>) -> Result<Vec<u8>, ReadError> {
    let mut body: Vec<u8> = Vec::new();
    loop {
        let line = reader.read_line(1024)?;
        let text = std::str::from_utf8(&line).map_err(|_| ReadError::BadRequest)?;
        let size_text = text.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16).map_err(|_| ReadError::BadRequest)?;
        if size == 0 {
            loop {
                let trailer = reader.read_line(8192)?;
                if trailer.is_empty() {
                    break;
                }
            }
            return Ok(body);
        }
        let new_len = match body.len().checked_add(size) {
            Some(value) => value,
            None => return Err(ReadError::TooLarge),
        };
        if new_len > MAX_BODY {
            return Err(ReadError::TooLarge);
        }
        let chunk = reader.read_exact_vec(size)?;
        body.extend_from_slice(&chunk);
        let ending = reader.read_line(2)?;
        if !ending.is_empty() {
            return Err(ReadError::BadRequest);
        }
    }
}

fn read_request(stream: &mut TcpStream) -> Result<Request, ReadError> {
    let mut reader = ConnReader::new(stream);

    let mut header_bytes = 0usize;
    let request_line = reader.read_line(8192)?;
    header_bytes += request_line.len();
    if request_line.is_empty() {
        return Err(ReadError::BadRequest);
    }
    let request_text = std::str::from_utf8(&request_line).map_err(|_| ReadError::BadRequest)?;
    let mut pieces = request_text.split_whitespace();
    let method = pieces.next().ok_or(ReadError::BadRequest)?.to_string();
    let target = pieces.next().ok_or(ReadError::BadRequest)?.to_string();
    let version = pieces.next().ok_or(ReadError::BadRequest)?;
    if pieces.next().is_some() {
        return Err(ReadError::BadRequest);
    }
    if !version.starts_with("HTTP/") {
        return Err(ReadError::BadRequest);
    }

    let mut content_length: Option<u64> = None;
    let mut chunked = false;
    let mut expect_continue = false;

    loop {
        let line = reader.read_line(8192)?;
        header_bytes += line.len() + 2;
        if header_bytes > MAX_HEADER {
            return Err(ReadError::BadRequest);
        }
        if line.is_empty() {
            break;
        }
        let text = std::str::from_utf8(&line).map_err(|_| ReadError::BadRequest)?;
        let colon = match text.find(':') {
            Some(index) => index,
            None => return Err(ReadError::BadRequest),
        };
        let name = text[..colon].trim().to_ascii_lowercase();
        let value = text[colon + 1..].trim();
        if name.as_str() == "content-length" {
            let parsed: u64 = value.parse().map_err(|_| ReadError::BadRequest)?;
            match content_length {
                Some(previous) if previous != parsed => {
                    return Err(ReadError::BadRequest);
                }
                _ => content_length = Some(parsed),
            }
        } else if name.as_str() == "transfer-encoding" {
            for part in value.split(',') {
                if part.trim().eq_ignore_ascii_case("chunked") {
                    chunked = true;
                }
            }
        } else if name.as_str() == "expect" {
            if value.eq_ignore_ascii_case("100-continue") {
                expect_continue = true;
            }
        }
    }

    if expect_continue {
        let _ = reader
            .stream
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
        let _ = reader.stream.flush();
    }

    if chunked {
        let body = read_chunked(&mut reader)?;
        Ok(Request {
            method,
            target,
            body,
        })
    } else {
        let length = content_length.unwrap_or(0);
        if length > MAX_BODY as u64 {
            drain_oversized(&mut reader, length);
            return Err(ReadError::TooLarge);
        }
        let body = reader.read_exact_vec(length as usize)?;
        Ok(Request {
            method,
            target,
            body,
        })
    }
}

fn split_target(target: &str) -> (&str, &str) {
    match target.find('?') {
        Some(index) => (&target[..index], &target[index + 1..]),
        None => (target, ""),
    }
}

fn parse_query_camera(query: &str) -> Result<String, ()> {
    for part in query.split('&') {
        if part.is_empty() {
            continue;
        }
        let mut pair = part.splitn(2, '=');
        let key = pair.next().unwrap_or("");
        let value = pair.next().unwrap_or("");
        let decoded_key = form_decode(key)?;
        if decoded_key.as_str() == "camera" {
            return form_decode(value);
        }
    }
    Err(())
}

fn form_decode(input: &str) -> Result<String, ()> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err(());
                }
                let hi = hex_val(bytes[i + 1]).ok_or(())?;
                let lo = hex_val(bytes[i + 2]).ok_or(())?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

fn lock<'a>(shared: &'a Arc<Mutex<Inner>>) -> MutexGuard<'a, Inner> {
    match shared.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

// ---------------------------------------------------------------------------
// Endpoints
// ---------------------------------------------------------------------------

fn handle_acquire(body: &[u8], shared: &Arc<Mutex<Inner>>) -> Response {
    let object = match parse_object_body(body) {
        Ok(value) => value,
        Err(_) => return bad_request(),
    };
    let camera = match get_str(&object, "camera") {
        Some(value) if valid_name(value) => value.to_string(),
        _ => return bad_request(),
    };
    let holder = match get_str(&object, "holder") {
        Some(value) if valid_name(value) => value.to_string(),
        _ => return bad_request(),
    };
    let ttl = match get_uint(&object, "ttl_ms") {
        Some(value) if value >= 1 && value <= MAX_TTL_MS => value,
        _ => return bad_request(),
    };

    let mut inner = lock(shared);
    let now = now_ms();

    let held_by: Option<String> = match inner.cameras.get(&camera) {
        Some(state) => match &state.lease {
            Some(lease) if lease.expiry_ms > now => Some(lease.holder.clone()),
            _ => None,
        },
        None => None,
    };
    if let Some(holder) = held_by {
        return Response::json(409, format!("{{\"holder\":{}}}", json_quote(&holder)));
    }

    let previous = inner
        .cameras
        .get(&camera)
        .map(|state| state.last_token)
        .unwrap_or(0);
    let token = match previous.checked_add(1) {
        Some(value) => value,
        None => return Response::json(500, "{}".to_string()),
    };
    let expiry = now.saturating_add(ttl as i64);
    let record = record_acquire(&camera, &holder, token, expiry);
    if append_record(&mut inner.log, &record).is_err() {
        fatal("could not append acquire record");
    }

    let state = inner
        .cameras
        .entry(camera)
        .or_insert_with(|| CameraState {
            lease: None,
            last_token: 0,
        });
    state.last_token = token;
    state.lease = Some(Lease {
        holder,
        token,
        expiry_ms: expiry,
    });

    Response::json(200, format!("{{\"token\":{}}}", token))
}

fn handle_renew(body: &[u8], shared: &Arc<Mutex<Inner>>) -> Response {
    let object = match parse_object_body(body) {
        Ok(value) => value,
        Err(_) => return bad_request(),
    };
    let camera = match get_str(&object, "camera") {
        Some(value) if valid_name(value) => value.to_string(),
        _ => return bad_request(),
    };
    let holder = match get_str(&object, "holder") {
        Some(value) if valid_name(value) => value.to_string(),
        _ => return bad_request(),
    };
    let token = match get_uint(&object, "token") {
        Some(value) if value >= 1 => value,
        _ => return bad_request(),
    };
    let ttl = match get_uint(&object, "ttl_ms") {
        Some(value) if value >= 1 && value <= MAX_TTL_MS => value,
        _ => return bad_request(),
    };

    let mut inner = lock(shared);
    let now = now_ms();
    let valid = match inner.cameras.get(&camera) {
        Some(state) => match &state.lease {
            Some(lease) => {
                lease.token == token && lease.holder == holder && lease.expiry_ms > now
            }
            None => false,
        },
        None => false,
    };
    if !valid {
        return Response::json(409, "{}".to_string());
    }

    let expiry = now.saturating_add(ttl as i64);
    let record = record_renew(&camera, &holder, token, expiry);
    if append_record(&mut inner.log, &record).is_err() {
        fatal("could not append renew record");
    }

    if let Some(state) = inner.cameras.get_mut(&camera) {
        if let Some(lease) = &mut state.lease {
            lease.expiry_ms = expiry;
        }
    }
    Response::json(200, "{}".to_string())
}

fn handle_release(body: &[u8], shared: &Arc<Mutex<Inner>>) -> Response {
    let object = match parse_object_body(body) {
        Ok(value) => value,
        Err(_) => return bad_request(),
    };
    let camera = match get_str(&object, "camera") {
        Some(value) if valid_name(value) => value.to_string(),
        _ => return bad_request(),
    };
    let holder = match get_str(&object, "holder") {
        Some(value) if valid_name(value) => value.to_string(),
        _ => return bad_request(),
    };
    let token = match get_uint(&object, "token") {
        Some(value) if value >= 1 => value,
        _ => return bad_request(),
    };

    let mut inner = lock(shared);
    let now = now_ms();
    let valid = match inner.cameras.get(&camera) {
        Some(state) => match &state.lease {
            Some(lease) => {
                lease.token == token && lease.holder == holder && lease.expiry_ms > now
            }
            None => false,
        },
        None => false,
    };
    if !valid {
        return Response::json(409, "{}".to_string());
    }

    let record = record_release(&camera);
    if append_record(&mut inner.log, &record).is_err() {
        fatal("could not append release record");
    }

    if let Some(state) = inner.cameras.get_mut(&camera) {
        state.lease = None;
    }
    Response::json(200, "{}".to_string())
}

fn handle_write(body: &[u8], shared: &Arc<Mutex<Inner>>) -> Response {
    let object = match parse_object_body(body) {
        Ok(value) => value,
        Err(_) => return bad_request(),
    };
    let camera = match get_str(&object, "camera") {
        Some(value) if valid_name(value) => value.to_string(),
        _ => return bad_request(),
    };
    let token = match get_uint(&object, "token") {
        Some(value) if value >= 1 => value,
        _ => return bad_request(),
    };
    // `seq` is intentionally ignored.

    let inner = lock(shared);
    let newest = inner
        .cameras
        .get(&camera)
        .map(|state| state.last_token)
        .unwrap_or(0);
    if newest >= 1 && token == newest {
        Response::json(200, "{}".to_string())
    } else {
        Response::json(409, "{}".to_string())
    }
}

fn handle_lease(query: &str, shared: &Arc<Mutex<Inner>>) -> Response {
    let camera = match parse_query_camera(query) {
        Ok(value) => value,
        Err(_) => return bad_request(),
    };
    if !valid_name(&camera) {
        return bad_request();
    }

    let inner = lock(shared);
    let now = now_ms();
    match inner.cameras.get(&camera) {
        Some(state) => match &state.lease {
            Some(lease) if lease.expiry_ms > now => Response::json(
                200,
                format!(
                    "{{\"holder\":{},\"token\":{}}}",
                    json_quote(&lease.holder),
                    lease.token
                ),
            ),
            _ => Response::json(404, "{}".to_string()),
        },
        None => Response::json(404, "{}".to_string()),
    }
}

fn process(request: &Request, shared: &Arc<Mutex<Inner>>) -> Response {
    let (path, query) = split_target(&request.target);
    match path {
        "/acquire" => {
            if request.method.as_str() != "POST" {
                return method_not_allowed();
            }
            handle_acquire(&request.body, shared)
        }
        "/renew" => {
            if request.method.as_str() != "POST" {
                return method_not_allowed();
            }
            handle_renew(&request.body, shared)
        }
        "/release" => {
            if request.method.as_str() != "POST" {
                return method_not_allowed();
            }
            handle_release(&request.body, shared)
        }
        "/write" => {
            if request.method.as_str() != "POST" {
                return method_not_allowed();
            }
            handle_write(&request.body, shared)
        }
        "/lease" => {
            if request.method.as_str() != "GET" {
                return method_not_allowed();
            }
            handle_lease(query, shared)
        }
        _ => Response::json(404, "{}".to_string()),
    }
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        _ => "Unknown",
    }
}

fn write_response(stream: &mut TcpStream, response: &Response) {
    let body = response.body.as_bytes();
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        response.status,
        reason_phrase(response.status),
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn handle_connection(mut stream: TcpStream, shared: Arc<Mutex<Inner>>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_nodelay(true);

    match read_request(&mut stream) {
        Ok(request) => {
            let response = process(&request, &shared);
            write_response(&mut stream, &response);
        }
        Err(ReadError::TooLarge) => {
            write_response(&mut stream, &Response::json(413, "{}".to_string()));
        }
        Err(ReadError::BadRequest) | Err(ReadError::Io) => {
            write_response(&mut stream, &Response::json(400, "{}".to_string()));
        }
    }

    let _ = stream.shutdown(Shutdown::Write);
}

fn main() {
    let port = match std::env::var("PORT") {
        Ok(text) => match text.parse::<u16>() {
            Ok(value) => value,
            Err(_) => {
                eprintln!("PORT must be a number");
                std::process::exit(1);
            }
        },
        Err(_) => {
            eprintln!("PORT is required");
            std::process::exit(1);
        }
    };

    let data_dir = std::env::var("DATA_DIR").unwrap_or_else(|_| ".".to_string());
    if let Err(error) = std::fs::create_dir_all(data_dir.as_str()) {
        eprintln!("cannot create DATA_DIR: {}", error);
        std::process::exit(1);
    }
    let log_path = Path::new(data_dir.as_str()).join("leases.log");

    // Bind before replaying the log so the kernel accepts connections while
    // state is being restored.
    let listener = match TcpListener::bind(("127.0.0.1", port)) {
        Ok(value) => value,
        Err(error) => {
            eprintln!("cannot bind: {}", error);
            std::process::exit(1);
        }
    };

    let (cameras, log) = match load_state(&log_path) {
        Ok(value) => value,
        Err(error) => {
            eprintln!("cannot load state: {}", error);
            std::process::exit(1);
        }
    };
    let state = Arc::new(Mutex::new(Inner { cameras, log }));

    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let shared = Arc::clone(&state);
                let _ = thread::spawn(move || handle_connection(stream, shared));
            }
            Err(_) => continue,
        }
    }
}
