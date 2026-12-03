//! Small HTTP/1.1 reader/writer used for both the server side and the
//! JWKS client. Every call site wraps these in timeouts.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

const MAX_LINE: usize = 8192;
const MAX_HEADERS: usize = 100;
pub const MAX_REQUEST_BODY: usize = 256 * 1024;

pub struct Conn<S> {
    pub s: S,
    buf: Vec<u8>,
}

#[derive(Clone, Copy)]
pub enum Framing {
    Empty,
    Length(usize),
    Chunked,
    Close,
}

type Headers = Vec<(String, String)>;

impl<S: AsyncRead + AsyncWrite + Unpin> Conn<S> {
    pub fn new(s: S) -> Self {
        Conn { s, buf: Vec::new() }
    }

    async fn more(&mut self) -> Result<bool, ()> {
        let mut tmp = vec![0u8; 8192];
        let n = self.s.read(&mut tmp).await.map_err(|_| ())?;
        if n == 0 {
            return Ok(false);
        }
        self.buf.extend_from_slice(&tmp[..n]);
        Ok(true)
    }

    /// Read one line (without its CRLF / LF). Ok(None) on clean EOF.
    async fn line(&mut self, max: usize) -> Result<Option<Vec<u8>>, ()> {
        loop {
            if let Some(p) = self.buf.iter().position(|&c| c == b'\n') {
                let mut l: Vec<u8> = self.buf.drain(..=p).collect();
                l.pop();
                if l.last() == Some(&b'\r') {
                    l.pop();
                }
                if l.len() > max {
                    return Err(());
                }
                return Ok(Some(l));
            }
            if self.buf.len() > max + 2 {
                return Err(());
            }
            if !self.more().await? {
                return if self.buf.is_empty() { Ok(None) } else { Err(()) };
            }
        }
    }

    async fn exact(&mut self, n: usize) -> Result<Vec<u8>, ()> {
        while self.buf.len() < n {
            if !self.more().await? {
                return Err(());
            }
        }
        Ok(self.buf.drain(..n).collect())
    }

    /// Reads the first line and the header block. Ok(None) on clean EOF
    /// before anything arrived.
    pub async fn read_head(&mut self) -> Result<Option<(String, Headers)>, ()> {
        let mut blank = 0;
        let first = loop {
            match self.line(MAX_LINE).await? {
                None => return Ok(None),
                Some(l) if l.is_empty() => {
                    blank += 1;
                    if blank > 8 {
                        return Err(());
                    }
                }
                Some(l) => break l,
            }
        };
        let first = String::from_utf8(first).map_err(|_| ())?;
        let mut headers: Headers = Vec::new();
        loop {
            let l = self.line(MAX_LINE).await?.ok_or(())?;
            if l.is_empty() {
                break;
            }
            if headers.len() >= MAX_HEADERS {
                return Err(());
            }
            let s = String::from_utf8(l).map_err(|_| ())?;
            let (n, v) = s.split_once(':').ok_or(())?;
            let n = n.trim();
            if n.is_empty() {
                return Err(());
            }
            headers.push((n.to_ascii_lowercase(), v.trim().to_string()));
        }
        Ok(Some((first, headers)))
    }

    async fn chunked(&mut self, max: usize) -> Result<Vec<u8>, ()> {
        let mut out: Vec<u8> = Vec::new();
        loop {
            let l = self.line(1024).await?.ok_or(())?;
            let s = std::str::from_utf8(&l).map_err(|_| ())?;
            let hex = s.split(';').next().unwrap_or("").trim();
            if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(());
            }
            let size = usize::from_str_radix(hex, 16).map_err(|_| ())?;
            if size == 0 {
                // trailers
                let mut count = 0;
                loop {
                    let t = self.line(MAX_LINE).await?.ok_or(())?;
                    if t.is_empty() {
                        break;
                    }
                    count += 1;
                    if count > MAX_HEADERS {
                        return Err(());
                    }
                }
                return Ok(out);
            }
            if size > max || out.len() + size > max {
                return Err(());
            }
            let d = self.exact(size).await?;
            out.extend_from_slice(&d);
            let crlf = self.line(2).await?.ok_or(())?;
            if !crlf.is_empty() {
                return Err(());
            }
        }
    }

    pub async fn read_body(&mut self, f: Framing, max: usize) -> Result<Vec<u8>, ()> {
        match f {
            Framing::Empty => Ok(Vec::new()),
            Framing::Length(n) => {
                if n > max {
                    return Err(());
                }
                self.exact(n).await
            }
            Framing::Chunked => self.chunked(max).await,
            Framing::Close => {
                loop {
                    if self.buf.len() > max {
                        return Err(());
                    }
                    if !self.more().await? {
                        break;
                    }
                }
                if self.buf.len() > max {
                    return Err(());
                }
                Ok(std::mem::take(&mut self.buf))
            }
        }
    }
}

fn header_values<'a>(h: &'a Headers, name: &str) -> Vec<&'a str> {
    h.iter()
        .filter(|(n, _)| n.as_str() == name)
        .map(|(_, v)| v.as_str())
        .collect()
}

pub fn framing(h: &Headers, is_response: bool) -> Result<Framing, ()> {
    let te = header_values(h, "transfer-encoding");
    let cl = header_values(h, "content-length");
    if !te.is_empty() {
        if !cl.is_empty() {
            return Err(());
        }
        if te.len() == 1 && te[0].eq_ignore_ascii_case("chunked") {
            return Ok(Framing::Chunked);
        }
        return Err(());
    }
    if !cl.is_empty() {
        let first = cl[0];
        if cl.iter().any(|v| *v != first) {
            return Err(());
        }
        if first.is_empty() || !first.bytes().all(|b| b.is_ascii_digit()) {
            return Err(());
        }
        let n: usize = first.parse().map_err(|_| ())?;
        return Ok(Framing::Length(n));
    }
    if is_response {
        Ok(Framing::Close)
    } else {
        Ok(Framing::Empty)
    }
}

pub struct Request {
    pub method: String,
    pub target: String,
    pub body: Vec<u8>,
    pub keep_alive: bool,
}

pub async fn read_request<S: AsyncRead + AsyncWrite + Unpin>(
    c: &mut Conn<S>,
) -> Result<Option<Request>, ()> {
    let (first, headers) = match c.read_head().await? {
        None => return Ok(None),
        Some(x) => x,
    };
    let parts: Vec<&str> = first.split(' ').collect();
    if parts.len() != 3 || parts[0].is_empty() || parts[1].is_empty() {
        return Err(());
    }
    let method = parts[0].to_string();
    let target = parts[1].to_string();
    let http11 = match parts[2] {
        "HTTP/1.1" => true,
        "HTTP/1.0" => false,
        _ => return Err(()),
    };
    let mut close = false;
    let mut ka = false;
    for v in header_values(&headers, "connection") {
        for t in v.split(',') {
            let t = t.trim();
            if t.eq_ignore_ascii_case("close") {
                close = true;
            } else if t.eq_ignore_ascii_case("keep-alive") {
                ka = true;
            }
        }
    }
    let keep_alive = if http11 { !close } else { ka && !close };
    let f = framing(&headers, false)?;
    let expect = header_values(&headers, "expect")
        .iter()
        .any(|v| v.eq_ignore_ascii_case("100-continue"));
    let has_body = !matches!(f, Framing::Empty | Framing::Length(0));
    if expect && http11 && has_body {
        if let Framing::Length(n) = f {
            if n > MAX_REQUEST_BODY {
                return Err(());
            }
        }
        c.s.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .await
            .map_err(|_| ())?;
        c.s.flush().await.map_err(|_| ())?;
    }
    let body = c.read_body(f, MAX_REQUEST_BODY).await?;
    Ok(Some(Request {
        method,
        target,
        body,
        keep_alive,
    }))
}

fn reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        503 => "Service Unavailable",
        _ => "Unknown",
    }
}

pub async fn write_response<S: AsyncRead + AsyncWrite + Unpin>(
    c: &mut Conn<S>,
    code: u16,
    body: &str,
    keep: bool,
) -> Result<(), ()> {
    let mut h = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\n",
        code,
        reason(code),
        body.len()
    );
    if code == 405 {
        h.push_str("Allow: POST\r\n");
    }
    h.push_str(if keep {
        "Connection: keep-alive\r\n"
    } else {
        "Connection: close\r\n"
    });
    h.push_str("\r\n");
    h.push_str(body);
    c.s.write_all(h.as_bytes()).await.map_err(|_| ())?;
    c.s.flush().await.map_err(|_| ())?;
    if !keep {
        let _ = c.s.shutdown().await;
    }
    Ok(())
}

// ---------------------------------------------------------------- client

pub struct Url {
    host: String,
    port: u16,
    host_header: String,
    path: String,
}

pub fn parse_url(u: &str) -> Option<Url> {
    let u = u.trim();
    let scheme = u.get(..7)?;
    if !scheme.eq_ignore_ascii_case("http://") {
        return None;
    }
    let rest = &u[7..];
    let end = rest
        .find(|c: char| c == '/' || c == '?' || c == '#')
        .unwrap_or(rest.len());
    let authority = &rest[..end];
    let mut path = rest[end..].to_string();
    if let Some(p) = path.find('#') {
        path.truncate(p);
    }
    if path.is_empty() || path.starts_with('?') {
        path.insert(0, '/');
    }
    let hostport = authority.rsplit('@').next()?;
    let (host, port) = if let Some(r) = hostport.strip_prefix('[') {
        let close = r.find(']')?;
        let h = &r[..close];
        let after = &r[close + 1..];
        let port: u16 = if after.is_empty() {
            80
        } else {
            after.strip_prefix(':')?.parse().ok()?
        };
        (h.to_string(), port)
    } else if let Some((h, p)) = hostport.rsplit_once(':') {
        let port: u16 = if p.is_empty() { 80 } else { p.parse().ok()? };
        (h.to_string(), port)
    } else {
        (hostport.to_string(), 80)
    };
    if host.is_empty() {
        return None;
    }
    Some(Url {
        host,
        port,
        host_header: hostport.to_string(),
        path,
    })
}

/// GET the URL; succeeds only on status 200 with a body of at most `max`
/// bytes. Redirects are not followed (any non-200 is a failure).
pub async fn http_get(u: &Url, max: usize) -> Result<Vec<u8>, ()> {
    let s = TcpStream::connect((u.host.as_str(), u.port))
        .await
        .map_err(|_| ())?;
    let _ = s.set_nodelay(true);
    let mut c = Conn::new(s);
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nUser-Agent: token-check\r\nConnection: close\r\n\r\n",
        u.path, u.host_header
    );
    c.s.write_all(req.as_bytes()).await.map_err(|_| ())?;
    c.s.flush().await.map_err(|_| ())?;
    let (first, headers) = c.read_head().await?.ok_or(())?;
    let mut it = first.split_whitespace();
    let ver = it.next().ok_or(())?;
    if !ver.starts_with("HTTP/1.") {
        return Err(());
    }
    let code: u16 = it.next().ok_or(())?.parse().map_err(|_| ())?;
    if code != 200 {
        return Err(());
    }
    let f = framing(&headers, true)?;
    c.read_body(f, max).await
}
