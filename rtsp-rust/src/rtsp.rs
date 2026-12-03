//! One RTSP session per camera connection: DESCRIBE, SETUP, PLAY, keepalive, auth,
//! interleaved RTP/RTCP, and reconnecting with backoff.

use crate::h264::{Depacketizer, OutFrame};
use crate::sink::SinkHandle;
use crate::util::{self, Challenge};
use crate::CameraCfg;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const RTP_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HEADER: usize = 64 * 1024;
const MAX_BODY: usize = 4 * 1024 * 1024;

pub struct End(pub String);
type R<T> = Result<T, End>;

fn fail<T>(why: impl Into<String>) -> R<T> {
    Err(End(why.into()))
}

type Headers = Vec<(String, String)>;

fn hget<'a>(h: &'a Headers, name: &str) -> Option<&'a str> {
    h.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

struct Response {
    code: u16,
    headers: Headers,
    body: Vec<u8>,
}

impl Response {
    fn header(&self, n: &str) -> Option<&str> {
        hget(&self.headers, n)
    }
    fn cseq(&self) -> Option<u32> {
        self.header("CSeq").and_then(|v| v.trim().parse().ok())
    }
    fn ok(&self) -> bool {
        (200..300).contains(&self.code)
    }
}

enum Msg {
    Data(u8, Vec<u8>),
    Resp(Response),
    Req(Headers),
}

struct Pending {
    method: &'static str,
    url: String,
    extra: Vec<(String, String)>,
    cseq: u32,
    with_auth: bool,
    stale_retried: bool,
}

enum Auth {
    Basic(String),
    Digest {
        realm: String,
        nonce: String,
        opaque: Option<String>,
        algorithm: Option<String>,
        qop: bool,
        nc: u32,
    },
}

fn md5hex(s: &str) -> String {
    format!("{:x}", md5::compute(s.as_bytes()))
}

fn cnonce() -> String {
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let h = md5hex(&format!("{}:{:?}", t, thread::current().id()));
    h[..16].to_string()
}

impl Auth {
    fn from_digest(c: &Challenge) -> Auth {
        let qop = c
            .get("qop")
            .map(|q| q.split(',').any(|t| t.trim().eq_ignore_ascii_case("auth")))
            .unwrap_or(false);
        Auth::Digest {
            realm: c.get("realm").unwrap_or("").to_string(),
            nonce: c.get("nonce").unwrap_or("").to_string(),
            opaque: c.get("opaque").map(|s| s.to_string()),
            algorithm: c.get("algorithm").map(|s| s.to_string()),
            qop,
            nc: 0,
        }
    }

    fn header(&mut self, method: &str, uri: &str, user: &str, pass: &str) -> String {
        match self {
            Auth::Basic(token) => format!("Basic {}", token),
            Auth::Digest {
                realm,
                nonce,
                opaque,
                algorithm,
                qop,
                nc,
            } => {
                let ha1 = md5hex(&format!("{}:{}:{}", user, realm, pass));
                let ha2 = md5hex(&format!("{}:{}", method, uri));
                let mut h;
                if *qop {
                    *nc += 1;
                    let ncs = format!("{:08x}", *nc);
                    let cn = cnonce();
                    let resp = md5hex(&format!("{}:{}:{}:{}:auth:{}", ha1, nonce, ncs, cn, ha2));
                    h = format!(
                        "Digest username=\"{}\", realm=\"{}\", nonce=\"{}\", uri=\"{}\", response=\"{}\", qop=auth, nc={}, cnonce=\"{}\"",
                        user, realm, nonce, uri, resp, ncs, cn
                    );
                } else {
                    let resp = md5hex(&format!("{}:{}:{}", ha1, nonce, ha2));
                    h = format!(
                        "Digest username=\"{}\", realm=\"{}\", nonce=\"{}\", uri=\"{}\", response=\"{}\"",
                        user, realm, nonce, uri, resp
                    );
                }
                if let Some(o) = opaque {
                    h.push_str(&format!(", opaque=\"{}\"", o));
                }
                if let Some(a) = algorithm {
                    h.push_str(&format!(", algorithm={}", a));
                }
                h
            }
        }
    }
}

/// `Session: id;timeout=N` -> (id, timeout).
fn parse_session(v: &str) -> (String, Option<u64>) {
    let mut parts = v.split(';');
    let id = parts.next().unwrap_or("").trim().to_string();
    let mut timeout = None;
    for p in parts {
        let p = p.trim();
        if let Some(i) = p.find('=') {
            if p[..i].trim().eq_ignore_ascii_case("timeout") {
                timeout = p[i + 1..].trim().parse::<u64>().ok();
            }
        }
    }
    (id, timeout)
}

/// `interleaved=a-b` from a Transport header.
fn parse_interleaved(v: &str) -> Option<(u8, u8)> {
    for part in v.split(';') {
        let part = part.trim();
        if let Some(i) = part.find('=') {
            if part[..i].trim().eq_ignore_ascii_case("interleaved") {
                let val = part[i + 1..].trim();
                let mut it = val.split('-');
                let a = it.next()?.trim().parse::<u8>().ok()?;
                let b = match it.next() {
                    Some(b) => b.trim().parse::<u8>().ok()?,
                    None => a.wrapping_add(1),
                };
                return Some((a, b));
            }
        }
    }
    None
}

/// Returns (end of header text, start of body).
fn find_header_end(b: &[u8]) -> Option<(usize, usize)> {
    for i in 0..b.len() {
        if b[i] == b'\n' {
            if i + 1 < b.len() && b[i + 1] == b'\n' {
                return Some((i, i + 2));
            }
            if i + 2 < b.len() && b[i + 1] == b'\r' && b[i + 2] == b'\n' {
                return Some((i, i + 3));
            }
        }
    }
    None
}

pub fn run_camera(cam: CameraCfg, sink: String) {
    let mut delay = 1u64;
    loop {
        let mut passed = false;
        let res = catch_unwind(AssertUnwindSafe(|| run_session(&cam, &sink, &mut passed)));
        match res {
            Ok(Ok(())) => {}
            Ok(Err(End(why))) => eprintln!("[{}] session ended: {}", cam.camera, why),
            Err(_) => eprintln!("[{}] session ended: internal error", cam.camera),
        }
        if passed {
            delay = 1;
        }
        thread::sleep(Duration::from_secs(delay));
        delay = (delay * 2).min(30);
    }
}

fn connect(host: &str, port: u16) -> R<TcpStream> {
    let addrs = (host, port)
        .to_socket_addrs()
        .map_err(|e| End(format!("resolve {}: {}", host, e)))?;
    let mut last = String::from("no address");
    for a in addrs {
        match TcpStream::connect_timeout(&a, Duration::from_secs(3)) {
            Ok(s) => return Ok(s),
            Err(e) => last = format!("connect {}: {}", a, e),
        }
    }
    fail(last)
}

fn run_session(cam: &CameraCfg, sink: &str, passed: &mut bool) -> R<()> {
    let (host, port) = match util::host_port(&cam.url) {
        Some(x) => x,
        None => return fail(format!("bad url {}", cam.url)),
    };
    let stream = connect(&host, port)?;
    let _ = stream.set_nodelay(true);
    stream
        .set_read_timeout(Some(Duration::from_millis(100)))
        .map_err(|e| End(format!("socket: {}", e)))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| End(format!("socket: {}", e)))?;
    let mut s = Session {
        cam,
        sink_addr: sink,
        passed,
        stream,
        buf: Vec::with_capacity(256 * 1024),
        pos: 0,
        scratch: vec![0u8; 64 * 1024],
        cseq: 0,
        auth: None,
        session_id: None,
        last_rtp: Instant::now(),
        rtp_ch: 0,
        rtcp_ch: 1,
        depack: None,
        sink: None,
        frames: Vec::new(),
    };
    s.run()
}

struct Session<'a> {
    cam: &'a CameraCfg,
    sink_addr: &'a str,
    passed: &'a mut bool,
    stream: TcpStream,
    buf: Vec<u8>,
    pos: usize,
    scratch: Vec<u8>,
    cseq: u32,
    auth: Option<Auth>,
    session_id: Option<String>,
    last_rtp: Instant,
    rtp_ch: u8,
    rtcp_ch: u8,
    depack: Option<Depacketizer>,
    sink: Option<SinkHandle>,
    frames: Vec<OutFrame>,
}

impl<'a> Session<'a> {
    fn run(&mut self) -> R<()> {
        let url = self.cam.url.clone();

        let r = self.request("DESCRIBE", &url, &[("Accept", "application/sdp")])?;
        let base = r
            .header("Content-Base")
            .or_else(|| r.header("Content-Location"))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| url.clone());
        let text = String::from_utf8_lossy(&r.body).into_owned();
        let sdp = util::parse_sdp(&text);
        let media = match sdp.media {
            Some(m) => m,
            None => return fail("no H264/90000 video in the SDP"),
        };
        let control = match &media.control {
            Some(c) => util::resolve(&base, c),
            None => base.clone(),
        };
        let aggregate = match &sdp.session_control {
            Some(c) => util::resolve(&base, c),
            None => url.clone(),
        };
        let mut dp = Depacketizer::new(media.pt);
        if let Some(sp) = &media.sprop {
            dp.set_sprop(sp);
        }
        self.depack = Some(dp);

        let r = self.request(
            "SETUP",
            &control,
            &[("Transport", "RTP/AVP/TCP;unicast;interleaved=0-1")],
        )?;
        let mut timeout_s: u64 = 60;
        if let Some(v) = r.header("Session") {
            let (id, t) = parse_session(v);
            if !id.is_empty() {
                self.session_id = Some(id);
            }
            if let Some(t) = t {
                timeout_s = t;
            }
        }
        if let Some(tr) = r.header("Transport") {
            if let Some((a, b)) = parse_interleaved(tr) {
                self.rtp_ch = a;
                self.rtcp_ch = b;
            }
        }

        let mut last_ka = Instant::now();
        let r = self.request("PLAY", &aggregate, &[("Range", "npt=0.000-")])?;
        if let Some(v) = r.header("Session") {
            if let (_, Some(t)) = parse_session(v) {
                timeout_s = t;
            }
        }
        // Keepalive well before a third of the timeout has passed.
        let interval = Duration::from_millis((timeout_s.saturating_mul(1000) / 3 * 8 / 10).max(500));

        let mut pendings: Vec<Pending> = Vec::new();
        loop {
            self.watchdog()?;
            if last_ka.elapsed() >= interval {
                let mut p = Pending {
                    method: "GET_PARAMETER",
                    url: aggregate.clone(),
                    extra: Vec::new(),
                    cseq: 0,
                    with_auth: false,
                    stale_retried: false,
                };
                self.send(&mut p)?;
                pendings.push(p);
                if pendings.len() > 8 {
                    pendings.remove(0);
                }
                last_ka = Instant::now();
            }
            let m = match self.poll()? {
                Some(m) => m,
                None => continue,
            };
            match m {
                Msg::Resp(r) => {
                    let idx = pendings.iter().position(|p| Some(p.cseq) == r.cseq());
                    match idx {
                        Some(i) => {
                            let mut p = pendings.remove(i);
                            if r.ok() {
                                continue;
                            }
                            if r.code == 401 && self.on_401(&mut p, &r)? {
                                pendings.push(p);
                                continue;
                            }
                            return fail(format!("{} answered {}", p.method, r.code));
                        }
                        None => {
                            if !r.ok() {
                                return fail(format!("camera answered {}", r.code));
                            }
                        }
                    }
                }
                other => self.dispatch(other)?,
            }
        }
    }

    fn watchdog(&self) -> R<()> {
        if self.last_rtp.elapsed() >= RTP_TIMEOUT {
            return fail("no RTP for 5 seconds");
        }
        Ok(())
    }

    /// Sends a request and waits for its response, handling everything else meanwhile.
    fn request(&mut self, method: &'static str, url: &str, extra: &[(&str, &str)]) -> R<Response> {
        let mut p = Pending {
            method,
            url: url.to_string(),
            extra: extra
                .iter()
                .map(|(a, b)| (a.to_string(), b.to_string()))
                .collect(),
            cseq: 0,
            with_auth: false,
            stale_retried: false,
        };
        self.send(&mut p)?;
        loop {
            self.watchdog()?;
            let m = match self.poll()? {
                Some(m) => m,
                None => continue,
            };
            match m {
                Msg::Resp(r) => {
                    if r.cseq() != Some(p.cseq) {
                        continue;
                    }
                    if r.ok() {
                        return Ok(r);
                    }
                    if r.code == 401 && self.on_401(&mut p, &r)? {
                        continue;
                    }
                    return fail(format!("{} answered {}", method, r.code));
                }
                other => self.dispatch(other)?,
            }
        }
    }

    fn send(&mut self, p: &mut Pending) -> R<()> {
        self.cseq += 1;
        p.cseq = self.cseq;
        let cam = self.cam;
        let user = cam.username.as_deref().unwrap_or("");
        let pass = cam.password.as_deref().unwrap_or("");
        let mut s = format!(
            "{} {} RTSP/1.0\r\nCSeq: {}\r\nUser-Agent: nuhk-rtsp\r\n",
            p.method, p.url, p.cseq
        );
        match self.auth.as_mut() {
            Some(a) => {
                let h = a.header(p.method, &p.url, user, pass);
                s.push_str("Authorization: ");
                s.push_str(&h);
                s.push_str("\r\n");
                p.with_auth = true;
            }
            None => p.with_auth = false,
        }
        if let Some(id) = &self.session_id {
            s.push_str("Session: ");
            s.push_str(id);
            s.push_str("\r\n");
        }
        for (k, v) in &p.extra {
            s.push_str(k);
            s.push_str(": ");
            s.push_str(v);
            s.push_str("\r\n");
        }
        s.push_str("\r\n");
        self.stream
            .write_all(s.as_bytes())
            .map_err(|e| End(format!("write: {}", e)))
    }

    /// Answers a 401 by resending the request. Returns false if it cannot be answered.
    fn on_401(&mut self, p: &mut Pending, r: &Response) -> R<bool> {
        let chals: Vec<Challenge> = r
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("WWW-Authenticate"))
            .filter_map(|(_, v)| util::parse_challenge(v))
            .collect();
        let digest = chals.iter().find(|c| c.scheme == "digest");
        let basic = chals.iter().find(|c| c.scheme == "basic");
        if !p.with_auth {
            if let Some(d) = digest {
                self.auth = Some(Auth::from_digest(d));
            } else if basic.is_some() {
                let cam = self.cam;
                let user = cam.username.as_deref().unwrap_or("");
                let pass = cam.password.as_deref().unwrap_or("");
                self.auth = Some(Auth::Basic(util::b64_encode(
                    format!("{}:{}", user, pass).as_bytes(),
                )));
            } else {
                return Ok(false);
            }
            self.send(p)?;
            return Ok(true);
        }
        if let Some(d) = digest {
            let stale = d
                .get("stale")
                .map(|s| s.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            if stale && !p.stale_retried {
                p.stale_retried = true;
                self.auth = Some(Auth::from_digest(d));
                self.send(p)?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn dispatch(&mut self, m: Msg) -> R<()> {
        match m {
            Msg::Data(ch, d) => {
                if ch == self.rtp_ch {
                    self.last_rtp = Instant::now();
                    if let Some(dp) = self.depack.as_mut() {
                        dp.on_rtp(&d, &mut self.frames);
                    }
                    self.emit();
                } else if ch == self.rtcp_ch {
                    if let Some(dp) = self.depack.as_mut() {
                        dp.on_rtcp(&d);
                    }
                }
            }
            Msg::Req(h) => {
                let mut s = String::from("RTSP/1.0 501 Not Implemented\r\n");
                if let Some(c) = hget(&h, "CSeq") {
                    s.push_str("CSeq: ");
                    s.push_str(c.trim());
                    s.push_str("\r\n");
                }
                s.push_str("\r\n");
                self.stream
                    .write_all(s.as_bytes())
                    .map_err(|e| End(format!("write: {}", e)))?;
            }
            Msg::Resp(_) => {}
        }
        Ok(())
    }

    fn emit(&mut self) {
        if self.frames.is_empty() {
            return;
        }
        let epoch = self.depack.as_ref().and_then(|d| d.epoch).unwrap_or(0);
        for f in self.frames.drain(..) {
            if self.sink.is_none() {
                self.sink = Some(SinkHandle::new(
                    self.cam.camera.clone(),
                    self.sink_addr.to_string(),
                    epoch,
                ));
            }
            if let Some(sink) = &self.sink {
                if sink.push(f) {
                    *self.passed = true;
                }
            }
        }
    }

    /// Next message from the camera, or None if nothing complete arrived within the read timeout.
    fn poll(&mut self) -> R<Option<Msg>> {
        if let Some(m) = self.parse()? {
            return Ok(Some(m));
        }
        if self.pos > 0 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        match self.stream.read(&mut self.scratch) {
            Ok(0) => fail("camera closed the connection"),
            Ok(n) => {
                self.buf.extend_from_slice(&self.scratch[..n]);
                self.parse()
            }
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) =>
            {
                Ok(None)
            }
            Err(e) => fail(format!("read: {}", e)),
        }
    }

    fn parse(&mut self) -> R<Option<Msg>> {
        while self.pos < self.buf.len() && (self.buf[self.pos] == b'\r' || self.buf[self.pos] == b'\n') {
            self.pos += 1;
        }
        let avail = &self.buf[self.pos..];
        if avail.is_empty() {
            return Ok(None);
        }
        if avail[0] == b'$' {
            if avail.len() < 4 {
                return Ok(None);
            }
            let ch = avail[1];
            let n = u16::from_be_bytes([avail[2], avail[3]]) as usize;
            if avail.len() < 4 + n {
                return Ok(None);
            }
            let data = avail[4..4 + n].to_vec();
            self.pos += 4 + n;
            return Ok(Some(Msg::Data(ch, data)));
        }
        if !avail[0].is_ascii_uppercase() {
            return fail("unreadable data from the camera");
        }
        let (hend, bstart) = match find_header_end(avail) {
            Some(x) => x,
            None => {
                if avail.len() > MAX_HEADER {
                    return fail("RTSP header too long");
                }
                return Ok(None);
            }
        };
        let head = String::from_utf8_lossy(&avail[..hend]).into_owned();
        let mut lines = head.split('\n').map(|l| l.trim_end_matches('\r'));
        let first = lines.next().unwrap_or("").trim().to_string();
        let mut headers: Headers = Vec::new();
        for l in lines {
            if l.trim().is_empty() {
                continue;
            }
            match l.find(':') {
                Some(i) => headers.push((l[..i].trim().to_string(), l[i + 1..].trim().to_string())),
                None => return fail("unreadable RTSP header line"),
            }
        }
        let clen = match hget(&headers, "Content-Length") {
            Some(v) => match v.trim().parse::<usize>() {
                Ok(n) => n,
                Err(_) => return fail("bad Content-Length"),
            },
            None => 0,
        };
        if clen > MAX_BODY {
            return fail("RTSP body too large");
        }
        if avail.len() < bstart + clen {
            return Ok(None);
        }
        let body = avail[bstart..bstart + clen].to_vec();
        let total = bstart + clen;
        let msg = if let Some(rest) = first.strip_prefix("RTSP/") {
            let mut parts = rest.split_whitespace();
            parts.next();
            let code = match parts.next().and_then(|c| c.parse::<u16>().ok()) {
                Some(c) => c,
                None => return fail("unreadable RTSP status line"),
            };
            Msg::Resp(Response {
                code,
                headers,
                body,
            })
        } else {
            let parts: Vec<&str> = first.split_whitespace().collect();
            if parts.len() != 3 || !parts[2].starts_with("RTSP/") {
                return fail("unreadable RTSP request line");
            }
            Msg::Req(headers)
        };
        self.pos += total;
        Ok(Some(msg))
    }
}
