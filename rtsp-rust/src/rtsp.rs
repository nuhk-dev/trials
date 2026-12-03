//! One RTSP session per camera connection, with reconnect and backoff.

use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::{Duration, Instant};

use crate::auth::{parse_challenge, Auth, Challenge};
use crate::h264::{parse_sr, Done, Video};
use crate::sink::{Frame, Sink};
use crate::Camera;

const RTP_TIMEOUT: Duration = Duration::from_secs(5);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(10);
/// Frames held while waiting for the first sender report.
const EARLY_LIMIT: usize = 4 * 1024 * 1024;

pub fn camera_loop(cam: Camera, sink_addr: String) {
    let mut backoff: u64 = 1;
    loop {
        let mut passed = false;
        let result = catch_unwind(AssertUnwindSafe(|| run_session(&cam, &sink_addr, &mut passed)));
        match result {
            Ok(Ok(())) => eprintln!("[{}] session ended", cam.name),
            Ok(Err(e)) => eprintln!("[{}] session ended: {}", cam.name, e),
            Err(_) => eprintln!("[{}] session ended by an internal error", cam.name),
        }
        if passed {
            backoff = 1;
        }
        std::thread::sleep(Duration::from_secs(backoff));
        backoff = (backoff * 2).min(30);
    }
}

fn run_session(cam: &Camera, sink_addr: &str, passed: &mut bool) -> Result<(), String> {
    let (host, port) =
        crate::url::host_port(&cam.url).ok_or_else(|| format!("bad url {}", cam.url))?;
    let stream = crate::connect_any((host.as_str(), port), Duration::from_secs(5))?;
    let _ = stream.set_nodelay(true);
    stream
        .set_read_timeout(Some(Duration::from_millis(100)))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;
    let mut s = Session::new(cam, sink_addr, stream);
    let r = s.run();
    *passed = s.out.passed;
    s.out.finish();
    let _ = s.stream.shutdown(std::net::Shutdown::Both);
    r
}

// ---------------------------------------------------------------- messages

pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn headers_all(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

enum Message {
    Data { channel: u8, payload: Vec<u8> },
    Request { cseq: Option<String> },
    Response(Response),
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

fn looks_like_start(prefix: &[u8]) -> bool {
    if prefix.is_empty() {
        return true;
    }
    if b"RTSP/".starts_with(prefix) || prefix.starts_with(b"RTSP/") {
        return true;
    }
    if !prefix[0].is_ascii_uppercase() {
        return false;
    }
    prefix
        .iter()
        .all(|c| c.is_ascii_uppercase() || *c == b'_' || *c == b'-' || *c == b' ')
}

/// Parse one message from the front of `buf`.
/// Ok(None): need more data. Ok(Some((None, n))): skip n bytes.
fn parse_message(buf: &[u8]) -> Result<Option<(Option<Message>, usize)>, String> {
    let mut i = 0;
    while i < buf.len() && (buf[i] == b'\r' || buf[i] == b'\n') {
        i += 1;
    }
    if i > 0 {
        return Ok(Some((None, i)));
    }
    if buf.is_empty() {
        return Ok(None);
    }
    if buf[0] == b'$' {
        if buf.len() < 4 {
            return Ok(None);
        }
        let len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
        if buf.len() < 4 + len {
            return Ok(None);
        }
        return Ok(Some((
            Some(Message::Data {
                channel: buf[1],
                payload: buf[4..4 + len].to_vec(),
            }),
            4 + len,
        )));
    }
    if !looks_like_start(&buf[..buf.len().min(5)]) {
        return Err("unreadable data from camera".to_string());
    }
    let end = match find(buf, b"\r\n\r\n") {
        Some(p) => p,
        None => {
            if buf.len() > 65536 {
                return Err("message header too long".to_string());
            }
            return Ok(None);
        }
    };
    let head = std::str::from_utf8(&buf[..end]).map_err(|_| "unreadable message header".to_string())?;
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("").trim();
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            match headers.last_mut() {
                Some(last) => {
                    last.1.push(' ');
                    last.1.push_str(line.trim());
                    continue;
                }
                None => return Err("unreadable header line".to_string()),
            }
        }
        let c = line
            .find(':')
            .ok_or_else(|| "unreadable header line".to_string())?;
        headers.push((line[..c].trim().to_string(), line[c + 1..].trim().to_string()));
    }
    let clen = match headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
    {
        Some((_, v)) => v
            .trim()
            .parse::<usize>()
            .map_err(|_| "bad Content-Length".to_string())?,
        None => 0,
    };
    if clen > 4 * 1024 * 1024 {
        return Err("body too large".to_string());
    }
    let total = end + 4 + clen;
    if buf.len() < total {
        return Ok(None);
    }
    let body = buf[end + 4..total].to_vec();
    if first.starts_with("RTSP/") {
        let mut parts = first.split_whitespace();
        parts.next();
        let status = parts
            .next()
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| "bad status line".to_string())?;
        Ok(Some((
            Some(Message::Response(Response {
                status,
                headers,
                body,
            })),
            total,
        )))
    } else {
        let parts: Vec<&str> = first.split_whitespace().collect();
        if parts.len() != 3 || !parts[2].starts_with("RTSP/") {
            return Err("bad request line".to_string());
        }
        let cseq = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("cseq"))
            .map(|(_, v)| v.clone());
        Ok(Some((Some(Message::Request { cseq }), total)))
    }
}

fn parse_interleaved(t: &str) -> Option<(u8, u8)> {
    for part in t.split(';') {
        let part = part.trim();
        if let Some(eq) = part.find('=') {
            if part[..eq].trim().eq_ignore_ascii_case("interleaved") {
                let v = part[eq + 1..].trim();
                let mut it = v.split('-');
                let a: u8 = it.next()?.trim().parse().ok()?;
                let b: u8 = match it.next() {
                    Some(x) => x.trim().parse().ok()?,
                    None => a.wrapping_add(1),
                };
                return Some((a, b));
            }
        }
    }
    None
}

/// Session id and timeout (seconds) from a Session header.
fn parse_session(v: &str) -> (Option<String>, Option<u64>) {
    let mut parts = v.split(';');
    let id = parts
        .next()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let mut timeout = None;
    for p in parts {
        let p = p.trim();
        if let Some(eq) = p.find('=') {
            if p[..eq].trim().eq_ignore_ascii_case("timeout") {
                timeout = p[eq + 1..].trim().parse::<u64>().ok().filter(|t| *t > 0);
            }
        }
    }
    (id, timeout)
}

fn resolve_control(base: &str, c: &str) -> String {
    if c == "*" {
        base.to_string()
    } else {
        crate::url::resolve(base, c)
    }
}

// ---------------------------------------------------------------- output

struct Clock {
    epoch: i64,
    base: i64,
    last_ts: u32,
    last_ext: i64,
}

/// Turns complete frames into recorder frames: waits for the first sender
/// report, computes PTS, and owns this session's recorder connection.
struct Output {
    camera: String,
    sink_addr: String,
    clock: Option<Clock>,
    early: Vec<Done>,
    early_bytes: usize,
    early_need_key: bool,
    sink: Option<Sink>,
    passed: bool,
}

impl Output {
    fn new(camera: String, sink_addr: String) -> Output {
        Output {
            camera,
            sink_addr,
            clock: None,
            early: Vec::new(),
            early_bytes: 0,
            early_need_key: false,
            sink: None,
            passed: false,
        }
    }

    fn on_sr(&mut self, sr: (u32, u32, u32)) {
        if self.clock.is_some() {
            return;
        }
        let (sec, frac, rtp) = sr;
        let epoch = (sec as i64 - 2_208_988_800) * 1000 + (((frac as u64) * 1000) >> 32) as i64;
        self.clock = Some(Clock {
            epoch,
            base: rtp as i64,
            last_ts: rtp,
            last_ext: rtp as i64,
        });
        let early = std::mem::take(&mut self.early);
        self.early_bytes = 0;
        for d in early {
            self.emit(d);
        }
    }

    fn on_frame(&mut self, d: Done) {
        if self.clock.is_none() {
            if self.early_need_key {
                if !d.key {
                    return;
                }
                self.early_need_key = false;
            }
            self.early_bytes += d.size;
            self.early.push(d);
            if self.early_bytes > EARLY_LIMIT {
                self.early.clear();
                self.early_bytes = 0;
                self.early_need_key = true;
            }
            return;
        }
        self.emit(d);
    }

    fn emit(&mut self, d: Done) {
        let (pts, epoch) = match self.clock.as_mut() {
            Some(c) => {
                let delta = d.ts.wrapping_sub(c.last_ts) as i32 as i64;
                c.last_ext += delta;
                c.last_ts = d.ts;
                (c.last_ext - c.base, c.epoch)
            }
            None => return,
        };
        if pts < 0 {
            return;
        }
        if self.sink.is_none() {
            self.sink = Some(Sink::start(
                self.camera.clone(),
                self.sink_addr.clone(),
                epoch,
            ));
        }
        let size = 14 + d.nals.iter().map(|n| 4 + n.len()).sum::<usize>();
        if let Some(s) = &self.sink {
            s.push(Frame {
                key: d.key,
                pts: pts as u64,
                nals: d.nals,
                config: d.config,
                size,
            });
            self.passed = true;
        }
    }

    fn finish(&mut self) {
        self.early.clear();
        if let Some(s) = self.sink.take() {
            s.close();
        }
    }
}

// ---------------------------------------------------------------- session

struct Pending {
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    chain: u32,
    had_auth: bool,
    stale_retried: bool,
    want: bool,
}

struct KeepAlive {
    url: String,
    session: Option<String>,
    interval: Duration,
}

struct Session<'a> {
    cam: &'a Camera,
    stream: TcpStream,
    buf: Vec<u8>,
    rd: Vec<u8>,
    cseq: u32,
    auth: Auth,
    pending: HashMap<u32, Pending>,
    done: HashMap<u32, Response>,
    rtp_ch: Option<u8>,
    rtcp_ch: Option<u8>,
    watch_rtp: bool,
    last_rtp: Instant,
    keepalive: Option<KeepAlive>,
    last_keepalive: Instant,
    video: Video,
    out: Output,
}

impl<'a> Session<'a> {
    fn new(cam: &'a Camera, sink_addr: &str, stream: TcpStream) -> Session<'a> {
        Session {
            cam,
            stream,
            buf: Vec::with_capacity(256 * 1024),
            rd: vec![0u8; 64 * 1024],
            cseq: 0,
            auth: Auth::None,
            pending: HashMap::new(),
            done: HashMap::new(),
            rtp_ch: None,
            rtcp_ch: None,
            watch_rtp: false,
            last_rtp: Instant::now(),
            keepalive: None,
            last_keepalive: Instant::now(),
            video: Video::new(),
            out: Output::new(cam.name.clone(), sink_addr.to_string()),
        }
    }

    fn run(&mut self) -> Result<(), String> {
        let url = self.cam.url.clone();

        // DESCRIBE
        let resp = self.request(
            "DESCRIBE",
            &url,
            vec![("Accept".to_string(), "application/sdp".to_string())],
        )?;
        let base = match resp
            .header("content-base")
            .or_else(|| resp.header("content-location"))
        {
            Some(b) if !b.trim().is_empty() => crate::url::resolve(&url, b.trim()),
            _ => url.clone(),
        };
        let body = String::from_utf8_lossy(&resp.body).into_owned();
        let sdp = crate::sdp::parse(&body).ok_or_else(|| "no H264 video in SDP".to_string())?;
        let control = match &sdp.media_control {
            Some(c) => resolve_control(&base, c),
            None => base.clone(),
        };
        let aggregate = match &sdp.session_control {
            Some(c) => resolve_control(&base, c),
            None => url.clone(),
        };
        self.video.set_payload_type(sdp.pt);
        for nal in &sdp.sprops {
            self.video.add_config_nal(nal);
        }

        // SETUP
        let resp = self.request(
            "SETUP",
            &control,
            vec![(
                "Transport".to_string(),
                "RTP/AVP/TCP;unicast;interleaved=0-1".to_string(),
            )],
        )?;
        let (rtp_ch, rtcp_ch) = resp
            .header("transport")
            .and_then(parse_interleaved)
            .unwrap_or((0, 1));
        self.rtp_ch = Some(rtp_ch);
        self.rtcp_ch = Some(rtcp_ch);
        let (sid, setup_timeout) = match resp.header("session") {
            Some(v) => parse_session(v),
            None => (None, None),
        };

        // PLAY
        let mut headers = Vec::new();
        if let Some(id) = &sid {
            headers.push(("Session".to_string(), id.clone()));
        }
        headers.push(("Range".to_string(), "npt=0.000-".to_string()));
        self.watch_rtp = true;
        self.last_rtp = Instant::now();
        let play_sent = Instant::now();
        let resp = self.request("PLAY", &aggregate, headers)?;
        let play_timeout = resp.header("session").and_then(|v| parse_session(v).1);
        let timeout = play_timeout.or(setup_timeout).unwrap_or(60);
        // strictly less than a third of the timeout
        let interval = Duration::from_millis((timeout.min(86_400) * 300).max(300));
        self.keepalive = Some(KeepAlive {
            url: aggregate,
            session: sid,
            interval,
        });
        self.last_keepalive = play_sent;
        eprintln!("[{}] playing", self.cam.name);

        loop {
            self.pump()?;
        }
    }

    /// Send a request and wait for its final 2xx response.
    fn request(
        &mut self,
        method: &str,
        url: &str,
        headers: Vec<(String, String)>,
    ) -> Result<Response, String> {
        let chain = self.send_request(method, url, headers, None, false, true)?;
        let deadline = Instant::now() + RESPONSE_TIMEOUT;
        loop {
            if let Some(r) = self.done.remove(&chain) {
                return Ok(r);
            }
            if Instant::now() > deadline {
                return Err(format!("no response to {}", method));
            }
            self.pump()?;
        }
    }

    fn send_request(
        &mut self,
        method: &str,
        url: &str,
        headers: Vec<(String, String)>,
        chain: Option<u32>,
        stale_retried: bool,
        want: bool,
    ) -> Result<u32, String> {
        self.cseq += 1;
        let cseq = self.cseq;
        let mut msg = format!("{} {} RTSP/1.0\r\nCSeq: {}\r\n", method, url, cseq);
        for (k, v) in &headers {
            msg.push_str(&format!("{}: {}\r\n", k, v));
        }
        let authz = self
            .auth
            .authorization(&self.cam.username, &self.cam.password, method, url);
        let had_auth = authz.is_some();
        if let Some(a) = authz {
            msg.push_str(&format!("Authorization: {}\r\n", a));
        }
        msg.push_str("User-Agent: app\r\n\r\n");
        self.stream
            .write_all(msg.as_bytes())
            .map_err(|e| format!("write to camera: {}", e))?;
        self.pending.insert(
            cseq,
            Pending {
                method: method.to_string(),
                url: url.to_string(),
                headers,
                chain: chain.unwrap_or(cseq),
                had_auth,
                stale_retried,
                want,
            },
        );
        Ok(cseq)
    }

    /// Read what is available, handle every complete message, check timers.
    fn pump(&mut self) -> Result<(), String> {
        match self.stream.read(&mut self.rd[..]) {
            Ok(0) => return Err("connection closed by camera".to_string()),
            Ok(n) => self.buf.extend_from_slice(&self.rd[..n]),
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(format!("read from camera: {}", e)),
        }
        let mut off = 0;
        let mut result: Result<(), String> = Ok(());
        while off < self.buf.len() {
            match parse_message(&self.buf[off..]) {
                Err(e) => {
                    result = Err(e);
                    break;
                }
                Ok(None) => break,
                Ok(Some((msg, n))) => {
                    off += n;
                    if let Some(m) = msg {
                        if let Err(e) = self.dispatch(m) {
                            result = Err(e);
                            break;
                        }
                    }
                }
            }
        }
        self.buf.drain(..off);
        result?;
        self.check_timers()
    }

    fn dispatch(&mut self, m: Message) -> Result<(), String> {
        match m {
            Message::Data { channel, payload } => {
                if Some(channel) == self.rtp_ch {
                    self.last_rtp = Instant::now();
                    let mut done = Vec::new();
                    self.video.on_rtp(&payload, &mut done);
                    for d in done {
                        self.out.on_frame(d);
                    }
                } else if Some(channel) == self.rtcp_ch {
                    if let Some(sr) = parse_sr(&payload) {
                        self.out.on_sr(sr);
                    }
                }
                Ok(())
            }
            Message::Request { cseq } => {
                let mut msg = String::from("RTSP/1.0 501 Not Implemented\r\n");
                if let Some(c) = cseq {
                    msg.push_str(&format!("CSeq: {}\r\n", c));
                }
                msg.push_str("\r\n");
                self.stream
                    .write_all(msg.as_bytes())
                    .map_err(|e| format!("write to camera: {}", e))
            }
            Message::Response(r) => self.on_response(r),
        }
    }

    fn on_response(&mut self, resp: Response) -> Result<(), String> {
        let cseq = match resp.header("cseq").and_then(|v| v.trim().parse::<u32>().ok()) {
            Some(c) => c,
            None => return Ok(()),
        };
        let p = match self.pending.remove(&cseq) {
            Some(p) => p,
            None => return Ok(()),
        };
        if resp.status == 401 {
            if let Some(stale) = self.answer_401(&p, &resp) {
                self.send_request(&p.method, &p.url, p.headers.clone(), Some(p.chain), stale, p.want)?;
                return Ok(());
            }
            return Err(format!("{} {}: 401 that cannot be answered", p.method, p.url));
        }
        if !(200..300).contains(&resp.status) {
            return Err(format!("{} {}: status {}", p.method, p.url, resp.status));
        }
        if p.want {
            self.done.insert(p.chain, resp);
        }
        Ok(())
    }

    /// Decide how to answer a 401. Some(stale_retried) to resend, None to give up.
    fn answer_401(&mut self, p: &Pending, resp: &Response) -> Option<bool> {
        let challenges: Vec<Challenge> = resp
            .headers_all("www-authenticate")
            .into_iter()
            .filter_map(parse_challenge)
            .collect();
        let digest = challenges
            .iter()
            .find(|c| c.scheme.eq_ignore_ascii_case("digest"));
        let basic = challenges
            .iter()
            .any(|c| c.scheme.eq_ignore_ascii_case("basic"));
        if !p.had_auth {
            if let Some(d) = digest {
                self.auth = Auth::digest_from(d);
            } else if basic {
                self.auth = Auth::Basic;
            } else {
                return None;
            }
            return Some(false);
        }
        if p.stale_retried {
            return None;
        }
        if let Some(d) = digest {
            let stale = d
                .param("stale")
                .map(|v| v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            if stale {
                self.auth = Auth::digest_from(d);
                return Some(true);
            }
        }
        None
    }

    fn check_timers(&mut self) -> Result<(), String> {
        if self.watch_rtp && self.last_rtp.elapsed() >= RTP_TIMEOUT {
            return Err("no RTP for 5 seconds".to_string());
        }
        let due = match &self.keepalive {
            Some(k) if self.last_keepalive.elapsed() >= k.interval => {
                Some((k.url.clone(), k.session.clone()))
            }
            _ => None,
        };
        if let Some((url, session)) = due {
            let mut headers = Vec::new();
            if let Some(id) = session {
                headers.push(("Session".to_string(), id));
            }
            self.last_keepalive = Instant::now();
            self.send_request("GET_PARAMETER", &url, headers, None, false, false)?;
        }
        Ok(())
    }
}
