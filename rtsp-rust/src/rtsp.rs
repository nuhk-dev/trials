//! RTSP 1.0 session over one TCP connection, RTP/RTCP interleaved.

use crate::auth::{self, Auth};
use crate::sdp;
use crate::urls;
use crate::video::Video;
use crate::CameraCfg;
use std::collections::HashMap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::time::{sleep, sleep_until, timeout, Duration, Instant};

pub type Res<T> = Result<T, String>;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const RTP_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HEADER: usize = 64 * 1024;
const MAX_BODY: usize = 1 << 20;

pub async fn camera_loop(cam: CameraCfg, sink: String) {
    let mut delay = Duration::from_secs(1);
    loop {
        let mut passed = false;
        if let Err(e) = run_session(&cam, &sink, &mut passed).await {
            eprintln!("[{}] session ended: {}", cam.camera, e);
        }
        if passed {
            delay = Duration::from_secs(1);
        }
        sleep(delay).await;
        delay = std::cmp::min(delay * 2, Duration::from_secs(30));
    }
}

async fn run_session(cam: &CameraCfg, sink: &str, passed: &mut bool) -> Res<()> {
    let (host, port) = urls::host_port(&cam.url)?;
    let stream = match timeout(
        Duration::from_secs(10),
        TcpStream::connect((host.as_str(), port)),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(format!("connect: {}", e)),
        Err(_) => return Err("connect: timed out".to_string()),
    };
    let _ = stream.set_nodelay(true);
    let (rd, wr) = stream.into_split();
    let now = Instant::now();
    let mut c = Conn {
        cam,
        rd,
        wr,
        buf: Vec::with_capacity(128 * 1024),
        pos: 0,
        rbuf: vec![0u8; 64 * 1024],
        cseq: 0,
        auth: None,
        pending: HashMap::new(),
        session: None,
        rtp_ch: 0,
        rtcp_ch: 1,
        channels_known: false,
        video: None,
        req_deadline: now + REQUEST_TIMEOUT,
        playing: false,
        last_rtp: now,
        keepalive_every: Duration::from_secs(18),
        next_keepalive: now,
        aggregate: cam.url.clone(),
    };
    let res = c.drive(sink).await;
    if let Some(v) = &c.video {
        *passed = v.passed;
    }
    // Dropping `c` closes the camera connection and (via the Video's SinkHandle) starts
    // the 1-second close of the recorder connection.
    res
}

pub struct Response {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Response {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

enum Msg {
    Data(u8, Vec<u8>),
    Response(Response),
    Request(Option<String>),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Tag {
    Describe,
    Setup,
    Play,
    Keepalive,
}

struct Pending {
    tag: Tag,
    method: &'static str,
    url: String,
    extra: Vec<(&'static str, String)>,
    sent_creds: bool,
    stale_used: bool,
}

impl Pending {
    fn new(tag: Tag, method: &'static str, url: String, extra: Vec<(&'static str, String)>) -> Pending {
        Pending {
            tag,
            method,
            url,
            extra,
            sent_creds: false,
            stale_used: false,
        }
    }
}

struct Conn<'a> {
    cam: &'a CameraCfg,
    rd: OwnedReadHalf,
    wr: OwnedWriteHalf,
    buf: Vec<u8>,
    pos: usize,
    rbuf: Vec<u8>,
    cseq: u32,
    auth: Option<Auth>,
    pending: HashMap<u32, Pending>,
    session: Option<String>,
    rtp_ch: u8,
    rtcp_ch: u8,
    channels_known: bool,
    video: Option<Video>,
    req_deadline: Instant,
    playing: bool,
    last_rtp: Instant,
    keepalive_every: Duration,
    next_keepalive: Instant,
    aggregate: String,
}

fn control_url(base: &str, control: Option<&str>) -> String {
    match control.map(|c| c.trim()) {
        None => base.to_string(),
        Some(c) if c.is_empty() || c == "*" => base.to_string(),
        Some(c) => urls::resolve(base, c),
    }
}

fn parse_interleaved(t: &str) -> Option<(u8, u8)> {
    for param in t.split(';') {
        let p = param.trim();
        let is_il = p
            .get(..12)
            .map_or(false, |x| x.eq_ignore_ascii_case("interleaved="));
        if !is_il {
            continue;
        }
        let v = &p[12..];
        let (a, b) = match v.split_once('-') {
            Some((a, b)) => (a.trim(), Some(b.trim())),
            None => (v.trim(), None),
        };
        let a = a.parse::<u8>().ok()?;
        let b = match b {
            Some(b) => b.parse::<u8>().ok()?,
            None => a.wrapping_add(1),
        };
        return Some((a, b));
    }
    None
}

fn header_end(b: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\n' {
            if i + 1 < b.len() && b[i + 1] == b'\n' {
                return Some(i + 2);
            }
            if i + 2 < b.len() && b[i + 1] == b'\r' && b[i + 2] == b'\n' {
                return Some(i + 3);
            }
        }
        i += 1;
    }
    None
}

impl<'a> Conn<'a> {
    async fn drive(&mut self, sink: &str) -> Res<()> {
        let url = self.cam.url.clone();

        // DESCRIBE
        self.send(Pending::new(
            Tag::Describe,
            "DESCRIBE",
            url.clone(),
            vec![("Accept", "application/sdp".to_string())],
        ))
        .await?;
        let r = self.run(Some(Tag::Describe)).await?;
        let base = match r
            .header("content-base")
            .or_else(|| r.header("content-location"))
        {
            Some(b) if !b.trim().is_empty() => urls::resolve(&url, b.trim()),
            _ => url.clone(),
        };
        let sdp = sdp::parse(&String::from_utf8_lossy(&r.body));
        let vm = match sdp.video {
            Some(v) => v,
            None => return Err("no H264/90000 video media in SDP".to_string()),
        };
        let control = control_url(&base, vm.control.as_deref());
        self.aggregate = match sdp.session_control.as_deref() {
            Some(c) => control_url(&base, Some(c)),
            None => url.clone(),
        };
        self.video = Some(Video::new(
            self.cam.camera.clone(),
            vm.pt,
            &vm.sprop,
            sink.to_string(),
        ));

        // SETUP
        self.send(Pending::new(
            Tag::Setup,
            "SETUP",
            control,
            vec![(
                "Transport",
                "RTP/AVP/TCP;unicast;interleaved=0-1".to_string(),
            )],
        ))
        .await?;
        let r = self.run(Some(Tag::Setup)).await?;
        let mut timeout_s: u64 = 60;
        if let Some(s) = r.header("session") {
            let mut parts = s.split(';');
            let id = parts.next().unwrap_or("").trim().to_string();
            for p in parts {
                if let Some((k, v)) = p.split_once('=') {
                    if k.trim().eq_ignore_ascii_case("timeout") {
                        if let Ok(t) = v.trim().parse::<u64>() {
                            if t > 0 {
                                timeout_s = t;
                            }
                        }
                    }
                }
            }
            if !id.is_empty() {
                self.session = Some(id);
            }
        }
        let (a, b) = parse_interleaved(r.header("transport").unwrap_or("")).unwrap_or((0, 1));
        self.rtp_ch = a;
        self.rtcp_ch = b;
        self.channels_known = true;
        // Strictly before a third of the timeout.
        self.keepalive_every = Duration::from_millis(std::cmp::max(timeout_s * 300, 100));

        // PLAY
        let agg = self.aggregate.clone();
        self.send(Pending::new(
            Tag::Play,
            "PLAY",
            agg,
            vec![("Range", "npt=0.000-".to_string())],
        ))
        .await?;
        let now = Instant::now();
        self.playing = true;
        self.last_rtp = now;
        self.next_keepalive = now + self.keepalive_every;
        self.run(Some(Tag::Play)).await?;

        // Playing until something ends the session.
        self.run(None).await.map(|_| ())
    }

    async fn send(&mut self, mut p: Pending) -> Res<()> {
        self.cseq += 1;
        let cseq = self.cseq;
        let mut req = format!(
            "{} {} RTSP/1.0\r\nCSeq: {}\r\nUser-Agent: nuhk-rtsp/1.0\r\n",
            p.method, p.url, cseq
        );
        p.sent_creds = false;
        if let Some(a) = self.auth.as_mut() {
            req.push_str("Authorization: ");
            req.push_str(&a.header(p.method, &p.url));
            req.push_str("\r\n");
            p.sent_creds = true;
        }
        if let Some(s) = &self.session {
            req.push_str("Session: ");
            req.push_str(s);
            req.push_str("\r\n");
        }
        for (k, v) in &p.extra {
            req.push_str(k);
            req.push_str(": ");
            req.push_str(v);
            req.push_str("\r\n");
        }
        req.push_str("\r\n");
        self.pending.insert(cseq, p);
        if self.pending.len() > 64 {
            // Unanswered keepalives: forget the oldest ones.
            let min_keep = cseq.saturating_sub(32);
            self.pending.retain(|k, _| *k >= min_keep);
        }
        self.req_deadline = Instant::now() + REQUEST_TIMEOUT;
        self.wr
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("write: {}", e))
    }

    /// Returns Ok(Some) for a final 2xx response; Ok(None) if handled (auth retry or unknown CSeq).
    async fn handle_response(&mut self, r: Response) -> Res<Option<(Tag, Response)>> {
        let cseq = match r.header("cseq").and_then(|v| v.trim().parse::<u32>().ok()) {
            Some(c) => c,
            None => return Ok(None),
        };
        let mut p = match self.pending.remove(&cseq) {
            Some(p) => p,
            None => return Ok(None),
        };
        if r.status == 401 {
            let mut chs = Vec::new();
            for (k, v) in &r.headers {
                if k.eq_ignore_ascii_case("www-authenticate") {
                    auth::parse_challenges(v, &mut chs);
                }
            }
            let stale = auth::is_stale(&chs);
            let retry = if !p.sent_creds {
                true
            } else if stale && !p.stale_used {
                p.stale_used = true;
                true
            } else {
                false
            };
            if !retry {
                return Err(format!("{} {}: 401 Unauthorized", p.method, p.url));
            }
            let a = match Auth::choose(&chs, &self.cam.username, &self.cam.password) {
                Some(a) => a,
                None => return Err(format!("{} {}: 401 without a usable challenge", p.method, p.url)),
            };
            self.auth = Some(a);
            self.send(p).await?;
            return Ok(None);
        }
        if !(200..300).contains(&r.status) {
            return Err(format!("{} {}: status {}", p.method, p.url, r.status));
        }
        Ok(Some((p.tag, r)))
    }

    fn on_data(&mut self, ch: u8, pkt: &[u8]) {
        if !self.channels_known {
            return;
        }
        if let Some(v) = self.video.as_mut() {
            if ch == self.rtp_ch {
                if v.on_rtp(pkt) {
                    self.last_rtp = Instant::now();
                }
            } else if ch == self.rtcp_ch {
                v.on_rtcp(pkt);
            }
        }
    }

    /// Reads and dispatches everything until the wanted response arrives (or, with
    /// `want == None`, until the session ends).
    async fn run(&mut self, want: Option<Tag>) -> Res<Response> {
        loop {
            while let Some(msg) = self.parse_one()? {
                match msg {
                    Msg::Data(ch, pkt) => self.on_data(ch, &pkt),
                    Msg::Request(cseq) => {
                        let resp = match cseq {
                            Some(c) => format!("RTSP/1.0 501 Not Implemented\r\nCSeq: {}\r\n\r\n", c),
                            None => "RTSP/1.0 501 Not Implemented\r\n\r\n".to_string(),
                        };
                        self.wr
                            .write_all(resp.as_bytes())
                            .await
                            .map_err(|e| format!("write: {}", e))?;
                    }
                    Msg::Response(r) => {
                        if let Some((tag, r)) = self.handle_response(r).await? {
                            if want == Some(tag) {
                                return Ok(r);
                            }
                        }
                    }
                }
            }
            let now = Instant::now();
            let mut deadline = now + Duration::from_secs(3600);
            if want.is_some() {
                if now >= self.req_deadline {
                    return Err("no response from camera in time".to_string());
                }
                deadline = deadline.min(self.req_deadline);
            }
            if self.playing {
                let rtp_dead = self.last_rtp + RTP_TIMEOUT;
                if now >= rtp_dead {
                    return Err("no RTP packet for 5 seconds".to_string());
                }
                if now >= self.next_keepalive {
                    self.next_keepalive = now + self.keepalive_every;
                    let agg = self.aggregate.clone();
                    self.send(Pending::new(Tag::Keepalive, "GET_PARAMETER", agg, Vec::new()))
                        .await?;
                }
                deadline = deadline.min(rtp_dead).min(self.next_keepalive);
            }
            if self.pos > 0 {
                self.buf.drain(..self.pos);
                self.pos = 0;
            }
            let r = tokio::select! {
                r = self.rd.read(&mut self.rbuf) => Some(r),
                _ = sleep_until(deadline) => None,
            };
            match r {
                Some(Ok(0)) => return Err("camera closed the connection".to_string()),
                Some(Ok(n)) => {
                    let n = n.min(self.rbuf.len());
                    self.buf.extend_from_slice(&self.rbuf[..n]);
                }
                Some(Err(e)) => return Err(format!("read: {}", e)),
                None => {}
            }
        }
    }

    /// Parses one complete message from the buffer, if there is one.
    fn parse_one(&mut self) -> Res<Option<Msg>> {
        while self.pos < self.buf.len() && (self.buf[self.pos] == b'\r' || self.buf[self.pos] == b'\n') {
            self.pos += 1;
        }
        let b = &self.buf[self.pos..];
        if b.is_empty() {
            return Ok(None);
        }
        if b[0] == b'$' {
            if b.len() < 4 {
                return Ok(None);
            }
            let ch = b[1];
            let len = u16::from_be_bytes([b[2], b[3]]) as usize;
            if b.len() < 4 + len {
                return Ok(None);
            }
            let pkt = b[4..4 + len].to_vec();
            self.pos += 4 + len;
            return Ok(Some(Msg::Data(ch, pkt)));
        }
        if !b[0].is_ascii_uppercase() {
            return Err(format!("unreadable byte 0x{:02x} from camera", b[0]));
        }
        let hend = match header_end(b) {
            Some(e) => e,
            None => {
                if b.len() > MAX_HEADER {
                    return Err("unreadable: header too long".to_string());
                }
                return Ok(None);
            }
        };
        let head = std::str::from_utf8(&b[..hend]).map_err(|_| "unreadable header".to_string())?;
        let mut lines = head.lines();
        let first = lines.next().unwrap_or("").trim().to_string();
        let mut headers: Vec<(String, String)> = Vec::new();
        for line in lines {
            let line = line.trim_end();
            if line.is_empty() {
                continue;
            }
            if line.starts_with(' ') || line.starts_with('\t') {
                if let Some(last) = headers.last_mut() {
                    last.1.push(' ');
                    last.1.push_str(line.trim());
                    continue;
                }
                return Err(format!("unreadable header line: {}", line));
            }
            match line.split_once(':') {
                Some((k, v)) => headers.push((k.trim().to_string(), v.trim().to_string())),
                None => return Err(format!("unreadable header line: {}", line)),
            }
        }
        let clen = match headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        {
            Some((_, v)) => v
                .trim()
                .parse::<usize>()
                .map_err(|_| "unreadable Content-Length".to_string())?,
            None => 0,
        };
        if clen > MAX_BODY {
            return Err("message body too large".to_string());
        }
        if b.len() < hend + clen {
            return Ok(None);
        }
        let body = b[hend..hend + clen].to_vec();
        self.pos += hend + clen;
        if first.starts_with("RTSP/") {
            let mut it = first.split_whitespace();
            it.next();
            let status = match it.next().and_then(|s| s.parse::<u16>().ok()) {
                Some(s) => s,
                None => return Err(format!("unreadable status line: {}", first)),
            };
            Ok(Some(Msg::Response(Response {
                status,
                headers,
                body,
            })))
        } else {
            let parts: Vec<&str> = first.split_whitespace().collect();
            if parts.len() != 3 || !parts[2].starts_with("RTSP/") {
                return Err(format!("unreadable request line: {}", first));
            }
            let cseq = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("cseq"))
                .map(|(_, v)| v.clone());
            Ok(Some(Msg::Request(cseq)))
        }
    }
}
