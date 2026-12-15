use crate::auth::{self, Auth};
use crate::cfg::Camera;
use crate::depkt::Depacketizer;
use crate::recorder::Recorder;
use crate::rtpraw;
use crate::sdp_parse;
use crate::sink;
use crate::urlres;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use url::Url;

pub const RTSP_DEFAULT_PORT: u16 = 554;

enum Ev {
    Inter { ch: u8, data: Vec<u8> },
    Resp(rtsp_types::Response<Vec<u8>>),
    CamReq { cseq: Option<u32> },
    Fatal,
}

fn hdr_name(s: &'static str) -> rtsp_types::headers::HeaderName {
    rtsp_types::headers::HeaderName::from_static_str(s).unwrap()
}

fn hval(resp: &rtsp_types::Response<Vec<u8>>, name: &rtsp_types::headers::HeaderName) -> Option<String> {
    resp.header(name).map(|v| v.as_str().to_string())
}

/// Split one camera's stream from the RTSP text messages on the socket.
fn spawn_reader(mut r: tokio::net::tcp::OwnedReadHalf, tx: mpsc::Sender<Ev>) {
    tokio::spawn(async move {
        let mut buf: Vec<u8> = Vec::with_capacity(16384);
        let mut tmp = [0u8; 16384];
        loop {
            // process everything complete in buf
            loop {
                if buf.is_empty() {
                    break;
                }
                if buf[0] == b'$' {
                    if buf.len() < 4 {
                        break;
                    }
                    let ch = buf[1];
                    let l = u16::from_be_bytes([buf[2], buf[3]]) as usize;
                    if buf.len() < 4 + l {
                        break;
                    }
                    let data = buf[4..4 + l].to_vec();
                    buf.drain(..4 + l);
                    if tx.send(Ev::Inter { ch, data }).await.is_err() {
                        return;
                    }
                } else {
                    match rtsp_types::Message::parse(&buf[..]) {
                        Ok((msg, consumed)) => {
                            buf.drain(..consumed);
                            let ev = match msg {
                                rtsp_types::Message::Response(resp) => Ev::Resp(resp),
                                rtsp_types::Message::Request(req) => Ev::CamReq {
                                    cseq: req
                                        .header(&rtsp_types::headers::CSEQ)
                                        .map(|v| v.as_str())
                                        .and_then(|s| s.trim().parse().ok()),
                                },
                                rtsp_types::Message::Data(_) => continue,
                            };
                            if tx.send(ev).await.is_err() {
                                return;
                            }
                        }
                        Err(rtsp_types::ParseError::Incomplete(_)) => break,
                        Err(_) => {
                            let _ = tx.send(Ev::Fatal).await;
                            return;
                        }
                    }
                }
            }
            match r.read(&mut tmp).await {
                Ok(0) | Err(_) => {
                    let _ = tx.send(Ev::Fatal).await;
                    return;
                }
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
            }
        }
    });
}

struct Sess {
    cfg: Camera,
    w: tokio::net::tcp::OwnedWriteHalf,
    rx: mpsc::Receiver<Ev>,
    cseq: u32,
    auth: Option<Auth>,
    depkt: Option<Depacketizer>,
    rec: Recorder,
    contaminated: bool,
    sr: Option<(u32, i64)>, // (rtp base ts, epoch ms)
    prev_ts: u32,
    acc: i64,
    rtp_ch: u8,
    rtcp_ch: u8,
    session_id: Option<String>,
    ka: Duration,
    ka_cseq: Option<u32>,
    ka_answered: bool,
    agg_uri: Option<String>,
}

fn status_u16(r: &rtsp_types::Response<Vec<u8>>) -> u16 {
    u16::from(r.status())
}

const SESSION_TIMEOUT_DEFAULT: u64 = 60;

impl Sess {
    async fn send_all(&mut self, b: &[u8]) -> Result<(), ()> {
        self.w.write_all(b).await.map_err(|_| ())
    }

    fn req_bytes(&mut self, method: &str, uri: &str, extra: &[String]) -> Vec<u8> {
        self.cseq += 1;
        let mut s = format!(
            "{} {} RTSP/1.0\r\nCSeq: {}\r\nUser-Agent: app\r\n",
            method, uri, self.cseq
        );
        for h in extra {
            s.push_str(h);
            s.push_str("\r\n");
        }
        if let Some(a) = self.auth.as_mut() {
            s.push_str(&format!("Authorization: {}\r\n", a.header(method, uri)));
        }
        s.push_str("\r\n");
        s.into_bytes()
    }

    /// Handle interleaved data and camera requests; returns the response
    /// for `cseq` when it arrives.
    async fn await_response(&mut self, cseq: u32) -> Result<rtsp_types::Response<Vec<u8>>, ()> {
        loop {
            match self.rx.recv().await {
                None => return Err(()),
                Some(Ev::Fatal) => return Err(()),
                Some(Ev::Inter { ch, data }) => {
                    self.on_inter(ch, &data)?;
                }
                Some(Ev::CamReq { cseq: c }) => {
                    self.reply_501(c).await?;
                }
                Some(Ev::Resp(resp)) => {
                    let c = hval(&resp, &rtsp_types::headers::CSEQ)
                        .and_then(|s| s.trim().parse::<u32>().ok());
                    if c == Some(cseq) {
                        return Ok(resp);
                    }
                    // unmatched responses: ignore
                }
            }
        }
    }

    async fn request(
        &mut self,
        method: &str,
        uri: &str,
        extra: &[String],
    ) -> Result<rtsp_types::Response<Vec<u8>>, ()> {
        for attempt in 0..4 {
            let bytes = self.req_bytes(method, uri, extra);
            let c = self.cseq;
            self.send_all(&bytes).await?;
            let resp = self.await_response(c).await?;
            if status_u16(&resp) == 401 && attempt < 3 {
                let ch = hval(&resp, &hdr_name("WWW-Authenticate")).unwrap_or_default();
                let ch = auth::parse_challenge(&ch);
                if self.auth.is_none() {
                    self.auth = auth::auth_for(&ch, &self.cfg.username, &self.cfg.password);
                    if self.auth.is_some() {
                        continue;
                    }
                    return Err(()); // cannot answer this 401
                } else if let Some(d) = &ch.digest {
                    if d.stale {
                        let d = d.clone();
                        if let Some(a) = self.auth.as_mut() {
                            a.apply_fresh(&d);
                        }
                        continue; // send that request again with the new nonce
                    }
                }
                return Err(());
            }
            return Ok(resp);
        }
        Err(())
    }

    async fn reply_501(&mut self, cseq: Option<u32>) -> Result<(), ()> {
        let c = cseq.unwrap_or(0);
        let r = format!("RTSP/1.0 501 Not Implemented\r\nCSeq: {}\r\n\r\n", c);
        self.send_all(r.as_bytes()).await
    }

    fn on_inter(&mut self, ch: u8, data: &[u8]) -> Result<(), ()> {
        if Some(ch) == self.rtp_ch_opt() {
            self.on_rtp(data)?;
        } else if Some(ch) == self.rtcp_ch_opt() {
            self.on_rtcp(data)?;
        }
        Ok(())
    }

    fn rtp_ch_opt(&self) -> Option<u8> {
        self.depkt.as_ref().map(|_| self.rtp_ch)
    }
    fn rtcp_ch_opt(&self) -> Option<u8> {
        self.depkt.as_ref().map(|_| self.rtcp_ch)
    }

    fn on_rtp(&mut self, data: &[u8]) -> Result<(), ()> {
        let h = match rtpraw::rtp_parse(data) {
            Some(h) if h.version == 2 => h,
            _ => return Err(()), // unreadable
        };
        let d = self.depkt.as_mut().expect("depkt set before play");
        for f in d.on_packet(&h) {
            let mut lost = f.lost;
            // lost-frame contamination is decided first, before the
            // "frame with nothing in it is not a frame" rule: a lost frame
            // takes every frame after it with it, up to a keyframe that is
            // not lost — even when the lost frame carried no NAL units
            // (e.g. a single unsupported FU-B packet).
            if lost {
                self.contaminated = true;
            } else if self.contaminated {
                if f.has_key {
                    self.contaminated = false; // a non-lost keyframe breaks the chain
                } else {
                    lost = true;
                }
            }
            for nal in &f.nals {
                if nal.is_empty() {
                    continue;
                }
                match nal[0] & 0x1F {
                    7 => self.rec.set_sps(nal.clone()),
                    8 => self.rec.set_pps(nal.clone()),
                    _ => {}
                }
            }
            let media: Vec<Vec<u8>> = f
                .nals
                .iter()
                .filter(|n| !n.is_empty() && !matches!(n[0] & 0x1F, 7 | 8))
                .cloned()
                .collect();
            if media.is_empty() {
                continue; // a frame with nothing in it is not a frame
            }
            if lost {
                continue;
            }
            if let Some(pts) = self.pts(f.ts) {
                if pts >= 0 {
                    self.rec.submit(f.has_key, false, pts as u64, media);
                }
            }
        }
        Ok(())
    }

    /// PTS in 90 kHz ticks: RTP timestamp minus the SR's, both unwrapped.
    fn pts(&mut self, ts: u32) -> Option<i64> {
        self.sr?;
        let d = ts.wrapping_sub(self.prev_ts) as i32;
        self.acc += d as i64;
        self.prev_ts = ts;
        Some(self.acc)
    }

    fn on_rtcp(&mut self, data: &[u8]) -> Result<(), ()> {
        match rtpraw::first_sr(data) {
            Ok(None) => {}
            Ok(Some(sr)) => {
                if self.sr.is_none() {
                    let epoch = rtpraw::ntp_to_unix_ms(sr.ntp);
                    self.sr = Some((sr.rtp_ts, epoch));
                    self.prev_ts = sr.rtp_ts;
                    self.acc = 0;
                    self.rec.set_sr(epoch);
                }
            }
            Err(()) => return Err(()), // unreadable
        }
        Ok(())
    }

    fn session_hdr(&self) -> Option<String> {
        self.session_id.as_ref().map(|s| format!("Session: {}", s))
    }

    async fn keepalive(&mut self) -> Result<(), ()> {
        let agg = self.agg_uri.clone().ok_or(())?;
        let mut extra = Vec::new();
        if let Some(s) = self.session_hdr() {
            extra.push(s);
        }
        extra.push("Content-Length: 0".to_string());
        let bytes = self.req_bytes("GET_PARAMETER", &agg, &extra);
        let c = self.cseq;
        self.ka_cseq = Some(c);
        self.send_all(&bytes).await
    }

    /// runs one session; returns true when it ended by the no-RTP watchdog
    async fn run(&mut self) -> bool {
        // DESCRIBE
        let url = match Url::parse(&self.cfg.url) {
            Ok(u) => u,
            Err(_) => return false,
        };
        let described = url.as_str().to_string();
        let resp = match self
            .request("DESCRIBE", &described, &["Accept: application/sdp".to_string()])
            .await
        {
            Ok(r) => r,
            Err(_) => return false,
        };
        if !resp.status().is_success() {
            return false;
        }
        let sdp_text = String::from_utf8_lossy(resp.body()).to_string();
        let info = match sdp_parse::parse(&sdp_text) {
            Ok(i) => i,
            Err(_) => return false,
        };
        self.depkt = Some(Depacketizer::new(info.media.pt));
        let base = urlres::describe_base(
            &url,
            hval(&resp, &hdr_name("Content-Base")).as_deref(),
            hval(&resp, &hdr_name("Content-Location")).as_deref(),
        );
        let media_url = match &info.media.control {
            Some(c) => urlres::resolve_control(&base, c).as_str().to_string(),
            None => url.clone().as_str().to_string(),
        };
        self.agg_uri = Some(match &info.aggregate_control {
            Some(c) => urlres::resolve_control(&base, c).as_str().to_string(),
            None => described.clone(),
        });
        if let Some(s) = info.media.sprop_sps {
            self.rec.set_sps(s);
        }
        if let Some(p) = info.media.sprop_pps {
            self.rec.set_pps(p);
        }

        // SETUP
        let resp = match self
            .request(
                "SETUP",
                &media_url,
                &["Transport: RTP/AVP/TCP;unicast;interleaved=0-1".to_string()],
            )
            .await
        {
            Ok(r) => r,
            Err(_) => return false,
        };
        if !resp.status().is_success() {
            return false;
        }
        // channels the camera will use
        self.rtp_ch = 0;
        self.rtcp_ch = 1;
        if let Some(t) = hval(&resp, &rtsp_types::headers::TRANSPORT) {
            for part in t.split(';') {
                if let Some(v) = part.trim().strip_prefix("interleaved=") {
                    let mut n = v.split('-');
                    if let (Some(a), Some(b)) = (
                        n.next().and_then(|s| s.trim().parse().ok()),
                        n.next().and_then(|s| s.trim().parse().ok()),
                    ) {
                        self.rtp_ch = a;
                        self.rtcp_ch = b;
                    }
                }
            }
        }
        let mut timeout = SESSION_TIMEOUT_DEFAULT as f64;
        if let Some(s) = hval(&resp, &rtsp_types::headers::SESSION) {
            let mut it = s.split(';');
            self.session_id = it.next().map(|s| s.trim().to_string());
            for p in it {
                if let Some(v) = p.trim().strip_prefix("timeout=") {
                    if let Ok(t) = v.trim().parse::<f64>() {
                        timeout = t;
                    }
                }
            }
        }
        self.ka = Duration::from_secs_f64((timeout / 3.0).max(1.0));

        // PLAY
        let agg = self.agg_uri.clone().unwrap();
        let mut extra = Vec::new();
        if let Some(s) = self.session_hdr() {
            extra.push(s);
        }
        extra.push("Range: npt=0.000-".to_string());
        let resp = match self.request("PLAY", &agg, &extra).await {
            Ok(r) => r,
            Err(_) => return false,
        };
        if !resp.status().is_success() {
            return false;
        }

        // PLAYING
        let mut ka = Box::pin(tokio::time::sleep(self.ka));
        let mut wd = Box::pin(tokio::time::sleep(Duration::from_secs(5)));
        loop {
            tokio::select! {
                ev = self.rx.recv() => {
                    match ev {
                        None => return false,
                        Some(Ev::Fatal) => return false,
                        Some(Ev::Inter { ch, data }) => {
                            // 5 s without any interleaved data: the camera
                            // is silent and the session is over. A live
                            // camera whose stream ends keeps sending RTCP
                            // (sender reports), so RTCP counts as liveness:
                            // the session only ends for a camera that stops
                            // sending anything at all.
                            wd = Box::pin(tokio::time::sleep(Duration::from_secs(5)));
                            if self.on_inter(ch, &data).is_err() {
                                return false;
                            }
                        }
                        Some(Ev::CamReq { cseq }) => {
                            if self.reply_501(cseq).await.is_err() {
                                return false;
                            }
                        }
                        Some(Ev::Resp(resp)) => {
                            let c = hval(&resp, &rtsp_types::headers::CSEQ)
                                .and_then(|s| s.trim().parse::<u32>().ok());
                            if c == self.ka_cseq {
                                self.ka_cseq = None;
                                if status_u16(&resp) == 401 {
                                    let ch = hval(&resp, &hdr_name("WWW-Authenticate")).unwrap_or_default();
                                    let ch = auth::parse_challenge(&ch);
                                    if self.auth.is_none() {
                                        self.auth = auth::auth_for(&ch, &self.cfg.username, &self.cfg.password);
                                    }
                                    if self.auth.is_none() || self.ka_answered {
                                        return false;
                                    }
                                    if let Some(d) = &ch.digest {
                                        let d = d.clone();
                                        if let Some(a) = self.auth.as_mut() {
                                            a.apply_fresh(&d);
                                        }
                                    }
                                    self.ka_answered = true;
                                    if self.keepalive().await.is_err() {
                                        return false;
                                    }
                                } else if !resp.status().is_success() {
                                    return false;
                                }
                            }
                        }
                    }
                }
                _ = &mut ka, if self.session_id.is_some() => {
                    if self.keepalive().await.is_err() {
                        return false;
                    }
                    ka = Box::pin(tokio::time::sleep(self.ka));
                }
                // no interleaved data for 5 seconds: the camera went
                // silent; the session is over and the camera is reconnected
                // (a session that passed on frames is retried after 1 s)
                _ = &mut wd => return true,
            }
        }
    }
}

pub async fn run_camera(cam: Camera, sink_addr: (String, u16)) {
    // reconnect backoff: 1 s the first time, doubling while attempts keep
    // failing; after a session that passed on a frame it is 1 s again
    let mut delay = Duration::from_secs(1);
    loop {
        let (delivered, _wd) = run_session(&cam, sink_addr.clone()).await;
        if delivered {
            delay = Duration::from_secs(1);
        }
        tokio::time::sleep(delay).await;
        delay = (delay * 2).min(Duration::from_secs(30));
    }
}

async fn run_session(cam: &Camera, sink_addr: (String, u16)) -> (bool, bool) {
    let url = match Url::parse(&cam.url) {
        Ok(u) => u,
        Err(_) => return (false, false),
    };
    let host = match url.host_str() {
        Some(h) => h.to_string(),
        None => return (false, false),
    };
    let port = url.port().unwrap_or(RTSP_DEFAULT_PORT);
    let stream = match tokio::time::timeout(
        Duration::from_secs(5),
        TcpStream::connect((host.as_str(), port)),
    )
    .await
    {
        Ok(Ok(s)) => s,
        _ => return (false, false),
    };
    let _ = stream.set_nodelay(true);
    let (r, w) = stream.into_split();
    let (tx, rx) = mpsc::channel::<Ev>(4096);
    spawn_reader(r, tx);
    let sn = sink::open(sink_addr);
    let rec = Recorder::new(sn, cam.camera.clone());
    let mut s = Sess {
        cfg: cam.clone(),
        w,
        rx,
        cseq: 0,
        auth: None,
        depkt: None,
        rec,
        contaminated: false,
        sr: None,
        prev_ts: 0,
        acc: 0,
        rtp_ch: 0,
        rtcp_ch: 1,
        session_id: None,
        ka: Duration::from_secs(20),
        ka_cseq: None,
        ka_answered: false,
        agg_uri: None,
    };
    s.depkt = Some(Depacketizer::new(96)); // replaced by SDP pt
    let wd = s.run().await;
    let delivered = s.rec.delivered();
    drop(s); // closes the recorder connection after the queued frames
    (delivered, wd)
}
