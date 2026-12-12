//! One camera: RTSP session, frame assembly, recorder connection.
//!
//! A session is: connect, DESCRIBE, SETUP, PLAY, then a loop that reads
//! interleaved RTP/RTCP, answers camera requests and keepalives, and forwards
//! complete frames to the recorder. Anything unreadable, a non-2xx response,
//! a dead connection or 5 s without RTP ends the session; `run` reconnects
//! with the backoff the spec asks for.

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::TcpStream;
use tokio::time::Instant;

use crate::assembly::{Accum, Config};
use crate::auth::{self, Auth, Challenge};
use crate::config::Camera;
use crate::rtp;
use crate::rtsp::{self, Event, Framer, RtspMessage};
use crate::sdp;
use crate::sinkq::{self, Kind, Out, SinkQueue};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Outcome {
    pub passed_frame: bool,
    pub size_change: bool,
}

const FAIL: Outcome = Outcome {
    passed_frame: false,
    size_change: false,
};

pub async fn run(cam: Camera, sink: String) {
    let mut backoff = Duration::from_secs(1);
    loop {
        let o = session(&cam, &sink).await;
        if o.size_change {
            // close and open a new one right away
            continue;
        }
        if o.passed_frame {
            backoff = Duration::from_secs(1);
        } else {
            backoff = (backoff * 2).min(Duration::from_secs(30));
        }
        tokio::time::sleep(backoff).await;
    }
}

/// Sequential RTSP request/response (used before PLAY).
struct Rconn {
    s: TcpStream,
    fr: Framer,
    cseq: u32,
    auth: Option<Auth>,
    challenge: Option<Challenge>,
}

impl Rconn {
    fn new(s: TcpStream, username: &str, password: &str) -> Self {
        let auth = if username.is_empty() && password.is_empty() {
            None
        } else {
            Some(Auth::new(username, password))
        };
        Rconn {
            s,
            fr: Framer::new(),
            cseq: 0,
            auth,
            challenge: None,
        }
    }

    async fn request(
        &mut self,
        method: &str,
        uri: &str,
        extra: &[(&str, &str)],
    ) -> Result<RtspMessage, ()> {
        // One resend per challenge change: the first 401 answers "who are
        // you", a stale/new nonce or an upgraded scheme answers the replay.
        let mut retries = 0u8;
        loop {
            self.cseq += 1;
            let cs = self.cseq.to_string();
            let authv: Option<String> = match (self.auth.as_mut(), &self.challenge) {
                (Some(a), Some(ch)) => Some(a.header(ch, method, uri)),
                _ => None,
            };
            let mut hs: Vec<(&str, &str)> =
                vec![("CSeq", cs.as_str()), ("User-Agent", "app/1.0")];
            hs.extend_from_slice(extra);
            if let Some(a) = &authv {
                hs.push(("Authorization", a.as_str()));
            }
            let bytes = rtsp::request(method, uri, &hs);
            self.s.write_all(&bytes).await.map_err(|_| ())?;
            let msg = loop {
                match rtsp::read_event(&mut self.fr, &mut self.s).await? {
                    Event::Msg(m) => {
                        if !m.is_response() {
                            return Err(());
                        }
                        if m.cseq() == Some(self.cseq) {
                            break m;
                        }
                    }
                    Event::Interleaved { .. } => return Err(()),
                }
            };
            let st = msg.status().unwrap_or(0);
            if (200..300).contains(&st) {
                return Ok(msg);
            }
            if st == 401 && retries < 2 {
                let usable = self.auth.as_ref().map(|a| a.usable()).unwrap_or(false);
                if usable {
                    if let Some(h) = msg.header_all("www-authenticate") {
                        let chs = auth::parse_challenges(&h);
                        if let Some(ch) = auth::pick(&chs) {
                            let changed = match &self.challenge {
                                None => true,
                                Some(cur) => {
                                    ch.stale
                                        || cur.scheme != ch.scheme
                                        || cur.nonce != ch.nonce
                                        || cur.qop_auth != ch.qop_auth
                                }
                            };
                            if changed {
                                retries += 1;
                                self.challenge = Some(ch);
                                continue; // resend, with the new nonce/scheme
                            }
                        }
                    }
                }
            }
            return Err(());
        }
    }
}

/// Best-effort write of everything queued for the recorder, bounded in time.
async fn flush_sink(w: &mut Option<OwnedWriteHalf>, sq: &mut SinkQueue) {
    if w.is_none() {
        return;
    }
    let deadline = Instant::now() + Duration::from_millis(900);
    while !sq.q.is_empty() {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        match tokio::time::timeout(deadline - now, drain_pending(w, sq)).await {
            Ok(Ok(())) => {}
            _ => break,
        }
    }
}

/// Write everything queued for the camera (cancel-safe: offsets are tracked).
async fn write_outbox(
    w: &mut OwnedWriteHalf,
    outbox: &mut VecDeque<(Vec<u8>, usize)>,
) -> io::Result<()> {
    while let Some((b, off)) = outbox.front_mut() {
        match w.write(&b[*off..]).await {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
            Ok(n) => {
                *off += n;
                if *off >= b.len() {
                    outbox.pop_front();
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Write everything queued for the recorder (cancel-safe).
async fn drain_pending(w: &mut Option<OwnedWriteHalf>, sq: &mut SinkQueue) -> io::Result<()> {
    let SinkQueue { q, total } = sq;
    let w = match w.as_mut() {
        Some(w) => w,
        None => return Err(io::Error::new(io::ErrorKind::NotConnected, "no recorder")),
    };
    while let Some(o) = q.front_mut() {
        match w.write(&o.bytes[o.off..]).await {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
            Ok(n) => {
                o.off += n;
                *total -= n;
                if o.off >= o.bytes.len() {
                    q.pop_front();
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Connect to a `host:port` recorder address.
async fn connect_addr(s: String) -> io::Result<TcpStream> {
    let (h, p) = s
        .rsplit_once(':')
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "bad sink"))?;
    let port: u16 = p
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad port"))?;
    let mut last = io::Error::new(io::ErrorKind::NotConnected, "no addresses");
    for a in tokio::net::lookup_host((h.to_string(), port)).await? {
        match TcpStream::connect(a).await {
            Ok(s) => return Ok(s),
            Err(e) => last = e,
        }
    }
    Err(last)
}

#[allow(clippy::too_many_arguments)]
fn send_keepalive(
    auth: &mut Option<Auth>,
    challenge: &Option<Challenge>,
    cseq: &mut u32,
    sid: &str,
    aggregate: &str,
    outbox: &mut VecDeque<(Vec<u8>, usize)>,
    pending: &mut Option<u32>,
) {
    *cseq += 1;
    let cs = cseq.to_string();
    let authv: Option<String> = match (auth.as_mut(), challenge) {
        (Some(a), Some(ch)) => Some(a.header(ch, "GET_PARAMETER", aggregate)),
        _ => None,
    };
    let mut hs: Vec<(&str, &str)> = vec![
        ("CSeq", cs.as_str()),
        ("Session", sid),
        ("User-Agent", "app/1.0"),
    ];
    if let Some(a) = &authv {
        hs.push(("Authorization", a.as_str()));
    }
    outbox.push_back((rtsp::request("GET_PARAMETER", aggregate, &hs), 0));
    *pending = Some(*cseq);
}

pub async fn session(cam: &Camera, sink_addr: &str) -> Outcome {
    let url = match url::Url::parse(&cam.url) {
        Ok(u) => u,
        Err(_) => return FAIL,
    };
    if url.scheme() != "rtsp" {
        return FAIL;
    }
    let host = url.host_str().unwrap_or("").to_string();
    let port = url.port().unwrap_or(554);

    let stream = match tokio::time::timeout(
        Duration::from_secs(5),
        TcpStream::connect((host.as_str(), port)),
    )
    .await
    {
        Ok(Ok(s)) => s,
        _ => return FAIL,
    };
    let _ = stream.set_nodelay(true);
    let mut rc = Rconn::new(stream, &cam.username, &cam.password);

    // DESCRIBE
    let desc = match tokio::time::timeout(
        Duration::from_secs(5),
        rc.request("DESCRIBE", &cam.url, &[("Accept", "application/sdp")]),
    )
    .await
    {
        Ok(Ok(m)) => m,
        _ => return FAIL,
    };
    let base = desc
        .header("content-base")
        .or_else(|| desc.header("content-location"))
        .map(|s| s.to_string())
        .unwrap_or_else(|| cam.url.clone());
    let (sess_ctrl, media) = sdp::parse_sdp(&desc.body);
    let media = match media {
        Some(m) => m,
        None => return FAIL,
    };
    let media_url = sdp::resolve_url(&base, media.control.as_deref());
    let aggregate = match sess_ctrl {
        Some(c) => sdp::resolve_url(&base, Some(c.as_str())),
        None => cam.url.clone(),
    };
    let mut cfg = Config::default();
    if let Some(sps) = media.sprop_sps {
        cfg.sps = sps;
    }
    cfg.pps = media.sprop_pps;
    let pt = media.pt;

    // SETUP
    let setup = match tokio::time::timeout(
        Duration::from_secs(5),
        rc.request(
            "SETUP",
            &media_url,
            &[("Transport", "RTP/AVP/TCP;unicast;interleaved=0-1")],
        ),
    )
    .await
    {
        Ok(Ok(m)) => m,
        _ => return FAIL,
    };
    let (sid, ka_timeout) = match setup.header("session") {
        Some(s) => rtsp::parse_session(s),
        None => return FAIL,
    };
    let (ch_rtp, ch_rtcp) = setup
        .header("transport")
        .and_then(rtsp::parse_interleaved)
        .unwrap_or((0, 1));

    // PLAY
    let played = tokio::time::timeout(
        Duration::from_secs(5),
        rc.request("PLAY", &aggregate, &[("Session", &sid)]),
    )
    .await;
    if !matches!(played, Ok(Ok(_))) {
        return FAIL;
    }

    // ---- streaming ----
    let Rconn {
        s,
        mut fr,
        mut cseq,
        mut auth,
        mut challenge,
    } = rc;
    let (mut rd, mut wr) = s.into_split();
    let mut acc = Accum::new(cfg);
    let mut ssrc: Option<u32> = None;
    let mut sr_seen = false;
    let mut sr_rtp_ts = 0u32;
    let mut epoch: i64 = 0;
    let mut h_bytes: Option<Vec<u8>> = None;
    let mut h_queued = false;
    let mut sq = SinkQueue::default();
    let mut sink_wr: Option<OwnedWriteHalf> = None;
    let mut sink_dirty = false; // queue has bytes for the recorder
    let mut outbox_dirty = false; // queue has bytes for the camera
    let mut connecting: Option<Pin<Box<dyn Future<Output = io::Result<TcpStream>> + Send>>> =
        Some(Box::pin(connect_addr(sink_addr.to_string())));
    let mut sink_retry_at: Option<Instant> = None;
    let mut c_queued_gen: Option<u64> = None;
    let mut cfg_gen: u64 = 0;
    let mut seen_sps: Option<Vec<u8>> = None;
    let mut seen_pps: Option<Vec<u8>> = None;
    let mut need_key = true;
    let mut passed_frame = false;
    let mut outbox: VecDeque<(Vec<u8>, usize)> = VecDeque::new();
    let mut pending_ka: Option<u32> = None;
    let mut ka_retried = false;
    let ka_dur =
        Duration::from_secs(ka_timeout.unwrap_or(60) / 3).max(Duration::from_millis(100));
    let mut last_ka = Instant::now();
    let mut last_rtp = Instant::now();
    let mut end = false;
    let size_change = false; // size changes switch the recorder connection, not the session
    let mut session_dims: Option<(u32, u32)> = None;
    let mut tmp = [0u8; 65536];

    while !end {
        tokio::select! {
            biased;

            r = rd.read(&mut tmp) => {
                match r {
                    Ok(0) | Err(_) => end = true,
                    Ok(n) => {
                        fr.feed(&tmp[..n]);
                        while !end {
                            let ev = match fr.next_event() {
                                Ok(Some(ev)) => ev,
                                Ok(None) => break,
                                Err(()) => { end = true; break; }
                            };
                            match ev {
                                Event::Interleaved { ch, data } => {
                                    if ch == ch_rtcp {
                                        if !sr_seen {
                                            if let Some(sr) = rtp::first_sender_report(&data) {
                                                sr_seen = true;
                                                sr_rtp_ts = sr.rtp_ts;
                                                epoch = rtp::ntp_to_unix_ms(sr.ntp) as i64;
                                            }
                                        }
                                    } else if ch == ch_rtp {
                                        last_rtp = Instant::now();
                                        let rp = match rtp::parse_rtp(&data) {
                                            Some(r) => r,
                                            None => { end = true; break; }
                                        };
                                        if rp.pt == pt {
                                            match ssrc {
                                                Some(ss) if ss != rp.ssrc => {}
                                                None => ssrc = Some(rp.ssrc),
                                                _ => {}
                                            }
                                            if ssrc == Some(rp.ssrc) {
                                                for f2 in acc.packet(rp.seq, rp.ts, rp.marker, rp.payload) {
                                                    // configuration bookkeeping
                                                    let sps_changed = seen_sps.as_ref() != Some(&acc.cfg.sps);
                                                    let pps_changed = seen_pps != acc.cfg.pps;
                                                    if sps_changed || pps_changed {
                                                        seen_sps = Some(acc.cfg.sps.clone());
                                                        seen_pps = acc.cfg.pps.clone();
                                                        cfg_gen += 1;
                                                    }
                                                    let dims = acc.cfg.dims();
                                                    if sps_changed {
                                                        match (session_dims, dims) {
                                                            (None, Some(d0)) => session_dims = Some(d0),
                                                            (Some(od), Some(nd)) if od != nd => {
                                                                // Frame size change: finish this recorder
                                                                // connection and open a new one; its first
                                                                // frame will be a keyframe with a new H/C.
                                                                flush_sink(&mut sink_wr, &mut sq).await;
                                                                drop(sink_wr.take());
                                                                sq.clear();
                                                                h_queued = false;
                                                                c_queued_gen = None;
                                                                h_bytes = None;
                                                                need_key = true;
                                                                sink_dirty = false;
                                                                sink_retry_at = None;
                                                                connecting =
                                                                    Some(Box::pin(connect_addr(sink_addr.to_string())));
                                                                session_dims = Some(nd);
                                                            }
                                                            _ => {}
                                                        }
                                                    }
                                                    if h_bytes.is_none() && sr_seen {
                                                        if let Some((w, hgt)) = dims {
                                                            h_bytes = Some(sinkq::h_msg(&cam.camera, epoch, w, hgt).bytes);
                                                        }
                                                    }
                                                    if !sr_seen || !acc.cfg.complete() {
                                                        continue;
                                                    }
                                                    let d = f2.ts.wrapping_sub(sr_rtp_ts) as i32;
                                                    if d < 0 {
                                                        continue; // PTS would be negative: drop
                                                    }
                                                    let pts = d as u64;
                                                    if need_key && !f2.key {
                                                        continue; // first frame on a recorder connection is a keyframe
                                                    }
                                                    if sq.total > sinkq::LIMIT && !f2.key {
                                                        continue; // over budget: wait for a keyframe that fits
                                                    }
                                                    need_key = false;
                                                    passed_frame = true;
                                                    if let Some(hb) = h_bytes.clone() {
                                                        if !h_queued {
                                                            sq.push(Out::new(Kind::H, false, hb));
                                                            h_queued = true;
                                                        }
                                                    }
                                                    if c_queued_gen != Some(cfg_gen) {
                                                        if let Some(pps) = acc.cfg.pps.as_ref() {
                                                            sq.push(sinkq::c_msg(&acc.cfg.sps, pps));
                                                            c_queued_gen = Some(cfg_gen);
                                                        }
                                                    }
                                                    sq.push(sinkq::f_msg(f2.key, pts, &f2.nals));
                                                    let (dh, dc) = sq.trim();
                                                    if dh {
                                                        h_queued = false;
                                                    }
                                                    if dc {
                                                        c_queued_gen = None;
                                                    }
                                                    // If trimming dropped the not-yet-sent H/C prefix,
                                                    // re-queue it ahead of the kept frames: prepend C
                                                    // first so H ends up at the very front.
                                                    if (dh || dc) && !sq.q.is_empty() {
                                                        if c_queued_gen != Some(cfg_gen) {
                                                            if let Some(pps) = acc.cfg.pps.as_ref() {
                                                                sq.prepend(sinkq::c_msg(&acc.cfg.sps, pps));
                                                                c_queued_gen = Some(cfg_gen);
                                                            }
                                                        }
                                                        if !h_queued {
                                                            if let Some(hb) = h_bytes.clone() {
                                                                sq.prepend(Out::new(Kind::H, false, hb));
                                                                h_queued = true;
                                                            }
                                                        }
                                                    }
                                                    if sink_wr.is_some() && !sq.q.is_empty() {
                                                        sink_dirty = true;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                Event::Msg(m) => {
                                    if !m.is_response() {
                                        if !m.is_request() {
                                            end = true; // unreadable garbage: session over
                                            break;
                                        }
                                        // a request from the camera: answer it
                                        outbox.push_back((rtsp::reply(m.cseq(), 501, "Not Implemented"), 0));
                                        outbox_dirty = true;
                                    } else if pending_ka.is_some() && pending_ka == m.cseq() {
                                        pending_ka = None;
                                        let st = m.status().unwrap_or(0);
                                        // 501 means GET_PARAMETER is not
                                        // supported; the session is still
                                        // kept alive by the request itself.
                                        let ok = (200..300).contains(&st) || st == 501;
                                        if !ok {
                                            let mut handled = false;
                                            if st == 401 && !ka_retried {
                                                let usable = auth.as_ref().map(|a| a.usable()).unwrap_or(false);
                                                if usable {
                                                    if let Some(h) = m.header_all("www-authenticate") {
                                                        let chs = auth::parse_challenges(&h);
                                                        if let Some(ch) = auth::pick(&chs) {
                                                            let changed = match &challenge {
                                                                None => true,
                                                                Some(cur) => {
                                                                    ch.stale
                                                                        || cur.scheme != ch.scheme
                                                                        || cur.nonce != ch.nonce
                                                                        || cur.qop_auth != ch.qop_auth
                                                                }
                                                            };
                                                            if changed {
                                                                challenge = Some(ch);
                                                                ka_retried = true;
                                                                send_keepalive(&mut auth, &challenge, &mut cseq, &sid, &aggregate, &mut outbox, &mut pending_ka);
                                                                outbox_dirty = true;
                                                                handled = true;
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            if !handled {
                                                end = true;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            r = write_outbox(&mut wr, &mut outbox), if outbox_dirty => {
                if outbox.is_empty() {
                    outbox_dirty = false;
                }
                if r.is_err() {
                    end = true;
                }
            }

            _ = tokio::time::sleep_until(last_ka + ka_dur) => {
                last_ka = Instant::now();
                send_keepalive(&mut auth, &challenge, &mut cseq, &sid, &aggregate, &mut outbox, &mut pending_ka);
                outbox_dirty = true;
            }

            _ = tokio::time::sleep_until(last_rtp + Duration::from_secs(5)) => {
                end = true; // no RTP for 5 seconds
            }

            r = async {
                match connecting.as_mut() {
                    Some(f) => f.as_mut().await.ok(),
                    None => std::future::pending::<Option<TcpStream>>().await,
                }
            } => {
                connecting = None;
                match r {
                    Some(st) => {
                        let _ = st.set_nodelay(true);
                        let (_, w) = st.into_split();
                        sink_wr = Some(w);
                        // A new recorder connection starts with H, C and a
                        // keyframe: any queued H/C/key can stay; otherwise the
                        // next keyframe will re-prefix them.
                        sink_dirty = !sq.q.is_empty();
                        need_key = !sq.has_key();
                        h_queued = sq.has_h();
                        if c_queued_gen.is_some() && !sq.has_c() {
                            c_queued_gen = None;
                        }
                    }
                    None => {
                        sink_retry_at = Some(Instant::now() + Duration::from_secs(1));
                    }
                }
            }

            _ = tokio::time::sleep_until(sink_retry_at.unwrap_or_else(|| Instant::now() + Duration::from_secs(3600))),
                if sink_retry_at.is_some() => {
                sink_retry_at = None;
                connecting = Some(Box::pin(connect_addr(sink_addr.to_string())));
            }

            r = drain_pending(&mut sink_wr, &mut sq), if sink_dirty => {
                match r {
                    Ok(()) => {
                        if sq.q.is_empty() {
                            sink_dirty = false;
                        }
                    }
                    Err(_) => {
                        sink_wr = None;
                        sq.clear();
                        sink_dirty = false;
                        need_key = true;
                        h_queued = false;
                        c_queued_gen = None;
                        sink_retry_at = Some(Instant::now() + Duration::from_secs(1));
                    }
                }
            }
        }
    }

    // Session over: flush what is queued to the recorder, then close (within 1 s).
    flush_sink(&mut sink_wr, &mut sq).await;
    drop(sink_wr);

    Outcome {
        passed_frame,
        size_change,
    }
}
