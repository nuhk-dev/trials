// Shared harness: a fake RTSP camera that streams a finite H.264 stream and
// then either goes fully silent or keeps sending RTCP, plus a recorder sink
// that records every message tagged with the recorder connection it came on.
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{tcp, TcpListener, TcpStream};
use tokio::sync::mpsc;

pub const NTP_UNIX_OFF: u64 = 2_208_988_800;
pub const NTP_BASE: u64 = (1_700_000_000u64 + NTP_UNIX_OFF) << 32;
pub const NTP_FRAC: u64 = 1 << 31; // 0.5 s
pub const EPOCH0: i64 = 1_700_000_000_500;

pub fn ntp_for(session: u32) -> u64 {
    NTP_BASE | ((session as u64) << 32) | NTP_FRAC
}

pub async fn read_head(sock: &mut tcp::OwnedReadHalf) -> Vec<String> {
    let mut buf: Vec<u8> = Vec::new();
    loop {
        let mut b = [0u8; 1];
        if sock.read(&mut b).await.unwrap_or(0) == 0 {
            break;
        }
        buf.push(b[0]);
        if buf.len() >= 4 && &buf[buf.len() - 4..] == b"\r\n\r\n" {
            break;
        }
    }
    String::from_utf8_lossy(&buf)
        .lines()
        .map(|s| s.to_string())
        .collect()
}

pub fn header<'a>(lines: &'a [String], name: &str) -> Option<&'a str> {
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            if k.eq_ignore_ascii_case(name) {
                return Some(v.trim());
            }
        }
    }
    None
}

pub fn interleaved(ch: u8, pkt: &[u8]) -> Vec<u8> {
    let mut v = vec![b'$', ch];
    v.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
    v.extend_from_slice(pkt);
    v
}

pub fn rtp_packet(seq: u16, ts: u32, marker: bool, payload: &[u8]) -> Vec<u8> {
    let mut b = vec![0x80, 96 | if marker { 0x80 } else { 0 }];
    b.extend_from_slice(&seq.to_be_bytes());
    b.extend_from_slice(&ts.to_be_bytes());
    b.extend_from_slice(&7u32.to_be_bytes());
    b.extend_from_slice(payload);
    b
}

pub fn sr_packet(ntp: u64, rtp_ts: u32) -> Vec<u8> {
    let mut b = vec![0x80, 200, 0, 6];
    b.extend_from_slice(&7u32.to_be_bytes());
    b.extend_from_slice(&ntp.to_be_bytes());
    b.extend_from_slice(&rtp_ts.to_be_bytes());
    b.extend_from_slice(&0u32.to_be_bytes());
    b.extend_from_slice(&0u32.to_be_bytes());
    b
}

pub fn sdp(sps: &[u8], pps: &[u8]) -> String {
    use base64::Engine as _;
    let e = base64::engine::general_purpose::STANDARD;
    format!(
        "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=cam\r\nt=0 0\r\na=control:*\r\n\
         m=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n\
         a=fmtp:96 packetization-mode=1;sprop-parameter-sets={},{}\r\n\
         a=control:trackID=1\r\n",
        e.encode(sps),
        e.encode(pps)
    )
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum CamEv {
    Accepted(Instant),
    Played(Instant),
    LastPacket(Instant),
}

/// Answer DESCRIBE/SETUP/PLAY on a fresh connection; returns the halves
/// once PLAY is answered.
pub async fn handshake(
    halves: (tcp::OwnedReadHalf, tcp::OwnedWriteHalf),
    sdp_body: &str,
    tx: &mpsc::UnboundedSender<CamEv>,
) -> Option<(tcp::OwnedReadHalf, tcp::OwnedWriteHalf)> {
    let (mut r, mut w) = halves;
    loop {
        let lines = read_head(&mut r).await;
        if lines.is_empty() {
            return None;
        }
        let cseq = header(&lines, "CSeq").unwrap_or("0").to_string();
        let method = lines[0].split_whitespace().next().unwrap_or("").to_string();
        let reply = match method.as_str() {
            "DESCRIBE" => format!(
                "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{sdp_body}",
                sdp_body.len()
            ),
            "SETUP" => format!(
                "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1\r\nSession: 42;timeout=60\r\n\r\n"
            ),
            "PLAY" => {
                tx.send(CamEv::Played(Instant::now())).ok();
                format!("RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nSession: 42\r\n\r\n")
            }
            _ => format!("RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\n\r\n"),
        };
        if w.write_all(reply.as_bytes()).await.is_err() {
            return None;
        }
        if method == "PLAY" {
            return Some((r, w));
        }
    }
}

/// One accepted camera connection: handshake, SR + `frames` frames at
/// `pacing`, then silence (keep the connection open) while draining reads.
pub async fn camera_conn(sock: TcpStream, sps: Vec<u8>, pps: Vec<u8>, frames: usize, pacing: u64, k: u32, tx: mpsc::UnboundedSender<CamEv>) {
    let (r, mut w) = match handshake(sock.into_split(), &sdp(&sps, &pps), &tx).await {
        Some(h) => h,
        None => return,
    };
    let mut r = r;
    // stream: SR, then one packet per frame; frame 0 is a keyframe
    let ntp = ntp_for(k);
    let ts0 = 1000u32;
    let mut out = Vec::new();
    out.extend_from_slice(&interleaved(1, &sr_packet(ntp, ts0)));
    let mut stap = vec![0x60u8 | 24];
    stap.extend_from_slice(&(sps.len() as u16).to_be_bytes());
    stap.extend_from_slice(&sps);
    stap.extend_from_slice(&(pps.len() as u16).to_be_bytes());
    stap.extend_from_slice(&pps);
    stap.extend_from_slice(&3u16.to_be_bytes());
    stap.extend_from_slice(&[0x65, 0xAA, 0xBB]);
    for i in 0..frames {
        // an IDR every 30 frames, as a real camera's GOP produces
        let payload = if i % 30 == 0 {
            stap.clone()
        } else {
            vec![0x41u8, i as u8, (i >> 8) as u8]
        };
        out.extend_from_slice(&interleaved(0, &rtp_packet(i as u16, ts0 + 3600 * i as u32, true, &payload)));
        if w.write_all(&out).await.is_err() {
            return;
        }
        out.clear();
        if pacing > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(pacing)).await;
        }
    }
    tx.send(CamEv::LastPacket(Instant::now())).ok();
    // go silent: keep the connection open, drain everything the client sends
    loop {
        let mut b = [0u8; 1024];
        if r.read(&mut b).await.unwrap_or(0) == 0 {
            return;
        }
    }
}

pub async fn camera(l: TcpListener, sps: Vec<u8>, pps: Vec<u8>, frames: usize, pacing: u64, tx: mpsc::UnboundedSender<CamEv>) {
    let mut k = 0u32;
    loop {
        let (sock, _) = l.accept().await.unwrap();
        tx.send(CamEv::Accepted(Instant::now())).ok();
        camera_conn(sock, sps.clone(), pps.clone(), frames, pacing, k, tx.clone()).await;
        k += 1;
    }
}

/// A camera that streams `frames`, then keeps sending one RTCP SR per second
/// (the connection of a live camera whose stream has ended).
pub async fn camera_live(l: TcpListener, sps: Vec<u8>, pps: Vec<u8>, frames: usize, pacing: u64, tx: mpsc::UnboundedSender<CamEv>) {
    let mut k = 0u32;
    loop {
        let (sock, _) = l.accept().await.unwrap();
        tx.send(CamEv::Accepted(Instant::now())).ok();
        let (mut r, mut w) = match handshake(sock.into_split(), &sdp(&sps, &pps), &tx).await {
            Some(h) => h,
            None => continue,
        };
        // drain reads concurrently (the program sends nothing in this test's
        // window: keepalive every 20 s, tests end well before that)
        tokio::spawn(async move {
            loop {
                let mut b = [0u8; 1024];
                if r.read(&mut b).await.unwrap_or(0) == 0 {
                    break;
                }
            }
        });
        let ntp = ntp_for(k);
        let ts0 = 1000u32;
        let mut out = Vec::new();
        out.extend_from_slice(&interleaved(1, &sr_packet(ntp, ts0)));
        for i in 0..frames {
            let payload = vec![0x65u8, i as u8, (i >> 8) as u8]; // every frame an IDR
            out.extend_from_slice(&interleaved(0, &rtp_packet(i as u16, ts0 + 3600 * i as u32, true, &payload)));
            if w.write_all(&out).await.is_err() {
                return;
            }
            out.clear();
            tokio::time::sleep(std::time::Duration::from_millis(pacing)).await;
        }
        tx.send(CamEv::LastPacket(Instant::now())).ok();
        // stream over, camera alive: an RTCP SR every second
        let mut i = 0u64;
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            i += 1;
            if w.write_all(&interleaved(1, &sr_packet(ntp, ts0 + (i * 90000) as u32)))
                .await
                .is_err()
            {
                break;
            }
        }
        k += 1;
    }
}

pub struct Msg {
    pub conn: usize,
    pub t: u8,
    pub body: Vec<u8>,
}

/// The recorder: accepts a connection per session, parses H/C/F messages.
/// A message with type 0 marks each accepted connection (with no body).
pub async fn sink(l: TcpListener, tx: mpsc::UnboundedSender<Msg>) {
    let mut c = 0usize;
    loop {
        let (mut s, _) = l.accept().await.unwrap();
        c += 1;
        tx.send(Msg { conn: c, t: 0, body: Vec::new() }).ok();
        let tx2 = tx.clone();
        tokio::spawn(async move {
            loop {
                let mut t = [0u8; 1];
                if s.read_exact(&mut t).await.is_err() {
                    eprintln!("[sink {c}] read err (eof?)");
                    return;
                }
                let mut l4 = [0u8; 4];
                if s.read_exact(&mut l4).await.is_err() {
                    eprintln!("[sink {c}] len read err");
                    return;
                }
                let n = u32::from_be_bytes(l4) as usize;
                let mut body = vec![0u8; n];
                if s.read_exact(&mut body).await.is_err() {
                    eprintln!("[sink {c}] body read err");
                    return;
                }
                if tx2.send(Msg { conn: c, t: t[0], body }).is_err() {
                    eprintln!("[sink {c}] channel closed");
                    return;
                }
            }
        });
    }
}

pub fn parse_f(body: &[u8]) -> (bool, u64) {
    (body[0] & 1 == 1, u64::from_be_bytes(body[1..9].try_into().unwrap()))
}

pub fn parse_h(body: &[u8]) -> (String, i64, u32, u32) {
    let j: serde_json::Value = serde_json::from_slice(body).unwrap();
    (
        j["camera"].as_str().unwrap().to_string(),
        j["epoch"].as_i64().unwrap(),
        j["width"].as_u64().unwrap() as u32,
        j["height"].as_u64().unwrap() as u32,
    )
}
