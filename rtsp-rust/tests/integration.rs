//! End-to-end: fake RTSP camera (Digest auth, stale nonce) -> service -> fake recorder.

use std::time::Duration;

use app::config::Camera;
use app::rtsp::{self, Event, Framer};
use base64::prelude::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

// ---- minimal bit writer to build a valid SPS in-test ----
struct BW {
    v: Vec<u8>,
    cur: u8,
    n: u32,
}
impl BW {
    fn new() -> Self {
        BW {
            v: Vec::new(),
            cur: 0,
            n: 0,
        }
    }
    fn u(&mut self, bits: u32, val: u32) {
        for i in (0..bits).rev() {
            self.cur = (self.cur << 1) | ((val >> i) & 1) as u8;
            self.n += 1;
            if self.n == 8 {
                self.v.push(self.cur);
                self.cur = 0;
                self.n = 0;
            }
        }
    }
    fn ue(&mut self, val: u32) {
        let v = val + 1;
        let mut bits = 0u32;
        let mut t = v;
        while t > 0 {
            bits += 1;
            t >>= 1;
        }
        self.u(bits - 1, 0);
        self.u(bits, v);
    }
    fn done(mut self) -> Vec<u8> {
        if self.n > 0 {
            self.cur <<= 8 - self.n;
            self.v.push(self.cur);
        }
        self.v
    }
}

/// Baseline SPS, 20x15 MBs -> 320x240.
fn test_sps() -> Vec<u8> {
    let mut b = BW::new();
    b.u(8, 66); // profile
    b.u(8, 0); // constraints
    b.u(8, 30); // level
    b.ue(0); // sps id
    b.ue(3); // log2_max_frame_num
    b.ue(0); // poc type 0
    b.ue(3); // log2_max_poc_lsb
    b.ue(1); // max_num_ref_frames
    b.u(1, 0); // gaps
    b.ue(19); // width 20 MBs
    b.ue(14); // height 15 map rows
    b.u(1, 1); // frame_mbs_only
    b.u(1, 1); // direct_8x8
    b.u(1, 0); // no crop
    let mut nal = vec![0x67u8];
    nal.extend_from_slice(&b.done());
    nal
}

fn rtp(pt: u8, seq: u16, ts: u32, ssrc: u32, marker: bool, payload: &[u8]) -> Vec<u8> {
    let mut v = vec![0x80u8, pt | if marker { 0x80 } else { 0 }];
    v.extend_from_slice(&seq.to_be_bytes());
    v.extend_from_slice(&ts.to_be_bytes());
    v.extend_from_slice(&ssrc.to_be_bytes());
    v.extend_from_slice(payload);
    v
}

fn sender_report(ssrc: u32, ntp: u64, rtp_ts: u32) -> Vec<u8> {
    let mut v = vec![0x80u8, 200, 0x00, 0x06];
    v.extend_from_slice(&ssrc.to_be_bytes());
    v.extend_from_slice(&ntp.to_be_bytes());
    v.extend_from_slice(&rtp_ts.to_be_bytes());
    v.extend_from_slice(&1u32.to_be_bytes());
    v.extend_from_slice(&100u32.to_be_bytes());
    v
}

async fn send_il(s: &mut TcpStream, ch: u8, data: &[u8]) {
    let mut v = vec![b'$', ch];
    v.extend_from_slice(&(data.len() as u16).to_be_bytes());
    v.extend_from_slice(data);
    s.write_all(&v).await.unwrap();
}

async fn expect_msg(fr: &mut Framer, s: &mut TcpStream) -> rtsp::RtspMessage {
    loop {
        match rtsp::read_event(fr, s).await {
            Ok(Event::Msg(m)) => return m,
            Ok(_) => panic!("unexpected interleaved data"),
            Err(_) => panic!("stream error"),
        }
    }
}

async fn read_exact_or_eof(s: &mut TcpStream, buf: &mut [u8]) -> bool {
    let mut got = 0usize;
    while got < buf.len() {
        let n = s.read(&mut buf[got..]).await.unwrap();
        if n == 0 {
            return false;
        }
        got += n;
    }
    true
}

async fn fake_camera(l: TcpListener, addr: String, sdp: String, sps: Vec<u8>, pps: Vec<u8>) {
    let (mut s, _) = l.accept().await.unwrap();
    let mut fr = Framer::new();

    // 1) DESCRIBE without credentials -> 401 offering both schemes
    let m = expect_msg(&mut fr, &mut s).await;
    assert!(m.first.starts_with("DESCRIBE"), "got {}", m.first);
    assert_eq!(m.cseq(), Some(1));
    assert!(m.header("authorization").is_none());
    s.write_all(
        b"RTSP/1.0 401 Unauthorized\r\nCSeq: 1\r\n\
          WWW-Authenticate: Basic realm=\"cam\", Digest realm=\"test\", nonce=\"n1\", qop=\"auth\"\r\n\r\n",
    )
    .await
    .unwrap();

    // 2) DESCRIBE with Digest
    let m = expect_msg(&mut fr, &mut s).await;
    assert!(m.first.starts_with("DESCRIBE"));
    assert_eq!(m.cseq(), Some(2));
    let a = m.header("authorization").unwrap().to_string();
    assert!(a.starts_with("Digest"), "got {}", a);
    assert!(a.contains("nonce=\"n1\""));
    assert!(a.contains("qop=auth"));
    let resp = format!(
        "RTSP/1.0 200 OK\r\nCSeq: 2\r\nContent-Base: rtsp://{}/live/\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n",
        addr,
        sdp.len()
    );
    s.write_all(resp.as_bytes()).await.unwrap();
    s.write_all(sdp.as_bytes()).await.unwrap();

    // 3) SETUP (with auth, old nonce) -> 401 stale with a new nonce
    let m = expect_msg(&mut fr, &mut s).await;
    assert!(m.first.starts_with("SETUP"), "got {}", m.first);
    assert!(m.first.contains(&format!("rtsp://{}/live/trackID=1", addr)));
    assert_eq!(m.cseq(), Some(3));
    assert!(m.header("session").is_none());
    let tr = m.header("transport").unwrap().to_string();
    assert!(tr.contains("RTP/AVP/TCP"), "got {}", tr);
    assert!(tr.contains("interleaved=0-1"));
    s.write_all(
        b"RTSP/1.0 401 Unauthorized\r\nCSeq: 3\r\n\
          WWW-Authenticate: Digest realm=\"test\", nonce=\"n2\", stale=\"true\"\r\n\r\n",
    )
    .await
    .unwrap();

    // 4) SETUP replayed with the new nonce
    let m = expect_msg(&mut fr, &mut s).await;
    assert!(m.first.starts_with("SETUP"));
    assert_eq!(m.cseq(), Some(4));
    let a = m.header("authorization").unwrap().to_string();
    assert!(a.contains("nonce=\"n2\""), "got {}", a);
    s.write_all(
        b"RTSP/1.0 200 OK\r\nCSeq: 4\r\n\
          Transport: RTP/AVP/TCP;unicast;destination=127.0.0.1;interleaved=0-1\r\n\
          Session: 42;timeout=60\r\n\r\n",
    )
    .await
    .unwrap();

    // 5) PLAY
    let m = expect_msg(&mut fr, &mut s).await;
    assert!(m.first.starts_with("PLAY"), "got {}", m.first);
    assert_eq!(m.cseq(), Some(5));
    assert_eq!(m.header("session"), Some("42"));
    let a = m.header("authorization").unwrap().to_string();
    assert!(a.contains("nonce=\"n2\""));
    s.write_all(b"RTSP/1.0 200 OK\r\nCSeq: 5\r\nSession: 42\r\n\r\n")
        .await
        .unwrap();

    // SR first, then two frames
    let ntp: u64 = (3443556690u64 << 32) | 0x8000_0000; // unix ms 1234567890500
    let ts0 = 1_000_000_000u32;
    send_il(&mut s, 1, &sender_report(0x1234, ntp, ts0)).await;

    // frame 1: STAP-A (SPS, PPS, IDR)
    let mut pl = vec![0x60u8 | 24];
    for n in [&sps, &pps, &vec![0x65u8, 1, 2, 3]] {
        pl.extend_from_slice(&(n.len() as u16).to_be_bytes());
        pl.extend_from_slice(n);
    }
    send_il(&mut s, 0, &rtp(96, 0, ts0, 0x1234, true, &pl)).await;
    // frame 2: single NAL, +40 ms at 90 kHz
    send_il(
        &mut s,
        0,
        &rtp(96, 1, ts0 + 3600, 0x1234, true, &[0x41u8, 9, 9]),
    )
    .await;

    tokio::time::sleep(Duration::from_millis(400)).await;
    drop(s); // session end
    tokio::time::sleep(Duration::from_secs(30)).await;
}

async fn sink_reader(l: TcpListener) -> Vec<(u8, Vec<u8>)> {
    let (mut s, _) = l.accept().await.unwrap();
    let mut msgs = Vec::new();
    loop {
        let mut hdr = [0u8; 5];
        if !read_exact_or_eof(&mut s, &mut hdr).await {
            return msgs;
        }
        let n = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        let mut body = vec![0u8; n];
        assert!(read_exact_or_eof(&mut s, &mut body).await);
        msgs.push((hdr[0], body));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn end_to_end() {
    let cam_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cam_addr = cam_l.local_addr().unwrap();
    let cam_addr_str = cam_addr.to_string();
    let sink_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink_addr = sink_l.local_addr().unwrap().to_string();

    let sps = test_sps();
    let pps = vec![0x68u8, 0x01];
    let sdp = format!(
        "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=c\r\nt=0 0\r\na=control:*\r\n\
         m=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n\
         a=fmtp:96 packetization-mode=1;sprop-parameter-sets={},{}\r\n\
         a=control:trackID=1\r\n",
        BASE64_STANDARD.encode(&sps),
        BASE64_STANDARD.encode(&pps)
    );

    let sdp_c = sdp.clone();
    let sps_c = sps.clone();
    let pps_c = pps.clone();
    let cam_task = tokio::spawn(async move {
        fake_camera(cam_l, cam_addr_str, sdp_c, sps_c, pps_c).await
    });
    let sink_task = tokio::spawn(async move { sink_reader(sink_l).await });

    let h = tokio::spawn(app::camera::run(
        Camera {
            camera: "cam1".into(),
            url: format!("rtsp://{}/live", cam_addr),
            username: "u".into(),
            password: "p".into(),
        },
        sink_addr,
    ));

    let msgs = tokio::time::timeout(Duration::from_secs(15), sink_task)
        .await
        .expect("timeout waiting for recorder messages")
        .unwrap();
    h.abort();
    cam_task.abort();

    let kinds: Vec<u8> = msgs.iter().map(|(t, _)| *t).collect();
    assert_eq!(kinds, vec![b'H', b'C', b'F', b'F'], "msgs: {:?}", kinds);
    // (full body checks for H/C/F are below)

    // H
    let hjson: serde_json::Value = serde_json::from_slice(&msgs[0].1).unwrap();
    assert_eq!(hjson["camera"], "cam1");
    assert_eq!(hjson["epoch"], 1_234_567_890_500i64);
    assert_eq!(hjson["width"], 320);
    assert_eq!(hjson["height"], 240);

    // C
    let c = &msgs[1].1;
    let sl = u16::from_be_bytes([c[0], c[1]]) as usize;
    assert_eq!(&c[2..2 + sl], &sps[..]);
    let pl = u16::from_be_bytes([c[2 + sl], c[3 + sl]]) as usize;
    assert_eq!(&c[4 + sl..4 + sl + pl], &pps[..]);
    assert_eq!(c.len(), 4 + sl + pl);

    // F1: keyframe, pts 0, the SPS/PPS were stripped, IDR left
    let f1 = &msgs[2].1;
    assert_eq!(f1[0], 1);
    assert_eq!(u64::from_be_bytes(f1[1..9].try_into().unwrap()), 0);
    let nl = u32::from_be_bytes(f1[9..13].try_into().unwrap()) as usize;
    assert_eq!(nl, 4);
    assert_eq!(&f1[13..13 + nl], &[0x65u8, 1, 2, 3]);
    assert_eq!(f1.len(), 13 + nl);

    // F2: not a keyframe, pts 3600
    let f2 = &msgs[3].1;
    assert_eq!(f2[0], 0);
    assert_eq!(u64::from_be_bytes(f2[1..9].try_into().unwrap()), 3600);
    let nl = u32::from_be_bytes(f2[9..13].try_into().unwrap()) as usize;
    assert_eq!(nl, 3);
    assert_eq!(&f2[13..13 + nl], &[0x41u8, 9, 9]);
}

// ---------------------------------------------------------------------------
// Shared helpers for the extra scenario tests
// ---------------------------------------------------------------------------

/// SPS for `pw_m1` x `ph_m1` macroblocks -> (pw*16, ph*16), baseline.
fn sps_mb(pw_m1: u32, ph_m1: u32) -> Vec<u8> {
    let mut b = BW::new();
    b.u(8, 66);
    b.u(8, 0);
    b.u(8, 30);
    b.ue(0);
    b.ue(3);
    b.ue(0);
    b.ue(3);
    b.ue(1);
    b.u(1, 0);
    b.ue(pw_m1);
    b.ue(ph_m1);
    b.u(1, 1);
    b.u(1, 1);
    b.u(1, 0);
    let mut nal = vec![0x67u8];
    nal.extend_from_slice(&b.done());
    nal
}

fn sdp_for(sps: &[u8], pps: &[u8]) -> String {
    format!(
        "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=c\r\nt=0 0\r\na=control:*\r\n\
         m=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n\
         a=fmtp:96 packetization-mode=1;sprop-parameter-sets={},{}\r\n\
         a=control:trackID=1\r\n",
        BASE64_STANDARD.encode(sps),
        BASE64_STANDARD.encode(pps)
    )
}

/// Accept a camera session with no auth: DESCRIBE/SETUP/PLAY -> streaming.
async fn plain_camera_handshake(l: &TcpListener, sdp: &str) -> (TcpStream, Framer) {
    let (mut s, _) = l.accept().await.unwrap();
    let mut fr = Framer::new();
    let m = expect_msg(&mut fr, &mut s).await;
    assert!(m.first.starts_with("DESCRIBE"), "got {}", m.first);
    let resp = format!(
        "RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n",
        sdp.len()
    );
    s.write_all(resp.as_bytes()).await.unwrap();
    s.write_all(sdp.as_bytes()).await.unwrap();
    let m = expect_msg(&mut fr, &mut s).await;
    assert!(m.first.starts_with("SETUP"), "got {}", m.first);
    s.write_all(
        b"RTSP/1.0 200 OK\r\nCSeq: 2\r\n\
          Transport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\
          Session: 7\r\n\r\n",
    )
    .await
    .unwrap();
    let m = expect_msg(&mut fr, &mut s).await;
    assert!(m.first.starts_with("PLAY"), "got {}", m.first);
    s.write_all(b"RTSP/1.0 200 OK\r\nCSeq: 3\r\nSession: 7\r\n\r\n")
        .await
        .unwrap();
    (s, fr)
}

async fn read_msgs_until_eof(s: &mut TcpStream) -> Vec<(u8, Vec<u8>)> {
    let mut msgs = Vec::new();
    loop {
        let mut hdr = [0u8; 5];
        if !read_exact_or_eof(s, &mut hdr).await {
            return msgs;
        }
        let n = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        let mut body = vec![0u8; n];
        assert!(read_exact_or_eof(s, &mut body).await, "truncated body");
        msgs.push((hdr[0], body));
    }
}

fn h_width(body: &[u8]) -> u64 {
    let j: serde_json::Value = serde_json::from_slice(body).unwrap();
    j["width"].as_u64().unwrap()
}

// ---------------------------------------------------------------------------
// Regression: a config message must NOT be replayed on later frames after
// the H/C prefix has already been written out to the recorder. Frames are
// sent in separate bursts so each one is written out before the next arrives
// (the shape a real streaming camera produces).
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_config_replay_between_frames() {
    let cam_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cam_addr = cam_l.local_addr().unwrap();
    let sink_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink_addr = sink_l.local_addr().unwrap().to_string();

    let sps = test_sps();
    let pps = vec![0x68u8, 0x01];
    let sdp = sdp_for(&sps, &pps);
    let sdp_c = sdp.clone();

    let cam_task = tokio::spawn(async move {
        let (mut s, _fr) = plain_camera_handshake(&cam_l, &sdp_c).await;
        let ntp: u64 = 3443556690u64 << 32;
        let ts0 = 700_000_000u32;
        send_il(&mut s, 1, &sender_report(0xABCD, ntp, ts0)).await;
        let frames: Vec<(bool, u32)> = vec![
            (true, ts0),
            (false, ts0 + 3600),
            (false, ts0 + 7200),
            (false, ts0 + 10800),
        ];
        for (i, (key, ts)) in frames.iter().enumerate() {
            // separate bursts: the recorder connection fully drains in between
            tokio::time::sleep(Duration::from_millis(300)).await;
            let nal = if *key {
                vec![0x65u8, 1, 2, 3]
            } else {
                vec![0x41u8, 9, 9]
            };
            send_il(&mut s, 0, &rtp(96, i as u16, *ts, 0xABCD, true, &nal)).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        drop(s);
    });
    let sink_task = tokio::spawn(async move {
        let (mut s, _) = sink_l.accept().await.unwrap();
        read_msgs_until_eof(&mut s).await
    });

    let h = tokio::spawn(app::camera::run(
        Camera {
            camera: "reg1".into(),
            url: format!("rtsp://{}", cam_addr),
            username: String::new(),
            password: String::new(),
        },
        sink_addr,
    ));

    let msgs = tokio::time::timeout(Duration::from_secs(15), sink_task)
        .await
        .expect("timeout")
        .unwrap();
    h.abort();
    tokio::time::timeout(Duration::from_secs(5), cam_task)
        .await
        .expect("camera task hung")
        .unwrap();

    let kinds: Vec<u8> = msgs.iter().map(|(t, _)| *t).collect();
    assert_eq!(
        kinds,
        vec![b'H', b'C', b'F', b'F', b'F', b'F'],
        "msgs: {:?}",
        kinds
    );
}

// ---------------------------------------------------------------------------
// A 401 may offer Basic and Digest as two separate WWW-Authenticate headers;
// Digest must still be picked.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_www_authenticate_headers() {
    let cam_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cam_addr = cam_l.local_addr().unwrap();
    let sink_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink_addr = sink_l.local_addr().unwrap().to_string();

    let sps = test_sps();
    let pps = vec![0x68u8, 0x01];
    let sdp = sdp_for(&sps, &pps);
    let sdp_c = sdp.clone();

    let cam_task = tokio::spawn(async move {
        let (mut s, fr) = {
            let (mut s, _) = cam_l.accept().await.unwrap();
            let mut fr = Framer::new();
            // 1) DESCRIBE -> 401 with two separate challenge headers
            let m = expect_msg(&mut fr, &mut s).await;
            assert!(m.first.starts_with("DESCRIBE"));
            s.write_all(
                b"RTSP/1.0 401 Unauthorized\r\nCSeq: 1\r\n\
                  WWW-Authenticate: Basic realm=\"cam\"\r\n\
                  WWW-Authenticate: Digest realm=\"cam\", nonce=\"n1\", qop=\"auth\"\r\n\r\n",
            )
            .await
            .unwrap();
            // 2) DESCRIBE again with Digest
            let m = expect_msg(&mut fr, &mut s).await;
            assert!(m.first.starts_with("DESCRIBE"));
            let a = m.header("authorization").unwrap().to_string();
            assert!(a.starts_with("Digest"), "expected Digest, got {}", a);
            assert!(a.contains("nonce=\"n1\""));
            let resp = format!(
                "RTSP/1.0 200 OK\r\nCSeq: 2\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n",
                sdp_c.len()
            );
            s.write_all(resp.as_bytes()).await.unwrap();
            s.write_all(sdp_c.as_bytes()).await.unwrap();
            // 3) SETUP: must carry auth without another challenge
            let m = expect_msg(&mut fr, &mut s).await;
            assert!(m.first.starts_with("SETUP"));
            let a = m.header("authorization").unwrap().to_string();
            assert!(a.starts_with("Digest"), "SETUP lost auth: {}", a);
            s.write_all(
                b"RTSP/1.0 200 OK\r\nCSeq: 3\r\n\
                  Transport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\
                  Session: 7\r\n\r\n",
            )
            .await
            .unwrap();
            // 4) PLAY
            let m = expect_msg(&mut fr, &mut s).await;
            assert!(m.first.starts_with("PLAY"));
            assert!(m.header("authorization").is_some(), "PLAY lost auth");
            s.write_all(b"RTSP/1.0 200 OK\r\nCSeq: 4\r\nSession: 7\r\n\r\n")
                .await
                .unwrap();
            (s, fr)
        };
        let ntp: u64 = 3443556690u64 << 32;
        let ts0 = 800_000_000u32;
        send_il(&mut s, 1, &sender_report(0x1, ntp, ts0)).await;
        send_il(&mut s, 0, &rtp(96, 0, ts0, 0x1, true, &[0x65u8, 1, 2, 3])).await;
        tokio::time::sleep(Duration::from_millis(400)).await;
        let _ = fr;
        drop(s);
    });
    let sink_task = tokio::spawn(async move {
        let (mut s, _) = sink_l.accept().await.unwrap();
        read_msgs_until_eof(&mut s).await
    });

    let h = tokio::spawn(app::camera::run(
        Camera {
            camera: "both".into(),
            url: format!("rtsp://{}", cam_addr),
            username: "u".into(),
            password: "p".into(),
        },
        sink_addr,
    ));

    let msgs = tokio::time::timeout(Duration::from_secs(15), sink_task)
        .await
        .expect("timeout")
        .unwrap();
    h.abort();
    tokio::time::timeout(Duration::from_secs(5), cam_task)
        .await
        .expect("camera task hung")
        .unwrap();

    let kinds: Vec<u8> = msgs.iter().map(|(t, _)| *t).collect();
    assert_eq!(kinds, vec![b'H', b'C', b'F'], "msgs: {:?}", kinds);
}

// ---------------------------------------------------------------------------
// GET_PARAMETER keepalive with the session id, within timeout/3 after PLAY.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keepalive_within_third_of_timeout() {
    let cam_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cam_addr = cam_l.local_addr().unwrap();
    let sink_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink_addr = sink_l.local_addr().unwrap().to_string();

    let sps = test_sps();
    let pps = vec![0x68u8, 0x01];
    let sdp = sdp_for(&sps, &pps);
    let sdp_c = sdp.clone();

    let cam_task = tokio::spawn(async move {
        // SETUP answers timeout=3; expect a GET_PARAMETER well before 3 s.
        let (mut s, mut fr) = {
            let (mut s, _) = cam_l.accept().await.unwrap();
            let mut fr = Framer::new();
            let m = expect_msg(&mut fr, &mut s).await;
            assert!(m.first.starts_with("DESCRIBE"));
            let resp = format!(
                "RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n",
                sdp_c.len()
            );
            s.write_all(resp.as_bytes()).await.unwrap();
            s.write_all(sdp_c.as_bytes()).await.unwrap();
            let m = expect_msg(&mut fr, &mut s).await;
            assert!(m.first.starts_with("SETUP"));
            s.write_all(
                b"RTSP/1.0 200 OK\r\nCSeq: 2\r\n\
                  Transport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\
                  Session: 7;timeout=3\r\n\r\n",
            )
            .await
            .unwrap();
            let m = expect_msg(&mut fr, &mut s).await;
            assert!(m.first.starts_with("PLAY"));
            s.write_all(b"RTSP/1.0 200 OK\r\nCSeq: 3\r\nSession: 7\r\n\r\n")
                .await
                .unwrap();
            (s, fr)
        };
        let ntp: u64 = 3443556690u64 << 32;
        let ts0 = 900_000_000u32;
        send_il(&mut s, 1, &sender_report(0x2, ntp, ts0)).await;
        send_il(&mut s, 0, &rtp(96, 0, ts0, 0x2, true, &[0x65u8, 1, 2, 3])).await;

        let mut ka = false;
        if let Ok(Ok(Event::Msg(m))) =
            tokio::time::timeout(Duration::from_millis(3400), rtsp::read_event(&mut fr, &mut s)).await
        {
            if m.first.starts_with("GET_PARAMETER") {
                let sess = m.header("session").unwrap_or("");
                assert!(sess.starts_with('7'), "session: {:?}", sess);
                let cseq = m.cseq().unwrap_or(0);
                s.write_all(format!("RTSP/1.0 200 OK\r\nCSeq: {}\r\n\r\n", cseq).as_bytes())
                    .await
                    .unwrap();
                ka = true;
            }
        }
        assert!(ka, "no GET_PARAMETER keepalive arrived in time");
        drop(s);
    });
    let sink_task = tokio::spawn(async move {
        let (mut s, _) = sink_l.accept().await.unwrap();
        read_msgs_until_eof(&mut s).await
    });

    let h = tokio::spawn(app::camera::run(
        Camera {
            camera: "ka".into(),
            url: format!("rtsp://{}", cam_addr),
            username: String::new(),
            password: String::new(),
        },
        sink_addr,
    ));

    let msgs = tokio::time::timeout(Duration::from_secs(15), sink_task)
        .await
        .expect("timeout")
        .unwrap();
    h.abort();
    tokio::time::timeout(Duration::from_secs(5), cam_task)
        .await
        .expect("camera task hung")
        .unwrap();

    let kinds: Vec<u8> = msgs.iter().map(|(t, _)| *t).collect();
    assert_eq!(kinds, vec![b'H', b'C', b'F'], "msgs: {:?}", kinds);
}

// ---------------------------------------------------------------------------
// A new frame size in-band: close the first recorder connection and open a
// second one with a new H and C.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn size_change_switches_recorder_connection() {
    let cam_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cam_addr = cam_l.local_addr().unwrap();
    let sink_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink_addr = sink_l.local_addr().unwrap().to_string();

    let sps = test_sps(); // 320x240
    let sps2 = sps_mb(7, 5); // 128x96
    let sps2_c = sps2.clone();
    let pps = vec![0x68u8, 0x01];
    let sdp = sdp_for(&sps, &pps);
    let sdp_c = sdp.clone();

    let cam_task = tokio::spawn(async move {
        let sps2 = sps2_c;
        let (mut s, _fr) = plain_camera_handshake(&cam_l, &sdp_c).await;
        let ntp: u64 = 3443556690u64 << 32;
        let ts0 = 1_000_000_000u32;
        send_il(&mut s, 1, &sender_report(0x3, ntp, ts0)).await;
        let stap = |nals: &[&Vec<u8>]| {
            let mut pl = vec![0x60u8 | 24];
            for n in nals {
                pl.extend_from_slice(&(n.len() as u16).to_be_bytes());
                pl.extend_from_slice(n);
            }
            pl
        };
        // frame 0: key with in-band config (same as SDP)
        let f0 = stap(&[&sps, &pps, &vec![0x65u8, 1]]);
        send_il(&mut s, 0, &rtp(96, 0, ts0, 0x3, true, &f0)).await;
        // frame 1: P
        send_il(&mut s, 0, &rtp(96, 1, ts0 + 3600, 0x3, true, &[0x41u8, 1])).await;
        // frame 2: key with a NEW SPS (different size)
        let f2 = stap(&[&sps2, &pps, &vec![0x65u8, 2]]);
        send_il(&mut s, 0, &rtp(96, 2, ts0 + 7200, 0x3, true, &f2)).await;
        // frame 3: P
        send_il(&mut s, 0, &rtp(96, 3, ts0 + 10800, 0x3, true, &[0x41u8, 3])).await;
        tokio::time::sleep(Duration::from_millis(600)).await;
        drop(s);
    });
    let sink_task = tokio::spawn(async move {
        let (mut s1, _) = sink_l.accept().await.unwrap();
        let m1 = read_msgs_until_eof(&mut s1).await;
        let (mut s2, _) = sink_l.accept().await.unwrap();
        let m2 = read_msgs_until_eof(&mut s2).await;
        (m1, m2)
    });

    let h = tokio::spawn(app::camera::run(
        Camera {
            camera: "sz".into(),
            url: format!("rtsp://{}", cam_addr),
            username: String::new(),
            password: String::new(),
        },
        sink_addr,
    ));

    let (m1, m2) = tokio::time::timeout(Duration::from_secs(15), sink_task)
        .await
        .expect("timeout")
        .unwrap();
    h.abort();
    tokio::time::timeout(Duration::from_secs(5), cam_task)
        .await
        .expect("camera task hung")
        .unwrap();

    let k1: Vec<u8> = m1.iter().map(|(t, _)| *t).collect();
    assert_eq!(k1, vec![b'H', b'C', b'F', b'F'], "conn1: {:?}", k1);
    assert_eq!(h_width(&m1[0].1), 320);
    let k2: Vec<u8> = m2.iter().map(|(t, _)| *t).collect();
    assert_eq!(k2, vec![b'H', b'C', b'F', b'F'], "conn2: {:?}", k2);
    assert_eq!(h_width(&m2[0].1), 128);
    // conn2's C must carry the new SPS, and its first frame is the keyframe
    // at pts 7200.
    let c = &m2[1].1;
    let sl = u16::from_be_bytes([c[0], c[1]]) as usize;
    assert_eq!(&c[2..2 + sl], &sps2[..]);
    let f = &m2[2].1;
    assert_eq!(f[0], 1);
    assert_eq!(u64::from_be_bytes(f[1..9].try_into().unwrap()), 7200);
}
