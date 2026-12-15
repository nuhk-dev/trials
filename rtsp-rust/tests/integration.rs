// End-to-end test: a fake RTSP camera (with Digest auth), a fake recorder,
// and the real session code in between.
use app::bits::{pps_minimal, sps_baseline};
use app::cfg::Camera;
use app::session;
use base64::Engine as _;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

type Res = mpsc::UnboundedSender<Result<(), String>>;

fn md5hex(s: &str) -> String {
    format!("{:x}", md5::compute(s.as_bytes()))
}

async fn read_head(sock: &mut tokio::net::TcpStream) -> Vec<String> {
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

fn header<'a>(lines: &'a [String], name: &str) -> Option<&'a str> {
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            if k.eq_ignore_ascii_case(name) {
                return Some(v.trim());
            }
        }
    }
    None
}

fn cseq_of(lines: &[String]) -> String {
    header(lines, "CSeq").unwrap_or("0").to_string()
}

struct Srv {
    port: u16,
    sps: Vec<u8>,
    pps: Vec<u8>,
}

fn sdp_body(s: &Srv) -> String {
    let sps_b64 = base64::engine::general_purpose::STANDARD.encode(&s.sps);
    let pps_b64 = base64::engine::general_purpose::STANDARD.encode(&s.pps);
    format!(
        "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=cam\r\nt=0 0\r\na=control:*\r\n\
         m=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n\
         a=fmtp:96 packetization-mode=1;sprop-parameter-sets={},{}\r\n\
         a=control:trackID=1\r\n",
        sps_b64, pps_b64
    )
}

fn interleaved(ch: u8, pkt: &[u8]) -> Vec<u8> {
    let mut v = vec![b'$', ch];
    v.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
    v.extend_from_slice(pkt);
    v
}

fn rtp_packet(seq: u16, ts: u32, marker: bool, payload: &[u8]) -> Vec<u8> {
    let mut b = vec![0x80, 96 | if marker { 0x80 } else { 0 }];
    b.extend_from_slice(&seq.to_be_bytes());
    b.extend_from_slice(&ts.to_be_bytes());
    b.extend_from_slice(&7u32.to_be_bytes());
    b.extend_from_slice(payload);
    b
}

fn sr_packet(ntp: u64, rtp_ts: u32) -> Vec<u8> {
    let mut b = vec![0x80, 200, 0, 6];
    b.extend_from_slice(&7u32.to_be_bytes());
    b.extend_from_slice(&ntp.to_be_bytes());
    b.extend_from_slice(&rtp_ts.to_be_bytes());
    b.extend_from_slice(&0u32.to_be_bytes());
    b.extend_from_slice(&0u32.to_be_bytes());
    b
}

fn param(auth: &str, key: &str) -> String {
    let pat = format!("{}=", key);
    let i = auth.find(&pat).expect("auth param present");
    let mut st = &auth[i + pat.len()..];
    if st.starts_with('"') {
        st = &st[1..];
        st[..st.find('"').unwrap()].to_string()
    } else {
        let end = st
            .find(|c| c == ',' || c == '"')
            .unwrap_or(st.len());
        st[..end].to_string()
    }
}

async fn fake_camera(l: TcpListener, s: Arc<Srv>, res: Res) {
    let (mut sock, _) = l.accept().await.unwrap();
    let mut described = 0;
    let mut authorized = false;
    macro_rules! fail {
        ($($a:tt)*) => {{ res.send(Err(format!($($a)*))); return; }}
    }
    loop {
        let lines = read_head(&mut sock).await;
        if lines.is_empty() {
            return;
        }
        let mut it = lines[0].split_whitespace();
        let method = it.next().unwrap_or("").to_string();
        let uri = it.next().unwrap_or("").to_string();
        let cseq = cseq_of(&lines);
        let reply = |code: u16, extra: &[String]| -> Vec<u8> {
            let mut s = format!("RTSP/1.0 {} X\r\nCSeq: {}\r\n", code, cseq);
            for h in extra {
                s.push_str(h);
                s.push_str("\r\n");
            }
            s.push_str("\r\n");
            s.into_bytes()
        };
        match method.as_str() {
            "DESCRIBE" => {
                described += 1;
                let auth = header(&lines, "Authorization").unwrap_or("").to_string();
                if described == 1 {
                    if !auth.is_empty() {
                        fail!("first DESCRIBE must not carry credentials");
                    }
                    let ch = "WWW-Authenticate: Digest realm=\"cam\",nonce=\"nn1\",qop=\"auth\",algorithm=MD5, Basic realm=\"cam\"";
                    sock.write_all(&reply(401, &[ch.to_string()])).await.unwrap();
                } else {
                    if auth.is_empty() {
                        fail!("second DESCRIBE must carry credentials");
                    }
                    if param(&auth, "username") != "u"
                        || param(&auth, "realm") != "cam"
                        || param(&auth, "nonce") != "nn1"
                        || param(&auth, "uri") != uri
                        || param(&auth, "qop") != "auth"
                    {
                        fail!("bad digest header: {}", auth);
                    }
                    let nc = param(&auth, "nc");
                    let cnonce = param(&auth, "cnonce");
                    let ha1 = md5hex("u:cam:p");
                    let ha2 = md5hex(&format!("DESCRIBE:{}", uri));
                    let want = md5hex(&format!("{}:{}:{}:{}:auth:{}", ha1, "nn1", nc, cnonce, ha2));
                    if param(&auth, "response") != want {
                        fail!("digest response mismatch: {}", auth);
                    }
                    authorized = true;
                    let body = sdp_body(&s);
                    sock.write_all(
                        &reply(
                            200,
                            &[
                                "Content-Type: application/sdp".to_string(),
                                format!("Content-Length: {}", body.len()),
                            ],
                        ),
                    )
                    .await
                    .unwrap();
                    sock.write_all(body.as_bytes()).await.unwrap();
                }
            }
            "SETUP" => {
                if !authorized {
                    fail!("SETUP before authorized");
                }
                if header(&lines, "Authorization").is_none() {
                    fail!("credentials must be sent on every later request");
                }
                // RFC 3986: control "trackID=1" against base ".../live"
                // replaces the last path segment
                if uri != format!("rtsp://127.0.0.1:{}/trackID=1", s.port) {
                    fail!("SETUP uri {}", uri);
                }
                if !header(&lines, "Transport")
                    .unwrap_or("")
                    .contains("interleaved=0-1")
                {
                    fail!("SETUP transport");
                }
                sock.write_all(
                    &reply(
                        200,
                        &[
                            "Transport: RTP/AVP/TCP;unicast;interleaved=3-4".to_string(),
                            "Session: 42;timeout=60".to_string(),
                        ],
                    ),
                )
                .await
                .unwrap();
            }
            "PLAY" => {
                if uri != format!("rtsp://127.0.0.1:{}/live", s.port) {
                    fail!("PLAY uri {}", uri);
                }
                if !header(&lines, "Session").unwrap_or("").starts_with("42") {
                    fail!("PLAY session");
                }
                sock.write_all(&reply(200, &["Session: 42".to_string()]))
                    .await
                    .unwrap();
                // first SR, then a keyframe (SPS+PPS+IDR in a STAP-A, plus a
                // single NAL with the marker), then a delta frame
                let ntp = ((1700000000u64 + 2_208_988_800) << 32) | (1u64 << 31);
                sock.write_all(&interleaved(4, &sr_packet(ntp, 1000))).await.unwrap();
                let mut stap = vec![0x60u8 | 24];
                stap.extend_from_slice(&(s.sps.len() as u16).to_be_bytes());
                stap.extend_from_slice(&s.sps);
                stap.extend_from_slice(&(s.pps.len() as u16).to_be_bytes());
                stap.extend_from_slice(&s.pps);
                stap.extend_from_slice(&3u16.to_be_bytes());
                stap.extend_from_slice(&[0x65, 0xAA, 0xBB]);
                sock.write_all(&interleaved(3, &rtp_packet(0, 1000, false, &stap)))
                    .await
                    .unwrap();
                sock.write_all(&interleaved(3, &rtp_packet(1, 1000, true, &[0x41, 1, 2])))
                    .await
                    .unwrap();
                sock.write_all(&interleaved(3, &rtp_packet(2, 4600, true, &[0x41, 3, 4])))
                    .await
                    .unwrap();
                // a request from the camera: the client must answer with 501
                let rq = format!(
                    "GET_PARAMETER rtsp://127.0.0.1:{}/live RTSP/1.0\r\nCSeq: 9\r\n\r\n",
                    s.port
                );
                sock.write_all(rq.as_bytes()).await.unwrap();
                let lines = read_head(&mut sock).await;
                if !lines[0].starts_with("RTSP/1.0 501") {
                    fail!("no 501 to camera request, got {:?}", lines[0]);
                }
                if cseq_of(&lines) != "9" {
                    fail!("501 cseq {}", cseq_of(&lines));
                }
                let _ = res.send(Ok(()));
                // keep the connection open until the test process ends
                loop {
                    let mut b = [0u8; 1024];
                    if sock.read(&mut b).await.unwrap_or(0) == 0 {
                        return;
                    }
                }
            }
            _ => {
                sock.write_all(&reply(200, &[])).await.unwrap();
            }
        }
    }
}

async fn fake_sink(l: TcpListener, tx: mpsc::UnboundedSender<(u8, Vec<u8>)>) {
    let (mut sock, _) = l.accept().await.unwrap();
    loop {
        let mut t = [0u8; 1];
        if sock.read_exact(&mut t).await.is_err() {
            return;
        }
        let mut l4 = [0u8; 4];
        if sock.read_exact(&mut l4).await.is_err() {
            return;
        }
        let n = u32::from_be_bytes(l4) as usize;
        let mut body = vec![0u8; n];
        if sock.read_exact(&mut body).await.is_err() {
            return;
        }
        if tx.send((t[0], body)).is_err() {
            return;
        }
    }
}

#[tokio::test]
async fn full_session() {
    let sps = sps_baseline(11, 9, (1, 1, 0, 0)); // 172x144
    let pps = pps_minimal();
    let cam_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cam_port = cam_l.local_addr().unwrap().port();
    let sink_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink_port = sink_l.local_addr().unwrap().port();
    let srv = Arc::new(Srv {
        port: cam_port,
        sps: sps.clone(),
        pps: pps.clone(),
    });
    let (rtx, mut rrx) = mpsc::unbounded_channel::<Result<(), String>>();
    tokio::spawn(fake_camera(cam_l, srv, rtx));
    let (mtx, mut mrx) = mpsc::unbounded_channel();
    tokio::spawn(fake_sink(sink_l, mtx));
    let cam = Camera {
        camera: "c1".into(),
        url: format!("rtsp://127.0.0.1:{}/live", cam_port),
        username: "u".into(),
        password: "p".into(),
    };
    tokio::spawn(session::run_camera(cam, ("127.0.0.1".into(), sink_port)));

    // collect messages: H, C, F, F. The camera stream ends after them and
    // the 5 s watchdog then closes the session, so the window must stay
    // inside session 1: the reconnect policy is covered by resilience.rs.
    let mut msgs: Vec<(u8, Vec<u8>)> = Vec::new();
    let deadline = tokio::time::sleep(std::time::Duration::from_secs(4));
    tokio::pin!(deadline);
    while msgs.len() < 4 {
        tokio::select! {
            m = mrx.recv() => msgs.push(m.unwrap_or_else(|| panic!("sink closed after {:?}", msgs))),
            _ = &mut deadline => panic!("timed out, got {:?}", msgs),
        }
    }
    // camera-side checks (auth digest, urls, 501)
    let cam_ok = tokio::time::timeout(std::time::Duration::from_secs(10), rrx.recv())
        .await
        .expect("camera checks timed out")
        .expect("camera channel")
        .expect("camera-side check");
    let _ = cam_ok;

    assert_eq!(msgs[0].0, b'H');
    let j: serde_json::Value = serde_json::from_slice(&msgs[0].1).unwrap();
    assert_eq!(j["camera"], "c1");
    assert_eq!(j["epoch"], 1700000000500i64);
    assert_eq!(j["width"], 172);
    assert_eq!(j["height"], 144);
    assert_eq!(msgs[1].0, b'C');
    {
        let b = &msgs[1].1;
        let lsps = u16::from_be_bytes([b[0], b[1]]) as usize;
        assert_eq!(&b[2..2 + lsps], &sps[..]);
        let lpps = u16::from_be_bytes([b[2 + lsps], b[3 + lsps]]) as usize;
        assert_eq!(&b[4 + lsps..4 + lsps + lpps], &pps[..]);
    }
    assert_eq!(msgs[2].0, b'F');
    assert_eq!(msgs[2].1[0], 1, "first frame is a keyframe");
    assert_eq!(&msgs[2].1[1..9], &0u64.to_be_bytes()[..]);
    {
        let b = &msgs[2].1;
        let n1 = u32::from_be_bytes([b[9], b[10], b[11], b[12]]) as usize;
        assert_eq!(n1, 3); // [0x65,0xAA,0xBB] from inside the STAP-A
        assert_eq!(&b[13..13 + n1], &[0x65, 0xAA, 0xBB]);
        let n2 = u32::from_be_bytes([b[13 + n1], b[14 + n1], b[15 + n1], b[16 + n1]]) as usize;
        assert_eq!(n2, 3);
        assert_eq!(&b[17 + n1..17 + n1 + n2], &[0x41, 1, 2]);
        assert_eq!(b.len(), 17 + n1 + n2);
    }
    assert_eq!(msgs[3].0, b'F');
    assert_eq!(msgs[3].1[0], 0);
    assert_eq!(&msgs[3].1[1..9], &3600u64.to_be_bytes()[..]);
}
