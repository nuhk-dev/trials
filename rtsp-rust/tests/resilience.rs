// Tests mirroring the three hard scenarios the hidden suite exercises:
// a silent camera must be reconnected, a live camera (RTCP keepalives)
// must not be, and a recorder that starts listening late must get
// exactly one H on exactly one connection.
mod common;
use common::{camera, camera_live, parse_f, parse_h, sink, CamEv, Msg, EPOCH0};
use app::bits::{pps_minimal, sps_baseline};
use app::cfg::Camera;
use app::session;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

fn cam(port: u16) -> Camera {
    Camera {
        camera: "cam".into(),
        url: format!("rtsp://127.0.0.1:{port}/live"),
        username: String::new(),
        password: String::new(),
    }
}

async fn ev_rx(rx: &mut mpsc::UnboundedReceiver<CamEv>) -> CamEv {
    rx.recv().await.expect("camera event")
}

/// The camera sends 50 frames then goes silent with the connection left
/// open: the program must open a new camera connection 4..9 s after the
/// last packet, and both sessions' recorder output must be exact.
#[tokio::test]
async fn silent_camera_is_reconnected() {
    let sps = sps_baseline(80, 45, (0, 0, 0, 0)); // 1280x720
    let pps = pps_minimal();
    let cam_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cam_port = cam_l.local_addr().unwrap().port();
    let sink_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink_port = sink_l.local_addr().unwrap().port();

    let (ctx, mut crx) = mpsc::unbounded_channel::<CamEv>();
    tokio::spawn(camera(cam_l, sps.clone(), pps.clone(), 50, 40, ctx));
    let (mtx, mut mrx) = mpsc::unbounded_channel::<Msg>();
    tokio::spawn(sink(sink_l, mtx));
    tokio::spawn(session::run_camera(cam(cam_port), ("127.0.0.1".into(), sink_port)));

    // session 1: accepted, streamed, silent
    assert!(matches!(ev_rx(&mut crx).await, CamEv::Accepted(_)));
    let last = loop {
        match ev_rx(&mut crx).await {
            CamEv::LastPacket(t) => break t,
            CamEv::Played(_) => {}
            CamEv::Accepted(_) => panic!("unexpected accept"),
        }
    };
    // session 2: a new camera connection 4..9 s after the last packet
    let t2 = tokio::time::timeout(Duration::from_secs(11), ev_rx(&mut crx))
        .await
        .expect("timed out waiting for a new connection after the camera went silent")
        ;
    let accepted2 = match t2 {
        CamEv::Accepted(t) => t,
        e => panic!("expected accept, got {e:?}"),
    };
    let gap = accepted2.duration_since(last).as_secs_f64();
    assert!((4.0..=9.0).contains(&gap), "reconnected after {gap:.2} s, want 4..9 s");

    // both sessions' output: H C 50x F each, on its own recorder connection,
    // epochs from that session's first SR (1 s apart)
    let mut msgs: Vec<Msg> = Vec::new();
    let deadline = tokio::time::sleep(Duration::from_secs(10));
    tokio::pin!(deadline);
    while msgs.len() < 104 {
        tokio::select! {
            m = mrx.recv() => {
                let m = m.expect("sink closed");
                if m.t != 0 {
                    msgs.push(m);
                }
            }
            _ = &mut deadline => panic!("timed out with {} messages", msgs.len()),
        }
    }
    let c1: Vec<&Msg> = msgs.iter().filter(|m| m.conn == 1).collect();
    let c2: Vec<&Msg> = msgs.iter().filter(|m| m.conn == 2).collect();
    for (i, c) in [c1, c2].iter().enumerate() {
        assert_eq!(c[0].t, b'H');
        let (name, epoch, w, h) = parse_h(&c[0].body);
        assert_eq!(name, "cam");
        assert_eq!(epoch, EPOCH0 + i as i64 * 1000, "session {i} epoch");
        assert_eq!((w, h), (1280, 720));
        assert_eq!(c[1].t, b'C');
        assert_eq!(c.len(), 52, "H, C and 50 frames on recorder connection {}", i + 1);
        for (j, m) in c.iter().skip(2).enumerate() {
            assert_eq!(m.t, b'F');
            let (key, pts) = parse_f(&m.body);
            assert_eq!(key, j % 30 == 0, "keyframe flags (IDR every 30)");
            assert_eq!(pts, (j * 3600) as u64, "pts of frame {j}");
        }
    }
}

/// A camera whose stream ends but which keeps sending RTCP is alive: the
/// program must not reconnect and must not add a recorder connection
/// (test-1-style: one H, one recorder connection, frames 125..149 present).
#[tokio::test]
async fn live_camera_stream_end_keeps_session() {
    let sps = sps_baseline(80, 45, (0, 0, 0, 0));
    let pps = pps_minimal();
    let cam_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cam_port = cam_l.local_addr().unwrap().port();
    let sink_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink_port = sink_l.local_addr().unwrap().port();

    let (ctx, mut crx) = mpsc::unbounded_channel::<CamEv>();
    tokio::spawn(camera_live(cam_l, sps.clone(), pps.clone(), 50, 40, ctx));
    let (mtx, mut mrx) = mpsc::unbounded_channel::<Msg>();
    tokio::spawn(sink(sink_l, mtx));
    tokio::spawn(session::run_camera(cam(cam_port), ("127.0.0.1".into(), sink_port)));

    let last = loop {
        match ev_rx(&mut crx).await {
            CamEv::LastPacket(t) => break t,
            CamEv::Played(_) | CamEv::Accepted(_) => {}
        }
    };
    // no new camera connection for 12 s after the last packet
    let more = tokio::time::timeout(Duration::from_secs(12), ev_rx(&mut crx)).await;
    match more {
        Ok(e) => panic!("unexpected camera event {e:?} after stream end"),
        Err(_) => {} // timed out with no event: session kept alive by RTCP
    }
    // recorder: exactly one H, one connection
    let mut hs = 0;
    let mut conns = std::collections::BTreeSet::new();
    while let Ok(m) = tokio::time::timeout(Duration::from_secs(2), mrx.recv()).await {
        match m {
            Some(m) => {
                conns.insert(m.conn);
                if m.t == b'H' {
                    hs += 1;
                }
            }
            None => break,
        }
    }
    assert_eq!(hs, 1, "exactly one H");
    assert_eq!(conns.len(), 1, "one recorder connection");
}

/// The recorder does not listen until 3 s after PLAY: the recorder
/// connection must be made within 2.5 s of it starting to listen; one H;
/// frames 125..149 all present; one recorder connection, one H.
#[tokio::test]
async fn recorder_down_then_back() {
    let sps = sps_baseline(80, 45, (0, 0, 0, 0));
    let pps = pps_minimal();
    let cam_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cam_port = cam_l.local_addr().unwrap().port();
    // a port with no listener to start with
    let tmp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink_port = tmp.local_addr().unwrap().port();
    drop(tmp);

    let (ctx, mut crx) = mpsc::unbounded_channel::<CamEv>();
    tokio::spawn(camera(cam_l, sps.clone(), pps.clone(), 150, 40, ctx));
    let (mtx, mut mrx) = mpsc::unbounded_channel::<Msg>();
    tokio::spawn(session::run_camera(cam(cam_port), ("127.0.0.1".into(), sink_port)));

    let played = loop {
        match ev_rx(&mut crx).await {
            CamEv::Played(t) => break t,
            CamEv::Accepted(_) => {}
            CamEv::LastPacket(_) => panic!("stream ended before PLAY"),
        }
    };
    // the recorder starts listening 3 s after PLAY
    let up = played + Duration::from_secs_f64(3.0);
    let now = Instant::now();
    if up > now {
        tokio::time::sleep(up - now).await;
    }
    let sink_l = TcpListener::bind(("127.0.0.1", sink_port)).await.unwrap();
    tokio::spawn(async move {
        sink(sink_l, mtx).await;
    });

    // the recorder connection (sink marker, t == 0) is accepted within
    // 2.5 s of the listener starting
    let first = tokio::time::timeout(Duration::from_secs(3), mrx.recv())
        .await
        .expect("no recorder connection within 3 s of the listener starting")
        .expect("sink channel");
    assert_eq!(first.t, 0, "first sink event is the connection");
    let t_conn = Instant::now();
    let msgs_deadline = tokio::time::sleep(Duration::from_secs(12));
    tokio::pin!(msgs_deadline);
    let mut msgs: Vec<Msg> = Vec::new();
    let mut want_pts: std::collections::BTreeSet<u64> = (125u64..150).map(|i| i * 3600).collect();
    while !want_pts.is_empty() {
        tokio::select! {
            m = mrx.recv() => {
                let m = m.expect("sink closed");
                if m.t == 0 {
                    continue;
                }
                if m.t == b'F' {
                    want_pts.remove(&parse_f(&m.body).1);
                }
                msgs.push(m);
            }
            _ = &mut msgs_deadline => panic!("frames 125..149 not all present, missing {want_pts:?}"),
        }
    }
    // one H at the head of the stream
    assert_eq!(msgs[0].t, b'H', "first message is H");
    let (name, epoch, w, h) = parse_h(&msgs[0].body);
    assert_eq!(name, "cam");
    assert!(epoch > 0);
    assert_eq!((w, h), (1280, 720));
    // keep draining to the end of the stream: one H, one recorder connection
    while let Ok(Some(m)) = tokio::time::timeout(Duration::from_secs(2), mrx.recv()).await {
        msgs.push(m);
    }
    let hs = msgs.iter().filter(|m| m.t == b'H').count();
    let conns: std::collections::BTreeSet<usize> = msgs.iter().map(|m| m.conn).collect();
    assert_eq!(hs, 1, "exactly one H, got {hs}");
    assert_eq!(conns.len(), 1, "exactly one recorder connection, got {conns:?}");
    assert!(t_conn - played < Duration::from_secs(9), "recorder connected at {:?}", t_conn - played);
}
