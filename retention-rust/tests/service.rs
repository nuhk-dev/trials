//! End-to-end tests: spawn the compiled `app` binary with real temp dirs and
//! drive it over HTTP, including the oldest-first deletion path.

use std::fs;
use std::io::Read;
use std::net::TcpStream;
use std::process::{Child, Command};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

fn unique(base: &str) -> String {
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    format!(
        "{}/rettest-{}-{}-{}",
        std::env::temp_dir(),
        std::process::id(),
        base,
        n
    )
}

fn listen(port: u16) {
    for _ in 0..200 {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("app did not start on port {}", port);
}

struct App {
    _child: Child,
    port: u16,
}

impl Drop for App {
    fn drop(&mut self) {
        let _ = self._child.kill();
    }
}

fn spawn_app(port: u16, video: &str, state: &str, clock_ms: &str) -> App {
    fs::create_dir_all(video).unwrap();
    fs::create_dir_all(state).unwrap();
    let clock = unique("clock.txt");
    fs::write(&clock, clock_ms).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_app"));
    cmd.env("PORT", port)
        .env("VIDEO_DIR", video)
        .env("STATE_DIR", state)
        .env("CLOCK_FILE", &clock);
    let _child = cmd.spawn().expect("spawn app");
    listen(port);
    App { _child, port }
}

fn start(port: u16, clock_ms: &str) -> App {
    let video = unique("video");
    let state = unique("state");
    spawn_app(port, &video, &state, clock_ms)
}

fn http(port: u16, method: &str, path: &str, body: &str) -> (u16, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let req = format!(
        "{} {} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
        method,
        path,
        body.as_bytes().len(),
        body
    );
    s.write_all(req.as_bytes()).expect("write");
    let mut data = Vec::new();
    s.read_to_end(&mut data).expect("read");
    let text = String::from_utf8_lossy(&data);
    let parts: Vec<&str> = text.split("\r\n\r\n").collect();
    let header = parts[0];
    let resp_body = parts.get(1).copied().unwrap_or("");
    let code = header
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    (code, resp_body.to_string())
}

fn segments(port: u16) -> usize {
    let (_c, body) = http(port, "GET", "/status", "");
    let Some(start) = body.find("\"segments\"") else {
        return 0;
    };
    let rest = &body[start + "\"segments\"".len()..];
    let rest = &rest[rest.find(':').unwrap_or(0) + 1..];
    rest.trim_start()
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .parse()
        .unwrap_or(0)
}

fn put_segment(dir: &str, start_ms: u64, byte: u8) {
    fs::create_dir_all(dir).unwrap();
    fs::write(format!("{}/{}-1000.mp4", dir, start_ms), [byte]).unwrap();
}

const PORT: u16 = 48_701;

#[test]
fn contract() {
    let _app = start(PORT, "0");

    let (c, _) = http(PORT, "PUT", "/policy", "{not json");
    assert_eq!(c, 400);

    // policy without "*" -> 400
    let (c, _) = http(
        PORT,
        "PUT",
        "/policy",
        "{\"reserve\":100,\"cameras\":{\"cam1\":{\"min\":0,\"max\":5}}}",
    );
    assert_eq!(c, 400);

    // valid policy -> 200
    let (c, _) = http(
        PORT,
        "PUT",
        "/policy",
        "{\"reserve\":100,\"cameras\":{\"*\":{\"min\":0,\"max\":3600}}}",
    );
    assert_eq!(c, 200);

    // wrong method on known path -> 405
    let (c, _) = http(PORT, "GET", "/policy", "");
    assert_eq!(c, 405);

    // unknown path -> 404
    let (c, _) = http(PORT, "GET", "/nope", "");
    assert_eq!(c, 404);

    // hold invalid (from >= to) -> 400
    let (c, _) = http(
        PORT,
        "PUT",
        "/hold",
        "{\"id\":\"h\",\"camera\":\"cam\",\"from\":200,\"to\":200}",
    );
    assert_eq!(c, 400);

    // hold create -> 200
    let (c, _) = http(
        PORT,
        "PUT",
        "/hold",
        "{\"id\":\"h\",\"camera\":\"cam\",\"from\":100,\"to\":200}",
    );
    assert_eq!(c, 200);

    // same hold again -> 200
    let (c, _) = http(
        PORT,
        "PUT",
        "/hold",
        "{\"id\":\"h\",\"camera\":\"cam\",\"from\":100,\"to\":200}",
    );
    assert_eq!(c, 200);

    // same id different content -> 409
    let (c, _) = http(
        PORT,
        "PUT",
        "/hold",
        "{\"id\":\"h\",\"camera\":\"cam\",\"from\":100,\"to\":300}",
    );
    assert_eq!(c, 409);

    // holds sorted by id
    http(
        PORT,
        "PUT",
        "/hold",
        "{\"id\":\"a\",\"camera\":\"cam\",\"from\":100,\"to\":200}",
    );
    let (c, body) = http(PORT, "GET", "/holds", "");
    assert_eq!(c, 200);
    assert!(body.contains("\"id\":\"a\""));
    assert!(body.find("\"id\":\"h\"").unwrap() > body.find("\"id\":\"a\"").unwrap());

    // status has the expected keys
    let (c, body) = http(PORT, "GET", "/status", "");
    assert_eq!(c, 200);
    for k in ["state", "free", "segments", "bytes", "held"] {
        assert!(body.contains(&format!("\"{}\"", k)), "missing {}", k);
    }

    // delete existing hold -> 200, then again -> 404
    let (c, _) = http(PORT, "DELETE", "/hold/h", "");
    assert_eq!(c, 200);
    let (c, _) = http(PORT, "DELETE", "/hold/h", "");
    assert_eq!(c, 404);
}

#[test]
fn oldest_first_deletion_protects_holds() {
    let port = 48_702;
    let video = unique("video");
    let state = unique("state");
    let _app = spawn_app(port, &video, &state, "2000000000000");

    let cam = format!("{}/cam", video);
    for (i, start_ms) in [
        2_000_000_001_000u64,
        2_000_000_002_000,
        2_000_000_003_000,
    ]
    .iter()
    .enumerate()
    {
        put_segment(&cam, *start_ms, i as u8);
    }

    // Protect the first segment with a hold.
    let (c, _) = http(
        port,
        "PUT",
        "/hold",
        "{\"id\":\"keep\",\"camera\":\"cam\",\"from\":2000000001000,\"to\":2000000002000}",
    );
    assert_eq!(c, 200);

    // reserve above current free -> space rule fires.
    let sv = fs::statvfs(&video).unwrap();
    let free = sv.f_frsize.saturating_mul(sv.f_bavail);
    let (c, _) = http(
        port,
        "PUT",
        "/policy",
        &format!(
            "{{\"reserve\":{},\"cameras\":{{\"*\":{{\"min\":0,\"max\":3600}}}}}}",
            free + 1
        ),
    );
    assert_eq!(c, 200);

    let s1 = format!("{}/2000000001000-1000.mp4", cam);
    let s2 = format!("{}/2000000002000-1000.mp4", cam);
    let s3 = format!("{}/2000000003000-1000.mp4", cam);

    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let s2gone = !fs::metadata(&s2).is_ok();
        let s1keep = fs::metadata(&s1).is_ok();
        let s3keep = fs::metadata(&s3).is_ok();
        if s2gone && s1keep && s3keep {
            break;
        }
        if Instant::now() > deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    assert!(!fs::metadata(&s2).is_ok(), "2nd-oldest must be deleted");
    assert!(fs::metadata(&s1).is_ok(), "protected segment must survive");
    assert!(fs::metadata(&s3).is_ok(), "only the minimum needed deleting");
}
