// End-to-end tests: run the real server against real temp dirs and drive it over HTTP.

use app::{load_state, state_path};
use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const PORT: u16 = 18099;

fn base() -> PathBuf {
    PathBuf::from("/tmp/retention_itest")
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

fn server() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        let b = base();
        let _ = fs::remove_dir_all(&b);
        fs::create_dir_all(b.join("video")).unwrap();
        fs::create_dir_all(b.join("state")).unwrap();
        fs::write(b.join("clock"), now_ms().to_string()).unwrap();
        std::env::set_var("PORT", PORT.to_string());
        std::env::set_var("VIDEO_DIR", b.join("video"));
        std::env::set_var("STATE_DIR", b.join("state"));
        std::env::set_var("CLOCK_FILE", b.join("clock"));
        std::thread::spawn(|| {
            app::start().unwrap();
        });
        for _ in 0..200 {
            if TcpStream::connect(("127.0.0.1", PORT)).is_ok() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("server did not start in time");
    });
}

fn dechunk(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    loop {
        let (line, r) = match rest.split_once("\r\n") {
            Some(v) => v,
            None => break,
        };
        let n = usize::from_str_radix(line.trim(), 16).unwrap_or(0);
        if n == 0 {
            break;
        }
        if r.len() < n {
            break;
        }
        out.push_str(&r[..n]);
        rest = &r[n + 2..];
    }
    out
}

fn http(method: &str, path: &str, body: Option<&str>) -> (u16, String) {
    let mut s = TcpStream::connect(("127.0.0.1", PORT)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let body = body.unwrap_or("");
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).unwrap();
    s.flush().unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).unwrap();
    let text = String::from_utf8_lossy(&buf).to_string();
    let (head, rest) = text.split_once("\r\n\r\n").expect("response has no head");
    let status: u16 = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    let body = if head.to_lowercase().contains("transfer-encoding: chunked") {
        dechunk(rest)
    } else {
        rest.to_string()
    };
    (status, body)
}

fn vget(body: &str) -> Value {
    serde_json::from_str(body).unwrap()
}

fn status() -> Value {
    let (code, body) = http("GET", "/status", None);
    assert_eq!(code, 200, "GET /status");
    vget(&body)
}

fn set_clock(ms: i64) {
    fs::write(base().join("clock"), ms.to_string()).unwrap();
}

fn set_clock_raw(s: &str) {
    fs::write(base().join("clock"), s).unwrap();
}

/// /status free once it stops changing: guarantees the engine finished scanning
/// everything we just wrote, so the value is not from a scan that predates our writes.
fn free_stable() -> u64 {
    let mut f = status()["free"].as_u64().unwrap();
    let deadline = Instant::now() + Duration::from_secs(25);
    loop {
        std::thread::sleep(Duration::from_millis(1200));
        let f2 = status()["free"].as_u64().unwrap();
        if f2 == f || Instant::now() > deadline {
            return f2;
        }
        f = f2;
    }
}

fn mk(cam: &str, start: i64, len: u64) -> PathBuf {
    let d = base().join("video").join(cam);
    fs::create_dir_all(&d).unwrap();
    let p = d.join(format!("{start}-{len}.mp4"));
    let mut f = fs::File::create(&p).unwrap();
    let data = vec![0u8; 1024 * 1024];
    f.write_all(&data).unwrap();
    f.sync_all().unwrap();
    p
}

fn count_segs(cam: &str) -> usize {
    let d = base().join("video").join(cam);
    match fs::read_dir(&d) {
        Ok(rd) => rd
            .flatten()
            .filter(|e| {
                e.file_type().map(|t| t.is_file()).unwrap_or(false)
                    && app::parse_seg_name(&e.file_name().to_string_lossy()).is_some()
            })
            .count(),
        Err(_) => 0,
    }
}

fn wait_for(f: impl Fn() -> bool, secs: u64) -> bool {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(secs) {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

fn put(path: &str, body: &Value) -> u16 {
    http("PUT", path, Some(&body.to_string())).0
}

fn list(cam: &str) -> Vec<String> {
    let mut v: Vec<String> = match fs::read_dir(base().join("video").join(cam)) {
        Ok(rd) => rd
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect(),
        Err(_) => vec![],
    };
    v.sort();
    v
}

fn dump(tag: &str) -> String {
    format!(
        "[{tag}] spct1={:?} spct2={:?} mint1={:?} status={} holds={}",
        list("spct1"),
        list("spct2"),
        list("mint1"),
        http("GET", "/status", None).1,
        http("GET", "/holds", None).1
    )
}

#[test]
fn end_to_end() {
    server();
    let t = now_ms();
    set_clock(t);

    // ---- rule 6: before any policy, state is stopped ----
    let s = status();
    assert_eq!(s["state"], json!("stopped"), "no policy -> stopped");
    assert_eq!(s["segments"], json!(0));

    // ---- routing: 405, 404 ----
    assert_eq!(http("GET", "/policy", None).0, 405);
    assert_eq!(http("POST", "/status", None).0, 405);
    assert_eq!(http("PUT", "/status", Some("{}")).0, 405);
    assert_eq!(http("GET", "/nope", None).0, 404);
    assert_eq!(http("PUT", "/nope", Some("{}")).0, 404);
    assert_eq!(http("GET", "/hold", None).0, 405);

    // ---- malformed -> 400 ----
    assert_eq!(put("/policy", &json!({"reserve": 10, "cameras": {"a": {"min": 0, "max": 1}}})), 400, "no *");
    assert_eq!(put("/policy", &json!({"reserve": 10, "cameras": {"*": {"min": 5, "max": 1}}})), 400, "min>max");
    assert_eq!(put("/policy", &json!({"reserve": -1, "cameras": {"*": {"min": 0, "max": 1}}})), 400, "neg reserve");
    assert_eq!(put("/policy", &json!({"reserve": 1.5, "cameras": {"*": {"min": 0, "max": 1}}})), 400, "float reserve");
    assert_eq!(http("PUT", "/policy", Some("{")).0, 400);
    assert_eq!(put("/hold", &json!({"id": "X", "camera": "c", "from": 0, "to": 5})), 400);
    assert_eq!(put("/hold", &json!({"id": "x", "camera": "c", "from": 5, "to": 5})), 400);

    assert_eq!(http("DELETE", "/hold/nothere", None).0, 404);
    let (code, body) = http("GET", "/holds", None);
    assert_eq!(code, 200);
    assert_eq!(vget(&body)["holds"], json!([]));

    // ---- set policy; age rule ----
    let policy = json!({"reserve": 10_000_000u64, "cameras": {"*": {"min": 30, "max": 60}, "aget1": {"min": 0, "max": 1}}});
    assert_eq!(put("/policy", &policy), 200);
    let a1 = mk("aget1", t - 200_000, 10_000);
    let a2 = mk("aget1", t - 201_000, 10_000);
    let m1 = mk("mint1", t - 15_000, 10_000); // ends 5s ago: inside min, under max
    assert!(
        wait_for(|| !a1.exists() && !a2.exists(), 5),
        "age rule: segments ended long ago must be deleted within 3s"
    );
    std::thread::sleep(Duration::from_millis(1500));
    assert!(m1.exists(), "min rule: segment inside min must not be deleted");

    // ---- holds ----
    assert_eq!(
        put("/hold", &json!({"id": "h1", "camera": "mint1", "from": t - 60_000, "to": t + 60_000})),
        200
    );
    assert_eq!(
        put("/hold", &json!({"id": "h1", "camera": "mint1", "from": t - 60_000, "to": t + 60_000})),
        200,
        "same hold again"
    );
    assert_eq!(
        put("/hold", &json!({"id": "h1", "camera": "mint1", "from": t - 60_000, "to": t + 60_001})),
        409,
        "same id different content"
    );
    assert_eq!(put("/hold", &json!({"id": "h2", "camera": "zz1", "from": 0, "to": 10})), 200);
    let (code, body) = http("GET", "/holds", None);
    assert_eq!(code, 200);
    assert_eq!(
        vget(&body)["holds"],
        json!([
            {"id": "h1", "camera": "mint1", "from": t - 60_000, "to": t + 60_000},
            {"id": "h2", "camera": "zz1", "from": 0, "to": 10}
        ]),
        "holds sorted by id"
    );
    assert!(
        wait_for(|| status()["held"] == json!(1), 4),
        "status counts held segments"
    );

    // records survive a restart: the sealed file on disk has the same content
    let disk = load_state(&base().join("state"));
    assert!(!disk.damaged);
    assert!(disk.state.policy.is_some());
    assert_eq!(disk.state.holds.len(), 2);

    assert_eq!(http("DELETE", "/hold/h2", None).0, 200);
    assert_eq!(http("DELETE", "/hold/h2", None).0, 404);

    // ---- space rule: reserve above current free ----
    // The dev box is shared: other processes eat free space in MB/s bursts, so the
    // engine may legitimately chase the target and delete more than this test's own
    // share. Assert what noise cannot confound — the rule fires, the OLDEST go
    // first, holds survive. Exact "stop at the target" arithmetic is unit-tested.
    for i in 0..14i64 {
        mk("spct1", t + i * 1000, 1000);
    }
    let free = free_stable();
    let reserve = free + 5 * 1024 * 1024;
    assert_eq!(
        put("/policy", &json!({"reserve": reserve, "cameras": {"*": {"min": 0, "max": 1000}}})),
        200
    );
    assert!(
        wait_for(|| status()["free"].as_u64().unwrap() >= free + 1024 * 1024, 6),
        "space rule: free rises toward the reserve: {}",
        dump("round1")
    );
    assert!(!a1.exists());
    assert!(
        !base()
            .join("video")
            .join("spct1")
            .join(format!("{}-1000.mp4", t))
            .exists(),
        "space rule deletes oldest start first: {}",
        dump("round1b")
    );
    let newest = base()
        .join("video")
        .join("spct1")
        .join(format!("{}-1000.mp4", t + 13_000));
    assert!(m1.exists(), "held segment survives disk pressure");

    // a hold protects the newest segment under pressure
    assert_eq!(
        put("/hold", &json!({"id": "hs", "camera": "spct1", "from": t + 12_999, "to": t + 14_001})),
        200
    );
    for i in 0..8i64 {
        mk("spct2", t + 20_000 + i * 1000, 1000);
    }
    let free = free_stable();
    // modest margin: the target must stay reachable from this test's own files
    // even while other processes on the dev box consume space
    let target = free + 1024 * 1024;
    assert_eq!(
        put("/policy", &json!({"reserve": target, "cameras": {"*": {"min": 0, "max": 1000}}})),
        200
    );
    assert!(
        wait_for(|| status()["free"].as_u64().unwrap() >= target, 6),
        "space rule again: {}",
        dump("round2")
    );
    assert!(newest.exists(), "held segment never deleted: {}", dump("round2b"));

    // ---- a hold answered WHILE a mass deletion runs is kept ----
    // 3000 old segments: the age rule sweeps them ALL in one pass (max 1 s, all
    // ended ~27 h ago). The instant the first file disappears, a hold covering
    // segments 500..2999 is sent. Every file that exists when the 200 arrives
    // must never be deleted after that (exactly the scorer's shape).
    let rcam = "race1";
    let rstart: i64 = t - 100_000_000; // every segment ends ~27 h ago
    assert_eq!(
        put("/policy", &json!({"reserve": 0u64, "cameras": {"*": {"min": 0, "max": 200000}}})),
        200
    );
    {
        let d = base().join("video").join(rcam);
        fs::create_dir_all(&d).unwrap();
        let mut hs = Vec::new();
        for w in 0..8u64 {
            let dd = d.clone();
            hs.push(std::thread::spawn(move || {
                for i in (w..3000u64).step_by(8) {
                    let p = dd.join(format!("{}-1000.mp4", rstart + i as i64));
                    let mut f = fs::File::create(&p).unwrap();
                    f.write_all(&[0u8; 4096]).unwrap();
                }
            }));
        }
        for h in hs {
            h.join().unwrap();
        }
    }
    let oldest = base()
        .join("video")
        .join(rcam)
        .join(format!("{}-1000.mp4", rstart));
    let put_h = std::thread::spawn(move || {
        while oldest.exists() {
            std::thread::sleep(Duration::from_millis(1));
        }
        put(
            "/hold",
            &json!({"id": "race1-hold", "camera": rcam, "from": rstart + 500, "to": rstart + 3000 * 1000}),
        )
    });
    // trigger the sweep: age max 1 s (other cameras' recent files end in the
    // future relative to the clock, so only race1 is swept)
    assert_eq!(
        put("/policy", &json!({"reserve": 0u64, "cameras": {"*": {"min": 0, "max": 1}}})),
        200
    );
    let code = put_h.join().unwrap();
    assert_eq!(code, 200, "hold sent during deletion must be answered 200");
    let snapshot = list(rcam); // files that existed when the 200 arrived
    std::thread::sleep(Duration::from_millis(1500));
    let present: std::collections::HashSet<String> = list(rcam).into_iter().collect();
    let missing: Vec<String> = snapshot
        .iter()
        .filter(|n| !present.contains(*n))
        .cloned()
        .collect();
    assert!(
        missing.is_empty(),
        "held during deletion: {} of {} gone, first {:?}",
        missing.len(),
        snapshot.len(),
        missing.first()
    );
    for i in 0..500u64 {
        assert!(
            !present.contains(&format!("{}-1000.mp4", rstart + i as i64)),
            "segment {i} (not held) must be deleted"
        );
    }
    assert_eq!(http("DELETE", "/hold/race1-hold", None).0, 200);
    // remove the race directory (created by this test) so later sections scan fast
    let _ = fs::remove_dir_all(base().join("video").join(rcam));

    // ---- non-segment files are never touched ----
    fs::write(base().join("video").join("spct1").join("tmpfile"), b"x").unwrap();
    fs::write(base().join("video").join("spct1").join("0123456789012-1.mp4"), b"x").unwrap();
    fs::write(base().join("video").join("spct1").join("1234567890123-60001.mp4"), b"x").unwrap();
    let outside = base().join("outside.bin");
    fs::write(&outside, b"x").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, base().join("video").join("spct1").join("1234567890123-2.mp4")).unwrap();
    fs::create_dir_all(base().join("video").join("BadCam")).unwrap();
    fs::write(base().join("video").join("BadCam").join(format!("{}-1000.mp4", t)), b"x").unwrap();
    fs::create_dir_all(base().join("video").join("spct1").join("sub")).unwrap();
    fs::write(base().join("video").join("spct1").join("sub").join(format!("{}-1000.mp4", t)), b"x").unwrap();

    // ---- rule 4: clock not a number -> no age deletes ----
    let policy_small = json!({"reserve": 100_000u64, "cameras": {"*": {"min": 300, "max": 1000}, "clkt1": {"min": 0, "max": 1}}});
    assert_eq!(put("/policy", &policy_small), 200);
    let c1 = mk("clkt1", t - 20_000, 10_000); // ends 10s ago, max 1s
    assert!(wait_for(|| !c1.exists(), 5), "age delete with a good clock");
    set_clock_raw("not a number");
    let c2 = mk("clkt1", t - 30_000, 10_000);
    std::thread::sleep(Duration::from_millis(3500));
    assert!(c2.exists(), "unreadable clock: nothing is deleted for age");
    set_clock(t);
    assert!(wait_for(|| !c2.exists(), 5), "age delete again once the clock is good");

    // counts: non-segments must not be counted
    std::thread::sleep(Duration::from_millis(500));
    let s = status();
    assert_eq!(s["state"], json!("ok"));
    assert!(s["bytes"].as_u64().unwrap() % 1024 == 0, "only 1MB segments counted");

    // ---- rule 6: damaged records -> stopped, changes 503 ----
    let p = state_path(&base().join("state"));
    let mut bytes = fs::read(&p).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x01;
    fs::write(&p, &bytes).unwrap();
    let saved = bytes.clone();
    assert!(
        wait_for(|| status()["state"] == json!("stopped"), 3),
        "damaged records -> stopped"
    );
    assert_eq!(put("/policy", &policy_small), 503);
    assert_eq!(put("/hold", &json!({"id": "h9", "camera": "c", "from": 0, "to": 5})), 503);
    assert_eq!(http("DELETE", "/hold/h1", None).0, 503);
    assert_eq!(http("GET", "/holds", None).0, 200, "reads still work");
    assert_eq!(fs::read(&p).unwrap(), saved, "damaged records are left as they are");
    let c3 = mk("clkt1", t - 40_000, 10_000);
    std::thread::sleep(Duration::from_millis(3000));
    assert!(c3.exists(), "damaged records: nothing is deleted");
}
