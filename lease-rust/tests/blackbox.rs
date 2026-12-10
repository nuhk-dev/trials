// Black-box tests: run the real binary with PORT/DATA_DIR, talk plain HTTP,
// kill it with SIGKILL and restart on the same folder, like the scorer does.
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

static C: AtomicU32 = AtomicU32::new(0);

fn tmpdir(tag: &str) -> PathBuf {
    let n = C.fetch_add(1, Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("leasebb-{}-{}-{}", tag, std::process::id(), n));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let p = l.local_addr().unwrap().port();
    drop(l);
    p
}

struct Server {
    child: Child,
    port: u16,
}

impl Server {
    fn start(dir: &std::path::Path) -> Server {
        let exe = std::env::var("CARGO_BIN_EXE_app").expect("cargo sets CARGO_BIN_EXE_app");
        let mut last_err = String::new();
        for _attempt in 0..8 {
            let port = free_port();
            let mut child = Command::new(&exe)
                .env("PORT", port.to_string())
                .env("DATA_DIR", dir)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let t0 = Instant::now();
            while t0.elapsed() < Duration::from_secs(3) {
                if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                    return Server { child, port };
                }
                if child.try_wait().unwrap().is_some() {
                    last_err = format!("exited early (port {} busy?)", port);
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
            let _ = child.kill();
            let _ = child.wait();
        }
        panic!("server never came up: {}", last_err);
    }
    fn kill_hard(&mut self) {
        // SIGKILL, no warning, exactly like the scorer
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn raw(port: u16, req: &str) -> (u16, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(req.as_bytes()).unwrap();
    let mut resp = Vec::new();
    let _ = s.read_to_end(&mut resp);
    let text = String::from_utf8_lossy(&resp).to_string();
    let status_line = text.split("\r\n").next().unwrap_or("");
    let code: u16 = status_line.split(' ').nth(1).unwrap_or("0").parse().unwrap_or(0);
    let idx = text.find("\r\n\r\n").map(|i| i + 4).unwrap_or(text.len());
    (code, text[idx..].to_string())
}

fn post(port: u16, path: &str, body: &str) -> (u16, String) {
    raw(port, &format!("POST {} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", path, body.len(), body))
}

fn get(port: u16, path: &str) -> (u16, String) {
    raw(port, &format!("GET {} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", path))
}

fn jnum(body: &str, key: &str) -> Option<u64> {
    let pat = format!("\"{}\":", key);
    let i = body.find(&pat)? + pat.len();
    let rest = body[i..].trim_start();
    let n: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    n.parse().ok()
}

fn jstr(body: &str, key: &str) -> Option<String> {
    let pat = format!("\"{}\":\"", key);
    let i = body.find(&pat)? + pat.len();
    let mut out = String::new();
    let mut it = body[i..].chars();
    while let Some(c) = it.next() {
        match c {
            '"' => return Some(out),
            '\\' => {
                let e = it.next()?;
                out.push(match e {
                    'n' => '\n',
                    't' => '\t',
                    'r' => '\r',
                    other => other,
                });
            }
            c => out.push(c),
        }
    }
    None
}

fn jesc(s: &str) -> String {
    let mut o = String::new();
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o
}

fn urlenc(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => o.push(b as char),
            _ => o.push_str(&format!("%{:02X}", b)),
        }
    }
    o
}

fn acquire(port: u16, cam: &str, holder: &str, ttl: u64) -> (u16, u64, String) {
    let body = format!("{{\"camera\":\"{}\",\"holder\":\"{}\",\"ttl_ms\":{}}}", jesc(cam), jesc(holder), ttl);
    let (code, resp) = post(port, "/acquire", &body);
    (code, jnum(&resp, "token").unwrap_or(0), resp)
}

// ---------------- the tests, named like the hidden ones ----------------

#[test]
fn get_lease() {
    let d = tmpdir("gl");
    let mut s = Server::start(&d);
    assert_eq!(get(s.port, "/lease?camera=cam1").0, 404);
    assert_eq!(acquire(s.port, "cam1", "alice", 60_000).0, 200);
    let (code, body) = get(s.port, "/lease?camera=cam1");
    assert_eq!(code, 200);
    assert_eq!(jstr(&body, "holder").as_deref(), Some("alice"));
    assert_eq!(jnum(&body, "token"), Some(1));
    s.kill_hard();
}

#[test]
fn conflict_names_holder() {
    let d = tmpdir("cnh");
    let mut s = Server::start(&d);
    assert_eq!(acquire(s.port, "cam", "alice", 60_000).0, 200);
    let (code, body) = post(s.port, "/acquire", "{\"camera\":\"cam\",\"holder\":\"bob\",\"ttl_ms\":60000}");
    assert_eq!(code, 409);
    assert_eq!(jstr(&body, "holder").as_deref(), Some("alice"));
    s.kill_hard();
}

#[test]
fn same_holder_cannot_take_twice() {
    let d = tmpdir("shct");
    let mut s = Server::start(&d);
    assert_eq!(acquire(s.port, "cam", "alice", 60_000).0, 200);
    let (code, _, _) = acquire(s.port, "cam", "alice", 60_000);
    assert_eq!(code, 409);
    s.kill_hard();
}

#[test]
fn cameras_are_independent() {
    let d = tmpdir("ci");
    let mut s = Server::start(&d);
    assert_eq!(acquire(s.port, "c1", "a", 60_000).0, 200);
    assert_eq!(acquire(s.port, "c2", "b", 60_000).0, 200);
    let (code, _, _) = acquire(s.port, "c1", "b", 60_000);
    assert_eq!(code, 409);
    assert_eq!(get(s.port, "/lease?camera=c2").0, 200);
    assert_eq!(post(s.port, "/release", "{\"camera\":\"c1\",\"holder\":\"a\",\"token\":1}").0, 200);
    assert_eq!(acquire(s.port, "c2", "z", 60_000).0, 409);
    s.kill_hard();
}

#[test]
fn expiry_frees() {
    let d = tmpdir("ef");
    let mut s = Server::start(&d);
    assert_eq!(acquire(s.port, "cam", "a", 200).0, 200);
    assert_eq!(acquire(s.port, "cam", "b", 200).0, 409);
    thread::sleep(Duration::from_millis(350));
    assert_eq!(get(s.port, "/lease?camera=cam").0, 404);
    let (code, tok, _) = acquire(s.port, "cam", "b", 60_000);
    assert_eq!(code, 200);
    assert_eq!(tok, 2);
    s.kill_hard();
}

#[test]
fn cannot_renew_after_expiry() {
    let d = tmpdir("crae");
    let mut s = Server::start(&d);
    assert_eq!(acquire(s.port, "cam", "a", 200).0, 200);
    thread::sleep(Duration::from_millis(350));
    let r = post(s.port, "/renew", "{\"camera\":\"cam\",\"holder\":\"a\",\"token\":1,\"ttl_ms\":60000}");
    assert_eq!(r.0, 409);
    s.kill_hard();
}

#[test]
fn cannot_release_anothers() {
    let d = tmpdir("cra");
    let mut s = Server::start(&d);
    assert_eq!(acquire(s.port, "cam", "alice", 60_000).0, 200);
    let r = post(s.port, "/release", "{\"camera\":\"cam\",\"holder\":\"bob\",\"token\":1}");
    assert_eq!(r.0, 409);
    assert_eq!(get(s.port, "/lease?camera=cam").0, 200); // still held
    s.kill_hard();
}

#[test]
fn old_token_cannot_release_new() {
    let d = tmpdir("otcrn");
    let mut s = Server::start(&d);
    assert_eq!(acquire(s.port, "cam", "a", 200).0, 200); // token 1
    thread::sleep(Duration::from_millis(350));
    assert_eq!(acquire(s.port, "cam", "b", 60_000).0, 200); // token 2
    let r = post(s.port, "/release", "{\"camera\":\"cam\",\"holder\":\"b\",\"token\":1}");
    assert_eq!(r.0, 409);
    assert_eq!(get(s.port, "/lease?camera=cam").0, 200); // new lease untouched
    s.kill_hard();
}

#[test]
fn future_token_refused() {
    let d = tmpdir("ftr");
    let mut s = Server::start(&d);
    assert_eq!(acquire(s.port, "cam", "a", 60_000).0, 200); // token 1 only ever
    let r = post(s.port, "/write", "{\"camera\":\"cam\",\"token\":2}");
    assert_eq!(r.0, 409);
    // far-future token, even beyond 64 bits: 409, not 400
    let r = post(s.port, "/write", "{\"camera\":\"cam\",\"token\":99999999999999999999999999}");
    assert_eq!(r.0, 409);
    let r = post(s.port, "/write", "{\"camera\":\"never-seen\",\"token\":1}");
    assert_eq!(r.0, 409);
    s.kill_hard();
}

#[test]
fn frozen_writer_is_fenced() {
    let d = tmpdir("fwf");
    let mut s = Server::start(&d);
    // writer gets token 1, is frozen while someone else takes over
    assert_eq!(acquire(s.port, "cam", "slow-writer", 200).0, 200);
    thread::sleep(Duration::from_millis(350));
    assert_eq!(acquire(s.port, "cam", "new-writer", 60_000).0, 200); // token 2
    let r = post(s.port, "/write", "{\"camera\":\"cam\",\"token\":1,\"seq\":99}");
    assert_eq!(r.0, 409); // fenced
    let r = post(s.port, "/write", "{\"camera\":\"cam\",\"token\":2,\"seq\":1}");
    assert_eq!(r.0, 200);
    s.kill_hard();
}

#[test]
fn tokens_only_rise() {
    let d = tmpdir("tor");
    let mut s = Server::start(&d);
    for i in 1..=5u64 {
        let (code, tok, _) = acquire(s.port, "cam", &format!("h{}", i), 60_000);
        assert_eq!(code, 200);
        assert_eq!(tok, i, "token must keep rising");
        let r = post(s.port, "/release", &format!("{{\"camera\":\"cam\",\"holder\":\"h{}\",\"token\":{}}}", i, i));
        assert_eq!(r.0, 200);
    }
    s.kill_hard();
}

#[test]
fn lease_survives_crash() {
    let d = tmpdir("lsc");
    let mut s = Server::start(&d);
    assert_eq!(acquire(s.port, "cam", "alice", 600_000).0, 200); // answered 200 => must survive
    s.kill_hard();
    let mut s = Server::start(&d);
    let (code, body) = get(s.port, "/lease?camera=cam");
    assert_eq!(code, 200, "lease lost across kill -9");
    assert_eq!(jstr(&body, "holder").as_deref(), Some("alice"));
    assert_eq!(jnum(&body, "token"), Some(1));
    assert_eq!(acquire(s.port, "cam", "bob", 600_000).0, 409);
    s.kill_hard();
}

#[test]
fn release_survives_crash() {
    let d = tmpdir("rsc");
    let mut s = Server::start(&d);
    assert_eq!(acquire(s.port, "cam", "a", 600_000).0, 200);
    assert_eq!(post(s.port, "/release", "{\"camera\":\"cam\",\"holder\":\"a\",\"token\":1}").0, 200);
    s.kill_hard();
    let mut s = Server::start(&d);
    assert_eq!(get(s.port, "/lease?camera=cam").0, 404, "released lease came back");
    let (code, tok, _) = acquire(s.port, "cam", "b", 600_000);
    assert_eq!(code, 200);
    assert_eq!(tok, 2, "token must still be above the released one");
    s.kill_hard();
}

#[test]
fn renewal_survives_crash() {
    let d = tmpdir("rnsc");
    let mut s = Server::start(&d);
    assert_eq!(acquire(s.port, "cam", "a", 250).0, 200);
    thread::sleep(Duration::from_millis(120));
    let r = post(s.port, "/renew", "{\"camera\":\"cam\",\"holder\":\"a\",\"token\":1,\"ttl_ms\":600000}");
    assert_eq!(r.0, 200);
    s.kill_hard();
    let mut s = Server::start(&d);
    // 150 ms after the original expiry would have been, the renewed lease is alive
    thread::sleep(Duration::from_millis(200));
    let (code, body) = get(s.port, "/lease?camera=cam");
    assert_eq!(code, 200, "renewal lost across kill -9");
    assert_eq!(jstr(&body, "holder").as_deref(), Some("a"));
    s.kill_hard();
}

#[test]
fn tokens_rise_after_crash() {
    let d = tmpdir("trac");
    let mut s = Server::start(&d);
    let (_, t1, _) = acquire(s.port, "cam", "a", 600_000);
    assert_eq!(t1, 1);
    post(s.port, "/release", "{\"camera\":\"cam\",\"holder\":\"a\",\"token\":1}");
    let (_, t2, _) = acquire(s.port, "cam", "b", 600_000);
    assert_eq!(t2, 2);
    s.kill_hard();
    let mut s = Server::start(&d);
    let r = post(s.port, "/release", "{\"camera\":\"cam\",\"holder\":\"b\",\"token\":2}");
    assert_eq!(r.0, 200);
    let (code, t3, _) = acquire(s.port, "cam", "c", 600_000);
    assert_eq!(code, 200);
    assert_eq!(t3, 3, "tokens must keep rising after a crash");
    s.kill_hard();
}

#[test]
fn fence_survives_crash() {
    let d = tmpdir("fsc");
    let mut s = Server::start(&d);
    assert_eq!(acquire(s.port, "cam", "old", 200).0, 200); // token 1
    s.kill_hard();
    let mut s = Server::start(&d);
    thread::sleep(Duration::from_millis(300));
    assert_eq!(acquire(s.port, "cam", "new", 600_000).0, 200); // token 2
    let r = post(s.port, "/write", "{\"camera\":\"cam\",\"token\":1}");
    assert_eq!(r.0, 409, "old token not fenced after crash");
    s.kill_hard();
}

#[test]
fn restart_does_not_extend() {
    let d = tmpdir("rdne");
    let mut s = Server::start(&d);
    assert_eq!(acquire(s.port, "cam", "a", 300).0, 200); // absolute end ~300 ms from now
    thread::sleep(Duration::from_millis(180));
    s.kill_hard();
    let mut s = Server::start(&d); // restart takes a moment
    thread::sleep(Duration::from_millis(180)); // wall clock passes the original end anyway
    assert_eq!(get(s.port, "/lease?camera=cam").0, 404, "restart extended the lease");
    s.kill_hard();
    // and the other direction: restart must not shorten it either
    let d2 = tmpdir("rdne2");
    let mut s = Server::start(&d2);
    assert_eq!(acquire(s.port, "cam", "a", 600_000).0, 200);
    s.kill_hard();
    let mut s = Server::start(&d2);
    assert_eq!(get(s.port, "/lease?camera=cam").0, 200, "restart shortened the lease");
    s.kill_hard();
}

#[test]
fn bad_input_is_400() {
    let d = tmpdir("bi400");
    let mut s = Server::start(&d);
    let bad: Vec<String> = vec![
        "not json".into(),
        "".into(),
        "[1,2]".into(),
        "{\"camera\":\"c\",\"holder\":\"h\",\"ttl_ms\":\"60\"}".into(),
        "{\"camera\":\"c\",\"holder\":\"h\",\"ttl_ms\":60.5}".into(),
        "{\"camera\":\"c\",\"holder\":\"h\",\"ttl_ms\":0}".into(),
        "{\"camera\":\"c\",\"holder\":\"h\",\"ttl_ms\":-1}".into(),
        "{\"camera\":\"c\",\"holder\":\"h\",\"ttl_ms\":86400001}".into(),
        "{\"camera\":\"c\",\"holder\":\"h\"}".into(),
        "{\"camera\":\"c\",\"ttl_ms\":60}".into(),
        "{\"holder\":\"h\",\"ttl_ms\":60}".into(),
        "{\"camera\":\"\",\"holder\":\"h\",\"ttl_ms\":60}".into(),
        format!("{{\"camera\":\"{}\",\"holder\":\"h\",\"ttl_ms\":60}}", "x".repeat(201)),
        "{\"camera\":\"c\",\"holder\":\"\",\"ttl_ms\":60}".into(),
    ];
    for b in &bad {
        let r = post(s.port, "/acquire", b);
        assert_eq!(r.0, 400, "body {:?} -> {}", b, r.0);
    }
    assert_eq!(post(s.port, "/renew", "{\"camera\":\"c\",\"holder\":\"h\",\"ttl_ms\":60}").0, 400); // no token
    assert_eq!(post(s.port, "/release", "{\"camera\":\"c\",\"holder\":\"h\"}").0, 400); // no token
    assert_eq!(post(s.port, "/write", "{\"camera\":\"c\"}").0, 400); // no token
    assert_eq!(post(s.port, "/write", "{\"camera\":\"c\",\"token\":0}").0, 400);
    assert_eq!(post(s.port, "/write", "{\"camera\":\"c\",\"token\":-7}").0, 400);
    assert_eq!(get(s.port, "/lease").0, 400);
    assert_eq!(get(s.port, "/lease?camera=").0, 400);
    // exactly-200-char names are fine
    let ok = "y".repeat(200);
    let r = post(s.port, "/acquire", &format!("{{\"camera\":\"{}\",\"holder\":\"{}\",\"ttl_ms\":60}}", ok, ok));
    assert_eq!(r.0, 200);
    // routing
    assert_eq!(get(s.port, "/nope").0, 404);
    assert_eq!(post(s.port, "/nope", "{}").0, 404);
    assert_eq!(get(s.port, "/acquire").0, 405);
    assert_eq!(post(s.port, "/lease", "").0, 405);
    s.kill_hard();
}

#[test]
fn odd_names_are_safe() {
    let d = tmpdir("ons");
    let mut s = Server::start(&d);
    let names = [
        "cam with spaces",
        "quote\"inside",
        "back\\slash",
        "new\nline",
        "tab\there",
        "emoji 😀 cam",
        "日本カメラ",
        "100%&plus+/tilde~",
        "<script>alert(1)</script>",
        "..%2e%2F..",
        "null",
        "x\u{1}",
        &"u".repeat(197), // + "-12" suffix = exactly 200 chars
    ];
    for (i, n) in names.iter().enumerate() {
        let cam = format!("{}-{}", n, i);
        let (code, _, resp) = acquire(s.port, &cam, "holder-\"odd<>&", 60_000);
        assert_eq!(code, 200, "odd camera {:?} -> {} ({})", cam, code, resp);
        let (code, body) = get(s.port, &format!("/lease?camera={}", urlenc(&cam)));
        assert_eq!(code, 200, "odd camera {:?} not readable", cam);
        assert_eq!(jstr(&body, "holder").as_deref(), Some("holder-\"odd<>&"));
    }
    // a name with a raw + in the query means a space (form encoding)
    let (code, _, _) = acquire(s.port, "a b", "h", 60_000);
    assert_eq!(code, 200);
    assert_eq!(get(s.port, "/lease?camera=a+b").0, 200);
    s.kill_hard();
}

#[test]
fn slow_client_does_not_block() {
    let d = tmpdir("scdb");
    let mut s = Server::start(&d);
    // a silent connection, and one stalled mid-request
    let _silent = TcpStream::connect(("127.0.0.1", s.port)).unwrap();
    let mut stalled = TcpStream::connect(("127.0.0.1", s.port)).unwrap();
    stalled.write_all(b"POST /acquire HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\nhalf").unwrap();
    // and one that sends a full request but never reads the response
    let mut no_reader = TcpStream::connect(("127.0.0.1", s.port)).unwrap();
    no_reader.write_all(b"POST /acquire HTTP/1.1\r\nHost: x\r\nContent-Length: 39\r\n\r\n{\"camera\":\"z1\",\"holder\":\"a\",\"ttl_ms\":1}").unwrap();
    let t = Instant::now();
    for i in 0..10 {
        let (code, _, _) = acquire(s.port, &format!("fast{}", i), "h", 60_000);
        assert_eq!(code, 200);
    }
    assert!(t.elapsed() < Duration::from_secs(3), "slow clients blocked the server: {:?}", t.elapsed());
    s.kill_hard();
}

#[test]
fn large_body_refused() {
    let d = tmpdir("lbr");
    let mut s = Server::start(&d);
    // plain oversize body
    let (code, _) = raw(s.port, "POST /acquire HTTP/1.1\r\nHost: x\r\nContent-Length: 70000\r\nConnection: close\r\n\r\n");
    assert_eq!(code, 413);
    // exactly 64 KiB is allowed (and is bad JSON here, so 400, but not 413)
    let body = format!("{{\"camera\":\"{}\",\"holder\":\"a\",\"ttl_ms\":60000}}", "c".repeat(0));
    let mut s2 = TcpStream::connect(("127.0.0.1", s.port)).unwrap();
    s2.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let pad = " ".repeat(65536 - body.len());
    s2.write_all(format!("POST /acquire HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: 65536\r\n\r\n{}{}", body, pad).as_bytes())
        .unwrap();
    let mut resp = String::new();
    s2.read_to_string(&mut resp).unwrap();
    assert!(!resp.starts_with("HTTP/1.1 413"), "64 KiB body refused: {}", resp);
    s.kill_hard();
}

#[test]
fn many_leases_fast() {
    let d = tmpdir("mlf");
    let mut s = Server::start(&d);
    let t = Instant::now();
    let n = 200;
    for i in 0..n {
        let (code, tok, _) = acquire(s.port, &format!("cam{}", i), "h", 60_000);
        assert_eq!(code, 200, "acquire {} failed", i);
        assert_eq!(tok, 1);
    }
    let el = t.elapsed();
    eprintln!("{} acquires in {:?}", n, el);
    assert!(el < Duration::from_secs(10), "too slow: {:?}", el);
    s.kill_hard();
}

#[test]
fn one_winner_under_contention() {
    let d = tmpdir("owc");
    let mut s = Server::start(&d);
    let mut handles = Vec::new();
    for i in 0..50 {
        let port = s.port;
        handles.push(thread::spawn(move || {
            acquire(port, "hot-cam", &format!("racer{}", i), 60_000)
        }));
    }
    let mut winners = 0;
    let mut token = 0;
    let mut holder_ok = true;
    for h in handles {
        let (code, tok, _) = h.join().unwrap();
        if code == 200 {
            winners += 1;
            token = tok;
        }
    }
    assert_eq!(winners, 1, "exactly one acquire must win");
    assert_eq!(token, 1);
    let (_, body) = get(s.port, "/lease?camera=hot-cam");
    let holder = jstr(&body, "holder").unwrap_or_default();
    holder_ok &= holder.starts_with("racer");
    assert!(holder_ok);
    s.kill_hard();
}

// Read one full HTTP response (status + Content-Length bytes) from a
// connection that stays open (keep-alive), sharing one read buffer.
fn read_response(s: &mut TcpStream, buf: &mut Vec<u8>) -> (u16, String) {
    let mut tmp = [0u8; 4096];
    loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..p]).to_string();
            buf.drain(..p + 4);
            let code: u16 = head
                .split("\r\n")
                .next()
                .unwrap_or("")
                .split(' ')
                .nth(1)
                .unwrap_or("0")
                .parse()
                .unwrap_or(0);
            let cl: usize = head
                .split("\r\n")
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        v.trim().parse().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            while buf.len() < cl {
                let n = s.read(&mut tmp).unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            let take = cl.min(buf.len());
            let body = String::from_utf8_lossy(&buf[..take]).to_string();
            buf.drain(..take);
            return (code, body);
        }
        let n = s.read(&mut tmp).unwrap();
        if n == 0 {
            panic!("connection closed mid-headers");
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

#[test]
fn keep_alive_and_pipeline() {
    let d = tmpdir("ka");
    let mut s = Server::start(&d);
    let mut c = TcpStream::connect(("127.0.0.1", s.port)).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut buf = Vec::new();
    // four requests on one connection, none asking for close until the last
    for i in 1..=4u64 {
        let body = format!("{{\"camera\":\"ka\",\"holder\":\"h{}\",\"ttl_ms\":60000}}", i);
        c.write_all(format!("POST /acquire HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n{}", body.len(), body).as_bytes())
            .unwrap();
        let (code, resp) = read_response(&mut c, &mut buf);
        if i == 1 {
            assert_eq!(code, 200);
            assert_eq!(jnum(&resp, "token"), Some(1));
        } else {
            assert_eq!(code, 409, "second acquire must lose");
        }
    }
    // pipelined: two GETs written at once, both answered in order
    c.write_all(
        b"GET /lease?camera=ka HTTP/1.1\r\nHost: x\r\n\r\nGET /lease?camera=none HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    let (code, resp) = read_response(&mut c, &mut buf);
    assert_eq!(code, 200);
    assert_eq!(jstr(&resp, "holder").as_deref(), Some("h1"));
    assert_eq!(read_response(&mut c, &mut buf).0, 404);
    s.kill_hard();
}

#[test]
fn half_written_state_is_survived() {
    let d = tmpdir("hws");
    // a torn tail: complete records must survive, the torn line must be ignored
    std::fs::write(
        d.join("state.log"),
        "{\"t\":\"a\",\"c\":\"keep\",\"h\":\"h1\",\"tok\":4,\"e\":9999999999999}\n{\"t\":\"a\",\"c\":\"tor",
    )
    .unwrap();
    let mut s = Server::start(&d);
    let (code, body) = get(s.port, "/lease?camera=keep");
    assert_eq!(code, 200, "valid record lost");
    assert_eq!(jnum(&body, "token"), Some(4));
    assert_eq!(get(s.port, "/lease?camera=tor").0, 404); // torn line ignored
    // and the server keeps working after the crash
    let (code, _, _) = acquire(s.port, "tor", "h", 60_000);
    assert_eq!(code, 200);
    s.kill_hard();
}
