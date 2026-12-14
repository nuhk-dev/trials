// Integration tests: spawn the built binary on a free port and talk to it
// with raw HTTP and raw WebSocket frames.

use std::fs::File;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let p = l.local_addr().unwrap().port();
    drop(l);
    p
}

struct App {
    child: Child,
    port: u16,
    log: PathBuf,
}

impl App {
    fn start() -> App {
        for _ in 0..3 {
            let port = free_port();
            let log = std::env::temp_dir().join(format!("fanout-{port}.log"));
            let lf = File::create(&log).unwrap();
            let lfe = lf.try_clone().unwrap();
            let mut child = Command::new(env!("CARGO_BIN_EXE_app"))
                .env("PORT", port.to_string())
                .stdout(Stdio::from(lf))
                .stderr(Stdio::from(lfe))
                .spawn()
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                    return App { child, port, log };
                }
                if Instant::now() > deadline {
                    if child.try_wait().unwrap().is_some() {
                        break; // exited: port raced, retry
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
        panic!("app did not start in time");
    }

    fn server_log(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }
}

impl Drop for App {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.log);
    }
}

fn find_head(buf: &[u8]) -> usize {
    buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4
}

fn http_raw(app: &App, req: &str) -> (u16, String) {
    let mut s = TcpStream::connect(("127.0.0.1", app.port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(req.as_bytes()).unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).unwrap();
    let text = String::from_utf8_lossy(&buf).into_owned();
    let head_end = find_head(&buf);
    let head = &text[..head_end];
    let status: u16 = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    (status, text[head_end..].to_string())
}

fn get(app: &App, path: &str) -> (u16, String) {
    http_raw(app, &format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"))
}

fn post(app: &App, path: &str, body: &str) -> (u16, String) {
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    http_raw(app, &req)
}

fn pub_msg(app: &App, topic: &str, data: &str) -> u64 {
    let body = format!("{{\"topic\":\"{topic}\",\"data\":\"{data}\"}}");
    let (st, resp) = post(app, "/publish", &body);
    assert_eq!(st, 200, "publish failed: {resp}");
    let v: serde_json::Value = serde_json::from_str(&resp).unwrap();
    v["n"].as_u64().unwrap()
}

fn stats(app: &App) -> (u64, u64) {
    let (st, resp) = get(app, "/stats");
    assert_eq!(st, 200);
    let v: serde_json::Value = serde_json::from_str(&resp).unwrap();
    (v["clients"].as_u64().unwrap(), v["dropped"].as_u64().unwrap())
}

// ---------------------------------------------------------- raw websocket

fn close_code(payload: &[u8]) -> u16 {
    assert!(payload.len() >= 2, "close payload too short");
    u16::from_be_bytes([payload[0], payload[1]])
}

struct Ws {
    s: TcpStream,
    buf: Vec<u8>,
}

impl Ws {
    fn connect(app: &App) -> Ws {
        let mut s = TcpStream::connect(("127.0.0.1", app.port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
        s.set_nodelay(true).unwrap();
        s.write_all(
            b"GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        )
        .unwrap();
        let mut acc: Vec<u8> = Vec::new();
        let mut tmp = [0u8; 4096];
        loop {
            let n = match s.read(&mut tmp) {
                Ok(0) => panic!("handshake EOF"),
                Ok(n) => acc.extend_from_slice(&tmp[..n]),
                Err(e) => panic!("handshake read: {e}"),
            };
            if let Some(pos) = acc.windows(4).position(|w| w == b"\r\n\r\n") {
                let head_end = pos + 4;
                let text = String::from_utf8_lossy(&acc[..head_end]).into_owned();
                assert!(text.starts_with("HTTP/1.1 101"), "handshake: {text}");
                return Ws { s, buf: acc[head_end..].to_vec() };
            }
        }
    }

    fn fill(&mut self, want: usize) -> bool {
        while self.buf.len() < want {
            let mut tmp = [0u8; 16384];
            match self.s.read(&mut tmp) {
                Ok(0) => return false,
                Ok(n) => self.buf.extend_from_slice(&tmp[..n]),
                Err(e) => panic!("read: {e}"),
            }
        }
        true
    }

    fn take(&mut self, n: usize) -> Vec<u8> {
        if !self.fill(n) {
            panic!("EOF after {} buffered bytes", self.buf.len());
        }
        self.buf.drain(..n).collect()
    }

    /// read one unmasked server frame -> (opcode, fin, payload)
    fn read_frame(&mut self) -> (u8, bool, Vec<u8>) {
        let h = self.take(2);
        let fin = h[0] & 0x80 != 0;
        let opcode = h[0] & 0x0f;
        assert_eq!(h[1] & 0x80, 0, "server frame must not be masked");
        let mut len = (h[1] & 0x7f) as u64;
        if len == 126 {
            let e = self.take(2);
            len = u16::from_be_bytes([e[0], e[1]]) as u64;
        } else if len == 127 {
            let e = self.take(8);
            len = u64::from_be_bytes(e.try_into().unwrap());
        }
        let payload = self.take(len as usize);
        (opcode, fin, payload)
    }

    /// next text frame as JSON
    fn read_json(&mut self) -> serde_json::Value {
        loop {
            let (op, _, p) = self.read_frame();
            match op {
                1 => return serde_json::from_slice(&p).unwrap(),
                8 => panic!("connection closed with {}", close_code(&p)),
                9 | 10 => continue,
                _ => panic!("unexpected opcode {op}"),
            }
        }
    }

    fn next_data(&mut self) -> (String, u64) {
        let v = self.read_json();
        (
            v["topic"].as_str().unwrap().to_string(),
            v["n"].as_u64().unwrap(),
        )
    }

    fn send_frame(&mut self, opcode: u8, fin: bool, payload: &[u8]) {
        self.send_frame_masked(opcode, fin, payload, true)
    }

    fn send_frame_masked(&mut self, opcode: u8, fin: bool, payload: &[u8], masked: bool) {
        let mut f: Vec<u8> = vec![if fin { 0x80 } else { 0 } | opcode];
        let len = payload.len();
        let mut b1 = if masked { 0x80 } else { 0 };
        if len < 126 {
            b1 |= len as u8;
            f.push(b1);
        } else if len < 65536 {
            b1 |= 126;
            f.push(b1);
            f.extend((len as u16).to_be_bytes());
        } else {
            b1 |= 127;
            f.push(b1);
            f.extend((len as u64).to_be_bytes());
        }
        if masked {
            let mask = [0x3a, 0x17, 0xc9, 0x5e];
            f.extend(mask);
            f.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        } else {
            f.extend(payload);
        }
        self.s.write_all(&f).unwrap();
    }

    fn send_text(&mut self, s: &str) {
        self.send_frame(1, true, s.as_bytes());
    }

    fn send_ping(&mut self, payload: &[u8]) {
        self.send_frame(9, true, payload);
    }

    fn send_close(&mut self, code: u16) {
        let mut p = code.to_be_bytes().to_vec();
        p.extend(b"bye");
        self.send_frame(8, true, &p);
    }
}

fn expect_close(ws: &mut Ws, want: u16) {
    let (op, _, p) = ws.read_frame();
    assert_eq!(op, 8, "expected close frame, got opcode {op}");
    assert_eq!(close_code(&p), want);
}

fn expect_close_logged(app: &App, ws: &mut Ws, want: u16) {
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| expect_close(ws, want)));
    if r.is_err() {
        panic!(
            "close {want} not received; server log:\n{}",
            app.server_log()
        );
    }
}

// ---------------------------------------------------------- tests

#[test]
fn post_publish_roundtrip() {
    // a POST whose body arrives in the same packet as the headers: the peek
    // step must not swallow it
    let app = App::start();
    let (st, body) = post(&app, "/publish", "{\"topic\":\"a\",\"data\":\"x\"}");
    assert_eq!(st, 200, "status {st} body {body} log {}", app.server_log());
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["n"], 1);
}

#[test]
fn http_validation_and_errors() {
    let app = App::start();
    assert_eq!(get(&app, "/nope").0, 404);
    assert_eq!(post(&app, "/nope", "{}").0, 404);
    assert_eq!(get(&app, "/publish").0, 405);
    assert_eq!(post(&app, "/stats", "{}").0, 405);
    assert_eq!(get(&app, "/ws").0, 400); // GET /ws without upgrade headers
    assert_eq!(post(&app, "/ws", "").0, 405);

    assert_eq!(post(&app, "/publish", "not json").0, 400);
    assert_eq!(post(&app, "/publish", "[]").0, 400);
    assert_eq!(post(&app, "/publish", "{\"topic\":\"a\"}").0, 400);
    assert_eq!(post(&app, "/publish", "{\"topic\":\"a\",\"data\":5}").0, 400);
    assert_eq!(post(&app, "/publish", "{\"topic\":\"a\",\"data\":\"\",\"x\":1}").0, 400);
    assert_eq!(post(&app, "/publish", "{\"topic\":\"\",\"data\":\"\"}").0, 400);
    assert_eq!(post(&app, "/publish", "{\"topic\":\"A\",\"data\":\"\"}").0, 400);
    assert_eq!(post(&app, "/publish", "{\"topic\":\"a b\",\"data\":\"\"}").0, 400);
    assert_eq!(
        post(&app, "/publish", &format!("{{\"topic\":\"{}\",\"data\":\"\"}}", "a".repeat(61))).0,
        400
    );
    assert_eq!(
        post(&app, "/publish", &format!("{{\"topic\":\"{}\",\"data\":\"\"}}", "a".repeat(60))).0,
        200
    );
    assert_eq!(post(&app, "/publish", "{\"topic\":\"a.b-c1\",\"data\":\"hi\"}").0, 200);
    assert_eq!(
        post(&app, "/publish", &format!("{{\"topic\":\"a\",\"data\":\"{}\"}}", "x".repeat(16384))).0,
        200
    );
    assert_eq!(
        post(&app, "/publish", &format!("{{\"topic\":\"a\",\"data\":\"{}\"}}", "x".repeat(16385))).0,
        413
    );

    // numbering per topic, no gaps
    assert_eq!(pub_msg(&app, "n1", "a"), 1);
    assert_eq!(pub_msg(&app, "n1", "b"), 2);
    assert_eq!(pub_msg(&app, "n2", "c"), 1);
    assert_eq!(pub_msg(&app, "n1", ""), 3);

    let (st, body) = get(&app, "/stats");
    assert_eq!(st, 200);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["clients"], 0);
    assert_eq!(v["dropped"], 0);
}

#[test]
fn ws_hello_sub_flow() {
    let app = App::start();
    let mut w1 = Ws::connect(&app);
    let hello = w1.read_json();
    let e1 = hello["hello"].as_str().unwrap().to_string();
    assert!(!e1.is_empty());
    assert_eq!(hello.as_object().unwrap().len(), 1);

    let mut w2 = Ws::connect(&app);
    let e2 = w2.read_json()["hello"].as_str().unwrap().to_string();
    assert_eq!(e1, e2, "hello epoch must be stable in-process");

    // subscribe to a topic that already has 3 messages
    pub_msg(&app, "flow", "1");
    pub_msg(&app, "flow", "2");
    pub_msg(&app, "flow", "3");
    w1.send_text("{\"sub\":\"flow\"}");
    let ack = w1.read_json();
    assert_eq!(ack["sub"].as_str().unwrap(), "flow");
    assert_eq!(ack["last"].as_u64().unwrap(), 3);

    // publish after subscribing: delivered in order, from L+1
    assert_eq!(pub_msg(&app, "flow", "4"), 4);
    assert_eq!(pub_msg(&app, "flow", "5"), 5);
    assert_eq!(w1.next_data(), ("flow".into(), 4));
    assert_eq!(w1.next_data(), ("flow".into(), 5));

    // resubscribe is idempotent: same answer, nothing duplicated
    w1.send_text("{\"sub\":\"flow\"}");
    let ack = w1.read_json();
    assert_eq!(ack["last"].as_u64().unwrap(), 5);
    assert_eq!(pub_msg(&app, "flow", "6"), 6);
    assert_eq!(w1.next_data(), ("flow".into(), 6));

    // unsub: answered, and nothing of that topic arrives afterwards
    w1.send_text("{\"unsub\":\"flow\"}");
    let ack = w1.read_json();
    assert_eq!(ack["unsub"].as_str().unwrap(), "flow");
    pub_msg(&app, "flow", "7");

    // unsub of a topic not subscribed: also answered
    w1.send_text("{\"unsub\":\"other\"}");
    let ack = w1.read_json();
    assert_eq!(ack["unsub"].as_str().unwrap(), "other");

    // w1 must not see 7: subscribe to a fresh topic and publish; w1 sees only that.
    w1.send_text("{\"sub\":\"fresh\"}");
    let ack = w1.read_json();
    assert_eq!(ack["last"].as_u64().unwrap(), 0);
    assert_eq!(pub_msg(&app, "fresh", "x"), 1);
    assert_eq!(w1.next_data(), ("fresh".into(), 1));
}

#[test]
fn ws_sub_last_semantics() {
    let app = App::start();
    pub_msg(&app, "x", "1");
    pub_msg(&app, "x", "2");
    let mut w = Ws::connect(&app);
    w.read_json(); // hello
    w.send_text("{\"sub\":\"x\"}");
    let ack = w.read_json();
    assert_eq!(ack["sub"].as_str().unwrap(), "x");
    assert_eq!(ack["last"].as_u64().unwrap(), 2);
    // no catch-up (all messages are <= L), next message is L+1
    assert_eq!(pub_msg(&app, "x", "3"), 3);
    assert_eq!(w.next_data(), ("x".into(), 3));
}

#[test]
fn ws_bad_messages_close_1008() {
    let app = App::start();
    for bad in [
        "{}",
        "{\"nope\":\"a\"}",
        "{\"sub\":\"a\",\"x\":1}",
        "{\"sub\":5}",
        "{\"sub\":\"A\"}",
        "{\"sub\":\"\"}",
        "[]",
        "\"str\"",
    ] {
        let mut w = Ws::connect(&app);
        w.read_json(); // hello
        w.send_text(bad);
        expect_close(&mut w, 1008);
    }
}

#[test]
fn ws_topic_limit_1008() {
    let app = App::start();
    let mut w = Ws::connect(&app);
    w.read_json(); // hello
    for i in 0..200 {
        w.send_text(&format!("{{\"sub\":\"t{i:03}\"}}"));
    }
    for i in 0..200 {
        let ack = w.read_json();
        assert_eq!(ack["sub"].as_str().unwrap(), format!("t{i:03}"));
    }
    w.send_text("{\"sub\":\"t200\"}");
    expect_close(&mut w, 1008);
}

#[test]
fn ws_protocol_violations() {
    let app = App::start();

    // binary message -> 1003
    let mut w = Ws::connect(&app);
    w.read_json();
    w.send_frame(2, true, b"bin");
    w.s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    expect_close_logged(&app, &mut w, 1003);

    // unmasked client frame -> 1002
    let mut w = Ws::connect(&app);
    w.read_json();
    w.send_frame_masked(1, true, b"{\"sub\":\"a\"}", false);
    w.s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    expect_close_logged(&app, &mut w, 1002);

    // reserved bit set -> 1002
    let mut w = Ws::connect(&app);
    w.read_json();
    let mut f: Vec<u8> = vec![0xc1, 0x84, 0x3a, 0x17, 0xc9, 0x5e];
    f.extend(b"ab".iter().enumerate().map(|(i, b)| b ^ [0x3a, 0x17, 0xc9, 0x5e][i % 4]));
    w.s.write_all(&f).unwrap();
    w.s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    expect_close_logged(&app, &mut w, 1002);

    // text that is not UTF-8 -> 1007
    let mut w = Ws::connect(&app);
    w.read_json();
    w.send_frame(1, true, &[0xff, 0xfe, 0x00]);
    w.s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    expect_close_logged(&app, &mut w, 1007);

    // message over 4096 bytes -> 1009
    let mut w = Ws::connect(&app);
    w.read_json();
    w.send_text(&"a".repeat(5000));
    w.s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    expect_close_logged(&app, &mut w, 1009);
}

#[test]
fn ws_fragmented_with_control_between() {
    let app = App::start();
    let mut w = Ws::connect(&app);
    w.read_json(); // hello
    // first fragment
    w.send_frame(1, false, b"{\"sub");
    // control frame between pieces must be accepted and answered
    w.send_ping(b"abc");
    let (op, _, p) = w.read_frame();
    assert_eq!(op, 10, "ping must be answered with pong");
    assert_eq!(p, b"abc", "pong payload must match ping payload");
    // continuation completes the message
    w.send_frame(0, true, b"\":\"t\"}");
    let ack = w.read_json();
    assert_eq!(ack["sub"].as_str().unwrap(), "t");
    assert_eq!(pub_msg(&app, "t", "1"), 1);
    assert_eq!(w.next_data(), ("t".into(), 1));
}

#[test]
fn ws_ping_and_close() {
    let app = App::start();
    let mut w = Ws::connect(&app);
    w.read_json(); // hello
    w.send_ping(b"xyz");
    let (op, _, p) = w.read_frame();
    assert_eq!(op, 10);
    assert_eq!(p, b"xyz");
    w.send_close(1000);
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        w.s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        expect_close(&mut w, 1000);
    }));
    if r.is_err() {
        panic!("close echo failed; server log:\n{}", app.server_log());
    }
}

#[test]
fn slow_client_gets_1013_healthy_survives() {
    let app = App::start();

    // slow client: subscribes, then never reads
    let mut slow = Ws::connect(&app);
    slow.read_json();
    slow.send_text("{\"sub\":\"slow\"}");

    // healthy client: subscribes and keeps reading
    let mut good = Ws::connect(&app);
    good.read_json();
    good.send_text("{\"sub\":\"slow\"}");
    good.read_json(); // sub ack

    let data = "a".repeat(1024);
    for _ in 0..1500 {
        pub_msg(&app, "slow", &data);
    }

    // the slow client: gap-free prefix, then close 1013
    slow.s.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    let mut got_data = 0u64;
    loop {
        let (op, _, p) = slow.read_frame();
        if op == 8 {
            assert_eq!(close_code(&p), 1013, "slow close code (after {got_data} data frames)");
            break;
        }
        assert_eq!(op, 1, "slow client: opcode {op}");
        got_data += 1;
    }

    // the healthy client received every message, in order, and lives on
    good.s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    for n in 1..=1500u64 {
        assert_eq!(good.next_data(), ("slow".into(), n));
    }
    // still open: a new message arrives as text, not a close
    pub_msg(&app, "slow", "tail");
    assert_eq!(good.next_data(), ("slow".into(), 1501));

    let (_c, dropped) = stats(&app);
    assert_eq!(dropped, 1);
}

#[test]
fn stats_counts_clients() {
    let app = App::start();
    let w1 = Ws::connect(&app);
    let w2 = Ws::connect(&app);
    let w3 = Ws::connect(&app);
    let (c, _d) = stats(&app);
    assert_eq!(c, 3);
    drop(w1);
    drop(w3);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let (c, _) = stats(&app);
        if c == 1 {
            break;
        }
        assert!(Instant::now() < deadline, "dead clients not freed");
        std::thread::sleep(Duration::from_millis(50));
    }
    drop(w2);
}

#[test]
fn concurrent_publishers_keep_order() {
    let app = App::start();
    let mut w = Ws::connect(&app);
    w.read_json(); // hello
    for p in 0..16 {
        w.send_text(&format!("{{\"sub\":\"p{p}\"}}"));
        let ack = w.read_json();
        assert_eq!(ack["last"].as_u64().unwrap(), 0);
    }

    let port = app.port;
    let handles: Vec<_> = (0..16)
        .map(|p| {
            std::thread::spawn(move || {
                for i in 0..500 {
                    let body = format!("{{\"topic\":\"p{p}\",\"data\":\"m{i}\"}}");
                    let req = format!(
                        "POST /publish HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
                    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    s.write_all(req.as_bytes()).unwrap();
                    let mut buf = Vec::new();
                    s.read_to_end(&mut buf).unwrap();
                    let text = String::from_utf8_lossy(&buf).into_owned();
                    assert!(text.starts_with("HTTP/1.1 200"), "publish failed: {text}");
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }

    w.s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let mut last = [0u64; 16];
    for _ in 0..8000 {
        let (topic, n) = w.next_data();
        let p: usize = topic[1..].parse().unwrap();
        assert_eq!(n, last[p] + 1, "topic {topic} out of order: got {n} after {}", last[p]);
        last[p] = n;
    }
    assert!(last.iter().all(|&x| x == 500));
}

#[test]
fn sigterm_closes_with_1001_and_exits_0() {
    let mut app = App::start();
    let mut w1 = Ws::connect(&app);
    w1.read_json();
    let mut w2 = Ws::connect(&app);
    w2.read_json();

    let pid = app.child.id().to_string();
    let st = Command::new("kill").args(["-TERM", &pid]).status().unwrap();
    assert!(st.success(), "kill -TERM failed");

    for w in [&mut w1, &mut w2] {
        w.s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let (op, _, p) = w.read_frame();
        assert_eq!(op, 8, "expected close frame, got opcode {op}");
        assert_eq!(close_code(&p), 1001);
    }
    let status = app.child.wait().unwrap();
    assert!(status.success(), "exit status: {status}");
}
