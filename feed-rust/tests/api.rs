// Integration tests: run the real binary like the scorer does.
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

fn tmpdir(tag: &str) -> PathBuf {
    static C: AtomicU32 = AtomicU32::new(0);
    let p = std::env::temp_dir().join(format!(
        "feedrust_{}_{}_{}",
        tag,
        std::process::id(),
        C.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn wait_ready(port: u16, ms: u64) -> bool {
    let end = Instant::now() + Duration::from_millis(ms);
    while Instant::now() < end {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    false
}

fn spawn_server(dir: &Path) -> (Child, u16) {
    for _ in 0..20 {
        let port = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let mut child = Command::new(env!("CARGO_BIN_EXE_app"))
            .env("PORT", port.to_string())
            .env("DATA_DIR", dir)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        if wait_ready(port, 3000) && child.try_wait().unwrap().is_none() {
            return (child, port);
        }
        let _ = child.kill();
        let _ = child.wait();
        std::thread::sleep(Duration::from_millis(30));
    }
    panic!("could not start server");
}

fn request_raw(port: u16, method: &str, path: &str, body: Option<&str>) -> (u16, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(45))).unwrap();
    let mut head = format!("{} {} HTTP/1.1\r\nHost: x\r\n", method, path);
    match body {
        Some(b) => {
            head.push_str(&format!("Content-Length: {}\r\nConnection: close\r\n\r\n", b.len()));
            s.write_all(head.as_bytes()).unwrap();
            s.write_all(b.as_bytes()).unwrap();
        }
        None => {
            head.push_str("Connection: close\r\n\r\n");
            s.write_all(head.as_bytes()).unwrap();
        }
    }
    let mut v = Vec::new();
    s.read_to_end(&mut v).unwrap();
    let t = String::from_utf8_lossy(&v).into_owned();
    let code: u16 = t
        .split_whitespace()
        .nth(1)
        .unwrap_or("")
        .parse()
        .unwrap_or_else(|_| panic!("bad status line: {:?}", &t[..t.len().min(60)]));
    let body = t.splitn(2, "\r\n\r\n").nth(1).unwrap_or("").to_string();
    (code, body)
}

fn get(port: u16, path: &str) -> (u16, String) {
    request_raw(port, "GET", path, None)
}

fn post(port: u16, path: &str, body: &str) -> (u16, String) {
    request_raw(port, "POST", path, Some(body))
}

fn put(port: u16, id: &str, data: &str, key: &str) -> (u16, String) {
    post(port, "/put", &format!("{{\"id\":\"{}\",\"data\":\"{}\",\"key\":\"{}\"}}", id, data, key))
}

fn remove(port: u16, id: &str, key: &str) -> (u16, String) {
    post(port, "/remove", &format!("{{\"id\":\"{}\",\"key\":\"{}\"}}", id, key))
}

// --- tiny JSON helpers (tests use ASCII only) ---
fn jnums(s: &str, key: &str) -> Vec<u64> {
    let pat = format!("\"{}\":", key);
    let mut out = Vec::new();
    let mut idx = 0;
    while let Some(p) = s[idx..].find(&pat) {
        let start = idx + p + pat.len();
        let mut end = start;
        let b = s.as_bytes();
        while end < b.len() && b[end].is_ascii_digit() {
            end += 1;
        }
        if end > start {
            out.push(s[start..end].parse().unwrap());
        }
        idx = end;
    }
    out
}

fn jstr(s: &str, key: &str) -> Option<String> {
    let pat = format!("\"{}\":\"", key);
    let p = s.find(&pat)? + pat.len();
    let b = s.as_bytes();
    let mut raw: Vec<u8> = Vec::new();
    let mut i = p;
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            match b[i + 1] {
                b'"' => raw.push(b'"'),
                b'\\' => raw.push(b'\\'),
                b'n' => raw.push(b'\n'),
                b't' => raw.push(b'\t'),
                b'r' => raw.push(b'\r'),
                c => raw.push(c),
            }
            i += 2;
            continue;
        }
        if b[i] == b'"' {
            break;
        }
        raw.push(b[i]);
        i += 1;
    }
    Some(String::from_utf8(raw).ok()?)
}

fn n_changes(s: &str) -> usize {
    s.matches("\"op\":").count()
}

fn last_of(s: &str) -> u64 {
    *jnums(s, "last").last().unwrap()
}

#[test]
fn basic_put_since() {
    let d = tmpdir("basic");
    let (mut c, p) = spawn_server(&d);
    assert_eq!(get(p, "/since?n=0").0, 200);
    let (code, body) = get(p, "/since?n=0");
    assert_eq!(code, 200);
    assert_eq!(last_of(&body), 0);
    assert_eq!(n_changes(&body), 0);

    let (code, body) = put(p, "id1", "hello", "k1");
    assert_eq!(code, 200);
    assert_eq!(jnums(&body, "n"), vec![1]);
    let (code, body) = put(p, "id2", "", "k2");
    assert_eq!(code, 200);
    assert_eq!(jnums(&body, "n"), vec![2]);

    let (code, body) = get(p, "/since?n=0");
    assert_eq!(code, 200);
    assert_eq!(n_changes(&body), 2);
    assert_eq!(last_of(&body), 2);
    assert_eq!(jnums(&body, "n"), vec![1, 2]);
    assert_eq!(jstr(&body, "id"), Some("id1".into()));

    // only above n
    let (code, body) = get(p, "/since?n=1");
    assert_eq!(code, 200);
    assert_eq!(n_changes(&body), 1);
    assert_eq!(jnums(&body, "n"), vec![2]);

    // limit
    let (code, body) = get(p, "/since?n=0&limit=1");
    assert_eq!(code, 200);
    assert_eq!(n_changes(&body), 1);
    assert_eq!(last_of(&body), 2);
    c.kill().unwrap();
    c.wait().unwrap();
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn since_errors() {
    let d = tmpdir("sincerr");
    let (mut c, p) = spawn_server(&d);
    put(p, "id1", "x", "k1");
    assert_eq!(get(p, "/since").0, 400);              // n required
    assert_eq!(get(p, "/since?").0, 400);
    assert_eq!(get(p, "/since?n=").0, 400);
    assert_eq!(get(p, "/since?n=abc").0, 400);
    assert_eq!(get(p, "/since?n=-1").0, 400);
    assert_eq!(get(p, "/since?n=1&limit=0").0, 400);
    assert_eq!(get(p, "/since?n=1&limit=1001").0, 400);
    assert_eq!(get(p, "/since?n=1&wait_ms=30001").0, 400);
    assert_eq!(get(p, "/since?n=1&bogus=2").0, 400);
    assert_eq!(get(p, "/since?n=1").0, 200);          // n == last is fine
    assert_eq!(get(p, "/since?n=2").0, 410);          // above highest, at once
    let t0 = Instant::now();
    assert_eq!(get(p, "/since?n=3&wait_ms=5000").0, 410); // still at once
    assert!(Instant::now() - t0 < Duration::from_secs(2));
    // valid bounds
    assert_eq!(get(p, "/since?n=1&limit=1000&wait_ms=0").0, 200);
    c.kill().unwrap();
    c.wait().unwrap();
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn http_errors() {
    let d = tmpdir("httperr");
    let (mut c, p) = spawn_server(&d);
    assert_eq!(get(p, "/nope").0, 404);
    assert_eq!(post(p, "/nope", "{}").0, 404);
    assert_eq!(get(p, "/put").0, 405);
    assert_eq!(get(p, "/remove").0, 405);
    assert_eq!(post(p, "/since", "{}").0, 405);
    assert_eq!(post(p, "/put", "not json").0, 400);
    assert_eq!(post(p, "/put", "{\"id\":\"a\"}").0, 400); // missing fields
    assert_eq!(post(p, "/put", "{\"id\":\"a\",\"data\":\"b\",\"key\":\"c\",\"x\":\"d\"}").0, 400); // extra
    assert_eq!(post(p, "/put", "{\"id\":\"\",\"data\":\"b\",\"key\":\"c\"}").0, 400); // empty id
    assert_eq!(post(p, "/put", "{\"id\":\"a\",\"data\":\"b\",\"key\":\"\"}").0, 400); // empty key
    assert_eq!(post(p, "/put", "{\"id\":5,\"data\":\"b\",\"key\":\"c\"}").0, 400); // wrong type
    let long_id = "x".repeat(201);
    assert_eq!(post(p, "/put", &format!("{{\"id\":\"{}\",\"data\":\"b\",\"key\":\"c\"}}", long_id)).0, 400);
    let big = "y".repeat(32769);
    assert_eq!(post(p, "/put", &format!("{{\"id\":\"a\",\"data\":\"{}\",\"key\":\"c\"}}", big)).0, 413);
    let ok = "z".repeat(32768);
    assert_eq!(post(p, "/put", &format!("{{\"id\":\"a\",\"data\":\"{}\",\"key\":\"c\"}}", ok)).0, 200);
    // after all those failures the feed holds just the one ok put
    assert_eq!(last_of(&get(p, "/since?n=0").1), 1);
    c.kill().unwrap();
    c.wait().unwrap();
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn idempotent_keys() {
    let d = tmpdir("idem");
    let (mut c, p) = spawn_server(&d);
    let (_, b) = put(p, "id1", "v1", "kx");
    let n1 = jnums(&b, "n")[0];
    let (code, b) = put(p, "id1", "v1", "kx"); // retry
    assert_eq!(code, 200);
    assert_eq!(jnums(&b, "n"), vec![n1]);
    assert_eq!(last_of(&get(p, "/since?n=0").1), n1); // nothing added
    let (code, _) = put(p, "id1", "v2", "kx"); // same key other data
    assert_eq!(code, 409);
    let (code, _) = put(p, "id9", "v1", "kx"); // same key other id
    assert_eq!(code, 409);
    // different key is fine and advances by 1
    let (_, b) = put(p, "id1", "v3", "kx2");
    assert_eq!(jnums(&b, "n"), vec![n1 + 1]);
    c.kill().unwrap();
    c.wait().unwrap();
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn remove_flow() {
    let d = tmpdir("rm");
    let (mut c, p) = spawn_server(&d);
    // 404 first, key not consumed
    let (code, _) = remove(p, "ghost", "kr");
    assert_eq!(code, 404);
    assert_eq!(last_of(&get(p, "/since?n=0").1), 0);
    let (_, b) = put(p, "id1", "v", "kp");
    let n1 = jnums(&b, "n")[0];
    let (code, b) = remove(p, "id1", "kr");
    assert_eq!(code, 200);
    let n2 = jnums(&b, "n")[0];
    assert_eq!(n2, n1 + 1);
    let (_, body) = get(p, "/since?n=1");
    assert_eq!(n_changes(&body), 1);
    // remove body has no data field
    assert!(!body.contains("\"data\""));
    // second remove: gone -> 404, but...
    let (code, _) = remove(p, "id1", "kr2");
    assert_eq!(code, 404);
    // ...same key same request replays the stored answer
    let (code, b) = remove(p, "id1", "kr");
    assert_eq!(code, 200);
    assert_eq!(jnums(&b, "n"), vec![n2]);
    // key of first remove is now used: other request with it -> 409
    let (code, _) = put(p, "id1", "v", "kr");
    assert_eq!(code, 409);
    c.kill().unwrap();
    c.wait().unwrap();
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn persistence_restart() {
    let d = tmpdir("persist");
    let (mut c, p) = spawn_server(&d);
    let (_, b) = put(p, "id1", "hello world", "k1");
    let n1 = jnums(&b, "n")[0];
    let (_, b) = put(p, "id2", "second", "k2");
    let n2 = jnums(&b, "n")[0];
    remove(p, "id1", "k3");
    // kill like power cut
    c.kill().unwrap();
    c.wait().unwrap();
    // restart, possibly another port, same folder
    let (mut c2, p2) = spawn_server(&d);
    let (code, body) = get(p2, "/since?n=0");
    assert_eq!(code, 200);
    assert_eq!(last_of(&body), n2 + 1);
    assert_eq!(jnums(&body, "n"), vec![n1, n2, n2 + 1]);
    assert_eq!(jstr(&body, "data"), Some("hello world".into()));
    // keys survive restart
    let (code, b) = put(p2, "id1", "hello world", "k1");
    assert_eq!(code, 200);
    assert_eq!(jnums(&b, "n"), vec![n1]);
    assert_eq!(post(p2, "/put", "{\"id\":\"id1\",\"data\":\"zzz\",\"key\":\"k1\"}").0, 409);
    // writing continues, numbers rise by exactly 1
    let (code, b) = put(p2, "id3", "third", "k4");
    assert_eq!(code, 200);
    assert_eq!(jnums(&b, "n"), vec![n2 + 2]);
    c2.kill().unwrap();
    c2.wait().unwrap();
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn torn_tail_is_truncated() {
    let d = tmpdir("torn");
    let (mut c, p) = spawn_server(&d);
    put(p, "id1", "one", "k1");
    let (_, b) = put(p, "id2", "two", "k2");
    let n2 = jnums(&b, "n")[0];
    c.kill().unwrap();
    c.wait().unwrap();
    // simulate a half-written record at the tail
    let mut f = OpenOptions::new().append(true).open(d.join("feed.log")).unwrap();
    f.write_all(&[0x40, 0, 0, 0, 9, 9, 9, 9, b'x', b'y', b'z']).unwrap();
    f.flush().unwrap();
    drop(f);
    let (mut c2, p2) = spawn_server(&d);
    let (_, body) = get(p2, "/since?n=0");
    assert_eq!(last_of(&body), n2);
    assert_eq!(n_changes(&body), 2);
    // and a new write lands on the next number with no gap
    let (code, b) = put(p2, "id3", "three", "k3");
    assert_eq!(code, 200);
    assert_eq!(jnums(&b, "n"), vec![n2 + 1]);
    c2.kill().unwrap();
    c2.wait().unwrap();
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn wait_returns_on_change() {
    let d = tmpdir("wait1");
    let (mut c, p) = spawn_server(&d);
    let t = std::thread::spawn(move || {
        let t0 = Instant::now();
        let r = request_raw(p, "GET", "/since?n=0&wait_ms=8000", None);
        (r, t0.elapsed())
    });
    std::thread::sleep(Duration::from_millis(200));
    put(p, "id1", "late", "k1");
    let ((code, body), el) = t.join().unwrap();
    assert_eq!(code, 200);
    assert_eq!(n_changes(&body), 1);
    assert_eq!(jstr(&body, "data"), Some("late".into()));
    assert!(el < Duration::from_secs(4), "returned in {:?}", el);
    c.kill().unwrap();
    c.wait().unwrap();
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn wait_times_out() {
    let d = tmpdir("wait2");
    let (mut c, p) = spawn_server(&d);
    let t0 = Instant::now();
    let (code, body) = get(p, "/since?n=0&wait_ms=500");
    let el = t0.elapsed();
    assert_eq!(code, 200);
    assert_eq!(n_changes(&body), 0);
    assert!(el >= Duration::from_millis(400), "waited {:?}", el);
    c.kill().unwrap();
    c.wait().unwrap();
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn many_waiters_and_writers() {
    let d = tmpdir("many");
    let (mut c, p) = spawn_server(&d);
    // 150 readers waiting at once
    let mut hs = Vec::new();
    for _ in 0..150 {
        let h = std::thread::spawn(move || {
            let (code, _) = request_raw(p, "GET", "/since?n=0&wait_ms=2500", None);
            code
        });
        hs.push(h);
        std::thread::sleep(Duration::from_millis(2));
    }
    std::thread::sleep(Duration::from_millis(250));
    // 16 writers x ~7 puts concurrently
    let mut whs = Vec::new();
    for wi in 0..16 {
        let h = std::thread::spawn(move || {
            let mut ns = Vec::new();
            for k in 0..7 {
                let (code, b) = put(p, &format!("w{}-{}", wi, k), "d", &format!("wk{}-{}", wi, k));
                assert_eq!(code, 200);
                ns.push(jnums(&b, "n")[0]);
            }
            ns
        });
        whs.push(h);
    }
    let codes: Vec<u16> = hs.into_iter().map(|h| h.join().unwrap()).collect();
    assert!(codes.iter().all(|&c| c == 200), "waiter codes {:?}", codes);
    let mut all: Vec<u64> = whs.into_iter().flat_map(|h| h.join().unwrap()).collect();
    all.sort();
    all.dedup();
    assert_eq!(all.len(), 16 * 7);
    assert_eq!(all.first().unwrap(), &1);
    assert_eq!(*all.last().unwrap(), (16 * 7) as u64);
    // no gaps: a full read sees every n exactly once
    let mut seen = 0u64;
    let mut n = 0u64;
    loop {
        let (_, body) = get(p, &format!("/since?n={}&limit=1000", n));
        let ns = jnums(&body, "n");
        if ns.is_empty() {
            break;
        }
        for x in ns {
            seen += 1;
            assert_eq!(x, seen);
            n = x;
        }
    }
    assert_eq!(seen, 112);
    c.kill().unwrap();
    c.wait().unwrap();
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn escaping_roundtrip() {
    let d = tmpdir("esc");
    let (mut c, p) = spawn_server(&d);
    // raw body with escapes; server must decode then re-encode correctly
    let (code, _) = post(p, "/put", "{\"id\":\"a\\\"b\",\"data\":\"tab\\there\\nnl\",\"key\":\"k\"}");
    assert_eq!(code, 200);
    let (_, body) = get(p, "/since?n=0");
    assert_eq!(jstr(&body, "id"), Some("a\"b".into()));
    assert_eq!(jstr(&body, "data"), Some("tab\there\nnl".into()));
    // utf-8 passthrough
    put(p, "uni", "héllo 🌍 ok", "ku");
    let (_, body) = get(p, "/since?n=1");
    assert_eq!(jstr(&body, "data"), Some("héllo 🌍 ok".into()));
    c.kill().unwrap();
    c.wait().unwrap();
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn since_reader_consistency() {
    // a reader that saw n never later sees <= n
    let d = tmpdir("consist");
    let (mut c, p) = spawn_server(&d);
    let mut n = 0u64;
    for i in 0..40 {
        let (code, b) = put(p, &format!("id{}", i), "x", &format!("k{}", i));
        assert_eq!(code, 200);
        let nn = jnums(&b, "n")[0];
        assert_eq!(nn, n + 1);
        n = nn;
        if i % 7 == 0 {
            let (_, body) = get(p, &format!("/since?n={}", n - 1));
            for x in jnums(&body, "n") {
                assert!(x >= n);
            }
        }
    }
    c.kill().unwrap();
    c.wait().unwrap();
    let _ = std::fs::remove_dir_all(&d);
}
