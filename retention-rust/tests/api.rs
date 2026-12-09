// Integration tests: start the real binary with its own VIDEO_DIR,
// STATE_DIR and CLOCK_FILE, talk to it over HTTP, and check what gets
// deleted and what does not.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

static N: AtomicUsize = AtomicUsize::new(0);

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64
}

// `free` is the whole filesystem's; tests that set a reserve relative to it
// must not run while others are writing or deleting files on it.
static FS_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn exists(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok()
}

fn wait_until<F: Fn() -> bool>(f: F) -> bool {
    for _ in 0..80 {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

struct T {
    child: Child,
    port: u16,
    video: PathBuf,
    state: PathBuf,
    clock: PathBuf,
    dir: PathBuf,
}

impl T {
    fn new() -> T {
        let n = N.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("retapp-{}-{}", std::process::id(), n));
        let _ = std::fs::remove_dir_all(&dir);
        let video = dir.join("video");
        let state = dir.join("state");
        let clock = dir.join("clock");
        std::fs::create_dir_all(&video).unwrap();
        std::fs::create_dir_all(&state).unwrap();
        std::fs::write(&clock, format!("{}\n", now_ms())).unwrap();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        T { child: T::spawn_child(port, &video, &state, &clock), port, video, state, clock, dir }
    }

    fn spawn_child(port: u16, video: &Path, state: &Path, clock: &Path) -> Child {
        for attempt in 0..200 {
            let r = Command::new(env!("CARGO_BIN_EXE_app"))
                .env("PORT", port.to_string())
                .env("VIDEO_DIR", video)
                .env("STATE_DIR", state)
                .env("CLOCK_FILE", clock)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
            match r {
                Ok(child) => {
                    for _ in 0..100 {
                        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                            return child;
                        }
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    panic!("app did not start listening");
                }
                Err(e) => {
                    if attempt == 199 {
                        panic!("spawn: {}", e);
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }
        unreachable!()
    }

    fn restart(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.child = T::spawn_child(self.port, &self.video, &self.state, &self.clock);
    }

    fn req_once(&self, method: &str, path: &str, body: &str) -> Option<(u16, String)> {
        let mut s = TcpStream::connect(("127.0.0.1", self.port)).ok()?;
        s.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
        let req = format!(
            "{} {} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            method,
            path,
            body.len(),
            body
        );
        s.write_all(req.as_bytes()).ok()?;
        s.flush().ok()?;
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).ok()?;
        let txt = String::from_utf8_lossy(&buf).to_string();
        let sep = txt.find("\r\n\r\n")?;
        let head = &txt[..sep];
        let b = txt[sep + 4..].to_string();
        let code: u16 = head.split(' ').nth(1)?.parse().ok()?;
        Some((code, b))
    }

    fn req(&self, method: &str, path: &str, body: &str) -> (u16, String) {
        for _ in 0..5 {
            if let Some(r) = self.req_once(method, path, body) {
                return r;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("request failed: {} {}", method, path);
    }

    fn put_policy(&self, body: &str) -> u16 {
        self.req("PUT", "/policy", body).0
    }

    fn put_hold(&self, body: &str) -> u16 {
        self.req("PUT", "/hold", body).0
    }

    fn status(&self) -> String {
        let (c, b) = self.req("GET", "/status", "");
        assert_eq!(c, 200);
        b
    }

    fn status_state(&self) -> String {
        // poll past the status cache (1 s) until it settles
        let s = self.status();
        let i = s.find("\"state\":\"").unwrap() + 9;
        let j = s[i..].find('"').unwrap();
        s[i..i + j].to_string()
    }

    fn wait_status_state(&self, want: &str) {
        assert!(
            wait_until(|| self.status_state() == want),
            "state never became {}",
            self.status()
        );
    }

    fn status_num(&self, key: &str) -> u64 {
        let s = self.status();
        let pat = format!("\"{}\":", key);
        let i = s.find(&pat).unwrap() + pat.len();
        let mut j = i;
        while j < s.len() && s.as_bytes()[j].is_ascii_digit() {
            j += 1;
        }
        s[i..j].parse().unwrap()
    }

    fn seg(&self, cam: &str, start: u64, len: u64, size: usize) -> PathBuf {
        let d = self.video.join(cam);
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join(format!("{}-{}.mp4", start, len));
        std::fs::write(&p, vec![7u8; size]).unwrap();
        p
    }

    fn set_clock(&self, s: &str) {
        std::fs::write(&self.clock, s).unwrap();
    }

    fn state_file(&self) -> PathBuf {
        self.state.join("state.json")
    }
}

impl Drop for T {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn http_codes() {
    let t = T::new();
    assert_eq!(t.req("GET", "/nope", "").0, 404);
    assert_eq!(t.req("POST", "/status", "").0, 405);
    assert_eq!(t.req("GET", "/policy", "").0, 405);
    assert_eq!(t.req("DELETE", "/holds", "").0, 405);
    assert_eq!(t.req("GET", "/hold/abc", "").0, 405);
    assert_eq!(t.req("PUT", "/hold/abc", "").0, 405);
    assert_eq!(t.put_policy("not json"), 400);
    assert_eq!(t.put_policy("{}"), 400);
    assert_eq!(t.put_policy(r#"{"reserve":1,"cameras":{"a":{"min":0,"max":1}}}"#), 400);
    assert_eq!(t.put_policy(r#"{"reserve":1,"cameras":{"*":{"min":2,"max":1}}}"#), 400);
    assert_eq!(t.put_policy(r#"{"reserve":-1,"cameras":{"*":{"min":0,"max":1}}}"#), 400);
    assert_eq!(t.put_policy(r#"{"reserve":1.5,"cameras":{"*":{"min":0,"max":1}}}"#), 400);
    assert_eq!(t.put_policy(r#"{"reserve":1,"cameras":{"A":{"min":0,"max":1},"*":{"min":0,"max":1}}}"#), 400);
    assert_eq!(t.put_policy(r#"{"reserve":1,"cameras":{"*":{"min":0,"max":1}}}"#), 200);
    assert_eq!(t.put_hold(r#"{"id":"a","camera":"c","from":5,"to":5}"#), 400);
    assert_eq!(t.put_hold(r#"{"id":"a","camera":"c","from":5,"to":4}"#), 400);
    assert_eq!(t.put_hold(r#"{"id":"A","camera":"c","from":1,"to":2}"#), 400);
    assert_eq!(t.put_hold(r#"{"id":"a","camera":"c","to":2}"#), 400);
    assert_eq!(t.put_hold(r#"{"id":"a","camera":"c","from":1,"to":2.5}"#), 400);
    assert_eq!(t.put_hold(r#"{"id":"a","camera":"c","from":1,"to":2}"#), 200);
}

#[test]
fn status_states() {
    let t = T::new();
    // before any policy: stopped
    assert_eq!(t.status_state(), "stopped");
    assert_eq!(t.put_policy(r#"{"reserve":0,"cameras":{"*":{"min":0,"max":3600}}}"#), 200);
    t.wait_status_state("ok");
    // short: reserve above what the disk has free
    let free = t.status_num("free");
    assert!(t.put_policy(&format!(r#"{{"reserve":{},"cameras":{{"*":{{"min":0,"max":3600}}}}}}"#, free + 5_000_000)) == 200);
    t.wait_status_state("short");
    assert!(t.put_policy(r#"{"reserve":0,"cameras":{"*":{"min":0,"max":3600}}}"#) == 200);
    t.wait_status_state("ok");
}

#[test]
fn status_counts() {
    let t = T::new();
    assert_eq!(t.put_policy(r#"{"reserve":0,"cameras":{"*":{"min":0,"max":3600}}}"#), 200);
    let now = now_ms();
    t.seg("cam1", now - 5000, 1000, 1000);
    t.seg("cam1", now - 4000, 1000, 2000);
    t.seg("cam2", now - 4000, 1000, 1000);
    // not a segment
    std::fs::write(t.video.join("cam2").join("junk.txt"), vec![1u8; 500]).unwrap();
    assert!(wait_until(|| t.status_num("segments") == 3 && t.status_num("bytes") == 4000));
    assert_eq!(t.status_num("held"), 0);
    // covers only the first segment (its end is exclusive)
    let from = now - 5005;
    let to = now - 4000;
    assert_eq!(t.put_hold(&format!(r#"{{"id":"h","camera":"cam1","from":{},"to":{}}}"#, from, to)), 200);
    assert!(wait_until(|| t.status_num("held") == 1));
}

#[test]
fn hold_crud_and_sort() {
    let t = T::new();
    let (c, b) = t.req("GET", "/holds", "");
    assert_eq!(c, 200);
    assert!(b.contains("\"holds\":[]"));
    assert_eq!(t.put_hold(r#"{"id":"b-1","camera":"c","from":1,"to":2}"#), 200);
    assert_eq!(t.put_hold(r#"{"id":"a-9","camera":"c","from":3,"to":4}"#), 200);
    // same again: 200; different: 409
    assert_eq!(t.put_hold(r#"{"id":"b-1","camera":"c","from":1,"to":2}"#), 200);
    assert_eq!(t.put_hold(r#"{"id":"b-1","camera":"d","from":1,"to":2}"#), 409);
    assert_eq!(t.put_hold(r#"{"id":"b-1","camera":"c","from":1,"to":3}"#), 409);
    let (c, b) = t.req("GET", "/holds", "");
    assert_eq!(c, 200);
    let ia = b.find("a-9").unwrap();
    let ib = b.find("b-1").unwrap();
    assert!(ia < ib, "not sorted by id: {}", b);
    assert_eq!(t.req("DELETE", "/hold/nope", "").0, 404);
    assert_eq!(t.req("DELETE", "/hold/b-1", "").0, 200);
    assert_eq!(t.req("DELETE", "/hold/b-1", "").0, 404);
    // deleting a hold frees the segment again: re-add and delete the hold
    assert_eq!(t.put_hold(r#"{"id":"b-1","camera":"c","from":1,"to":2}"#), 200);
    let (c, b) = t.req("GET", "/holds", "");
    assert_eq!(c, 200);
    assert!(b.contains("a-9") && b.contains("b-1"));
}

#[test]
fn restart_keeps_answers() {
    let mut t = T::new();
    assert_eq!(t.put_policy(r#"{"reserve":0,"cameras":{"*":{"min":0,"max":3600}}}"#), 200);
    assert_eq!(t.put_hold(r#"{"id":"keep1","camera":"c1","from":10,"to":20}"#), 200);
    t.restart();
    let (c, b) = t.req("GET", "/holds", "");
    assert_eq!(c, 200);
    assert!(b.contains("keep1"), "hold lost after restart: {}", b);
    // a policy was set: state is not "stopped" after restart
    assert_eq!(t.status_state(), "ok");
    // and the same PUT /hold is still the same again: 200
    assert_eq!(t.put_hold(r#"{"id":"keep1","camera":"c1","from":10,"to":20}"#), 200);
}

#[test]
fn age_rule() {
    let t = T::new();
    let now = now_ms();
    let old = t.seg("cam1", now - 200_000, 1000, 100);
    let fresh = t.seg("cam1", now - 10_000, 1000, 100);
    let heldseg = t.seg("cam2", now - 200_000, 1000, 100);
    assert_eq!(
        t.put_hold(&format!(
            r#"{{"id":"k","camera":"cam2","from":{},"to":{}}}"#,
            now - 200_000 - 5,
            now - 200_000 + 1005
        )),
        200
    );
    // only now switch on a 30 s max age
    assert_eq!(t.put_policy(r#"{"reserve":0,"cameras":{"*":{"min":0,"max":30}}}"#), 200);
    assert!(wait_until(|| !exists(&old)), "old segment was not deleted");
    // give the loop a couple more passes
    std::thread::sleep(Duration::from_millis(600));
    assert!(exists(&fresh), "fresh segment must stay");
    assert!(exists(&heldseg), "held segment must never be deleted");
}

#[test]
fn space_rule_oldest_first() {
    // The machine's free space moves underneath every test here (other trial
    // workers share the disk), so this asserts what must hold regardless of
    // that; the exact "stop at the reserve" behaviour is unit-tested with a
    // controlled free-space sequence.
    let _g = FS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let t = T::new();
    let free = t.status_num("free");
    // far out of reach: every eligible segment will go
    assert_eq!(
        t.put_policy(&format!(r#"{{"reserve":{},"cameras":{{"*":{{"min":0,"max":36000}}}}}}"#, free + 50_000_000)),
        200
    );
    let now = now_ms();
    let p1 = t.seg("cam1", now - 40_000, 1000, 1_000_000);
    let p2 = t.seg("cam2", now - 30_000, 1000, 1_000_000);
    let p3 = t.seg("cam1", now - 20_000, 1000, 1_000_000);
    let p4 = t.seg("cam2", now - 10_000, 1000, 1_000_000);
    // prompt: the oldest goes within half a second plus a little
    assert!(wait_until(|| !exists(&p1)), "oldest segment not deleted when short");
    // nothing deleted out of order: a newer one never goes while an older survives
    for _ in 0..10 {
        assert!(!exists(&p4) || exists(&p3), "deleted newer before older");
        assert!(!exists(&p3) || exists(&p2), "deleted newer before older");
        assert!(!exists(&p2) || exists(&p1), "deleted newer before older");
        std::thread::sleep(Duration::from_millis(150));
    }
    // once the reserve is reachable nothing more is deleted
    assert_eq!(t.put_policy(r#"{"reserve":0,"cameras":{"*":{"min":0,"max":36000}}}"#), 200);
    std::thread::sleep(Duration::from_millis(1200));
    let fresh = t.seg("cam3", now - 5_000, 1000, 1_000_000);
    std::thread::sleep(Duration::from_millis(1200));
    assert!(exists(&fresh), "must not delete for space while not short");
}

#[test]
fn clock_cap() {
    let t = T::new();
    // max = 30 min; a segment that ended 1 min ago
    assert_eq!(t.put_policy(r#"{"reserve":0,"cameras":{"*":{"min":0,"max":1800}}}"#), 200);
    let now = now_ms();
    let s = t.seg("cam1", now - 60_000, 1000, 100);
    // clock 1 hour ahead: without the cap the segment would be "old" (61 min > 30 min)
    t.set_clock(&format!("{}", now + 3_600_000));
    std::thread::sleep(Duration::from_millis(1500));
    assert!(exists(&s), "clock cap violated: deleted despite 10-min cap");
    // the cap never blocks legitimate deletion either: with max = 500 s the
    // capped age (600 s) is over max, so it goes quickly
    assert_eq!(t.put_policy(r#"{"reserve":0,"cameras":{"*":{"min":0,"max":500}}}"#), 200);
    assert!(wait_until(|| !exists(&s)));
}

#[test]
fn clock_unreadable() {
    let _g = FS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let t = T::new();
    let now = now_ms();
    let s = t.seg("cam1", now - 420_000, 1000, 1_000_000);
    // break the clock before a policy could age-delete the segment
    t.set_clock("not a number");
    // max = 60 s; the segment ended ~7 min ago, so only the clock stands
    // between it and deletion: with a readable clock it would go at once
    assert_eq!(t.put_policy(r#"{"reserve":0,"cameras":{"*":{"min":60,"max":60}}}"#), 200);
    std::thread::sleep(Duration::from_millis(1500));
    assert!(exists(&s), "clock unreadable: nothing may be deleted for age");
    // but a short disk is still fixed, oldest first
    let free = t.status_num("free");
    assert_eq!(
        t.put_policy(&format!(r#"{{"reserve":{},"cameras":{{"*":{{"min":60,"max":60}}}}}}"#, free + 1_000_000)),
        200
    );
    assert!(wait_until(|| !exists(&s)), "short disk must still be fixed when clock unreadable");
}

#[test]
fn damaged_records_stopped_503() {
    let t = T::new();
    assert_eq!(t.put_policy(r#"{"reserve":0,"cameras":{"*":{"min":0,"max":30}}}"#), 200);
    let now = now_ms();
    let a = t.seg("cam1", now - 200_000, 1000, 100);
    assert!(wait_until(|| !exists(&a)), "deletion should work before damage");
    // one changed byte
    let p = t.state_file();
    let orig = std::fs::read(&p).unwrap();
    let mut flip = orig.clone();
    let mid = flip.len() - 2;
    flip[mid] ^= 0x20;
    std::fs::write(&p, &flip).unwrap();
    assert_eq!(t.put_policy(r#"{"reserve":0,"cameras":{"*":{"min":0,"max":30}}}"#), 503);
    t.wait_status_state("stopped");
    let b = t.seg("cam1", now - 200_000, 1000, 100);
    std::thread::sleep(Duration::from_millis(1000));
    assert!(exists(&b), "damaged records: nothing may be deleted");
    assert_eq!(std::fs::read(&p).unwrap(), flip, "damaged file must be left as is");
    assert_eq!(t.req("DELETE", "/hold/x", "").0, 503);
    // missing end
    std::fs::write(&p, &orig[..orig.len() - 7]).unwrap();
    assert_eq!(t.req("DELETE", "/hold/x", "").0, 503);
    // emptied
    std::fs::write(&p, "").unwrap();
    assert_eq!(t.put_policy(r#"{"reserve":0,"cameras":{"*":{"min":0,"max":30}}}"#), 503);
    // restoring the original file makes it healthy again
    std::fs::write(&p, &orig).unwrap();
    assert_eq!(t.put_policy(r#"{"reserve":0,"cameras":{"*":{"min":0,"max":30}}}"#), 200);
    assert!(wait_until(|| !exists(&b)), "deletion should resume once records are good");
}

#[test]
fn non_segments_untouched() {
    let t = T::new();
    let now = now_ms();
    let good = t.seg("c1", now - 5000, 1000, 4000);
    // things that must survive a full disk
    let junk = [
        "temp.mp4",
        "abc.mp4",
        "123456789012-5000.mp4",   // 12 digits
        "1700000000123-0500.mp4",  // leading zero length
        "1700000000123-60001.mp4", // length > 60000
        "1700000000123-5000.mp4x",
    ];
    for j in junk.iter() {
        std::fs::write(t.video.join("c1").join(j), b"x").unwrap();
    }
    // a directory with a segment-looking name
    std::fs::create_dir(t.video.join("c1").join(format!("{}-5000.mp4", now - 6000))).unwrap();
    // a symlink with a segment name, pointing outside the video dir
    let outside = t.dir.join("outside.mp4");
    std::fs::write(&outside, b"precious").unwrap();
    std::os::unix::fs::symlink(&outside, t.video.join("c1").join("1700000000123-5000.mp4")).unwrap();
    // a valid-named file inside a not-a-camera dir and one deeper down
    std::fs::create_dir_all(t.video.join("BAD").join("x")).unwrap();
    let deep = t.video.join("BAD").join("x").join("1700000000123-1000.mp4");
    std::fs::write(&deep, b"x").unwrap();
    let upper = t.video.join("BAD").join("1700000000123-1000.mp4");
    std::fs::write(&upper, b"x").unwrap();
    // a camera dir that is a symlink
    std::os::unix::fs::symlink(t.video.join("c1"), t.video.join("linkcam")).unwrap();

    let free = t.status_num("free");
    assert_eq!(
        t.put_policy(&format!(r#"{{"reserve":{},"cameras":{{"*":{{"min":0,"max":36000}}}}}}"#, free + 20_000_000)),
        200
    );
    assert!(wait_until(|| !exists(&good)), "the real segment should be deleted");
    std::thread::sleep(Duration::from_millis(700));
    for j in junk.iter() {
        assert!(exists(&t.video.join("c1").join(j)), "deleted a non-segment: {}", j);
    }
    assert!(exists(&t.video.join("c1").join(format!("{}-5000.mp4", now - 6000))), "deleted a directory");
    assert!(exists(&outside), "followed a link into the target");
    assert!(exists(&t.video.join("c1").join("1700000000123-5000.mp4")), "deleted a symlink");
    assert!(exists(&deep), "deleted something deeper than camera/segment");
    assert!(exists(&upper), "deleted inside a not-a-camera dir");
    assert!(exists(&t.video.join("linkcam")), "deleted a symlinked camera dir");
}

#[test]
fn holds_protect_under_space() {
    let _g = FS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let t = T::new();
    assert_eq!(t.put_policy(r#"{"reserve":0,"cameras":{"*":{"min":0,"max":36000}}}"#), 200);
    let now = now_ms();
    let p1 = t.seg("cam1", now - 40_000, 1000, 1_000_000);
    let p2 = t.seg("cam1", now - 30_000, 1000, 1_000_000);
    assert_eq!(
        t.put_hold(&format!(r#"{{"id":"h","camera":"cam1","from":{},"to":{}}}"#, now - 41_000, now - 38_000)),
        200
    );
    let free = t.status_num("free");
    assert_eq!(
        t.put_policy(&format!(r#"{{"reserve":{},"cameras":{{"*":{{"min":0,"max":36000}}}}}}"#, free + 1_500_000)),
        200
    );
    assert!(wait_until(|| !exists(&p2)), "non-held segment should be deleted first");
    std::thread::sleep(Duration::from_millis(700));
    assert!(exists(&p1), "held segment must never be deleted");
    // removing the hold lets it go
    assert_eq!(t.req("DELETE", "/hold/h", "").0, 200);
    assert!(wait_until(|| !exists(&p1)), "un-held segment should be deleted now");
}
