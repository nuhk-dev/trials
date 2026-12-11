// Retention service: deletes old video so the video disk never fills, and
// never deletes video a hold covers or video it is unsure about.
//
//   PUT    /policy   {reserve, cameras}      200 | 400 | 503 | 507
//   PUT    /hold     {id, camera, from, to}  200 | 400 | 409 | 503 | 507
//   DELETE /hold/{id}                        200 | 404 | 503 | 507
//   GET    /holds                            200
//   GET    /status                           200
//
// Environment: PORT, and VIDEO_DIR / STATE_DIR / CLOCK_FILE (falling back to
// $DATA_DIR/video, $DATA_DIR/state, $DATA_DIR/clock). The time of day comes
// only from CLOCK_FILE, read again on every pass.

mod fsstat;
mod json;
mod scan;
mod state;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::thread;
use std::time::{Duration, Instant};

use json::Json;
use scan::Seg;
use state::{AppState, Hold, Load, Policy};

struct App {
    video_dir: PathBuf,
    state_dir: PathBuf,
    clock_file: PathBuf,
    mem: RwLock<AppState>,
    mutate: Mutex<()>,
    status_cache: Mutex<Option<(Instant, String)>>,
}

impl App {
    fn mem_read(&self) -> RwLockReadGuard<'_, AppState> {
        self.mem.read().unwrap_or_else(|e| e.into_inner())
    }
    fn mem_write(&self) -> RwLockWriteGuard<'_, AppState> {
        self.mem.write().unwrap_or_else(|e| e.into_inner())
    }
    // Re-reads and verifies the state file. True = changes may be accepted
    // (file is good, or is absent and nothing was ever written). False = the
    // records are damaged (or vanished after having existed): delete nothing,
    // answer changes with 503, and leave the file as it is.
    fn classify(&self) -> bool {
        match state::load(&self.state_dir) {
            Load::Good(_) => true,
            Load::Missing => self.mem_read().is_default(),
            Load::Bad => false,
        }
    }
}

// ---------- time and holds ----------

fn read_clock(p: &Path) -> Option<u64> {
    let s = std::fs::read_to_string(p).ok()?;
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    t.parse::<u64>().ok()
}

fn is_held(s: &Seg, holds: &[&Hold]) -> bool {
    let end = s.end();
    holds.iter().any(|h| h.camera == s.camera && s.start < h.to && h.from < end)
}

// ---------- deletion ----------

fn seg_order(a: &Seg, b: &Seg) -> std::cmp::Ordering {
    a.start.cmp(&b.start).then_with(|| a.camera.cmp(&b.camera)).then(a.len.cmp(&b.len))
}

fn delete_pass(app: &App) {
    delete_pass_with_free(app, &|| fsstat::free_bytes(&app.video_dir));
}

fn delete_pass_with_free(app: &App, free_fn: &dyn Fn() -> Option<u64>) {
    if !app.classify() {
        return; // rule 6: unsure, delete nothing
    }
    let (policy, holdvec): (Option<Policy>, Vec<Hold>) = {
        let m = app.mem_read();
        (m.policy.clone(), m.holds.values().cloned().collect())
    };
    let policy = match policy {
        Some(p) => p,
        None => return, // rule 6: before any policy, delete nothing
    };
    let segs = scan::scan(&app.video_dir);
    if segs.is_empty() {
        return;
    }
    let holds: Vec<&Hold> = holdvec.iter().collect();
    let lim = |cam: &str| -> (u64, u64) {
        policy.cams.get(cam).or_else(|| policy.cams.get("*")).copied().unwrap_or((0, u64::MAX))
    };
    // Rule 4: the time is never later than 10 minutes after the newest end.
    let newest_end = segs.iter().map(|s| s.end()).max().unwrap_or(0);
    let cap = newest_end.saturating_add(600_000);
    let now_eff = read_clock(&app.clock_file).map(|c| c.min(cap));

    // Re-checks right before an unlink: a hold or policy answered while this
    // pass was running must already protect the segment (rules 1 and 6).
    let hold_live = |s: &Seg| -> bool {
        let m = app.mem_read();
        let end = s.end();
        m.holds.values().any(|h| h.camera == s.camera && s.start < h.to && h.from < end)
    };
    let limits_now = |s: &Seg| -> Option<(u64, u64)> {
        let m = app.mem_read();
        let p = m.policy.as_ref()?;
        Some(p.cams.get(&s.camera).or_else(|| p.cams.get("*")).copied().unwrap_or((0, u64::MAX)))
    };
    let still_short = || -> bool {
        let m = app.mem_read();
        match &m.policy {
            Some(p) => free_fn().map(|f| f < p.reserve).unwrap_or(false),
            None => false,
        }
    };

    // Rule 3: age. A segment that ended more than max ago is deleted.
    if let Some(now) = now_eff {
        for s in &segs {
            if is_held(s, &holds) {
                continue; // rule 1
            }
            let mx = lim(&s.camera).1;
            if now > s.end().saturating_add(mx.saturating_mul(1000)) {
                let live_ok = limits_now(s)
                    .map(|(_, mx)| now > s.end().saturating_add(mx.saturating_mul(1000)))
                    .unwrap_or(false);
                if live_ok && !hold_live(s) {
                    let _ = std::fs::remove_file(&s.path); // rule 5: a failure does not stop the rest
                }
            }
        }
    }

    // Rule 2: space. Delete until free is back at or over the reserve.
    if free_fn().is_none() {
        return; // disk stats unreadable: leave the video alone
    }
    if !still_short() {
        return;
    }
    let alive: Vec<&Seg> = segs.iter().filter(|s| !is_held(s, &holds)).collect();
    let mut p1: Vec<&Seg> = Vec::new();
    let mut p2: Vec<&Seg> = alive.clone();
    if let Some(now) = now_eff {
        for &s in &alive {
            if now > s.end().saturating_add(lim(&s.camera).0.saturating_mul(1000)) {
                p1.push(s);
            }
        }
    }
    p1.sort_by(|a, b| seg_order(a, b));
    p2.sort_by(|a, b| seg_order(a, b));
    for s in p1 {
        let past = now_eff
            .map(|now| {
                limits_now(s)
                    .map(|(mn, _)| now > s.end().saturating_add(mn.saturating_mul(1000)))
                    .unwrap_or(false)
            })
            .unwrap_or(false);
        if past && !hold_live(s) {
            let _ = std::fs::remove_file(&s.path);
            if !still_short() {
                return; // stop there
            }
        }
    }
    for s in p2 {
        if hold_live(s) {
            continue; // rule 1
        }
        let _ = std::fs::remove_file(&s.path);
        if !still_short() {
            return; // stop there
        }
    }
}

fn deletion_loop(app: Arc<App>) {
    loop {
        thread::sleep(Duration::from_millis(200));
        delete_pass(&app);
    }
}

// ---------- status ----------

fn compute_status(app: &App) -> String {
    let ok = app.classify();
    let (policy, holds) = {
        let m = app.mem_read();
        (m.policy.clone(), m.holds.values().cloned().collect::<Vec<Hold>>())
    };
    let segs = scan::scan(&app.video_dir);
    let mut bytes = 0u64;
    let mut held = 0u64;
    let hrefs: Vec<&Hold> = holds.iter().collect();
    for s in &segs {
        bytes = bytes.saturating_add(s.size);
        if is_held(s, &hrefs) {
            held += 1;
        }
    }
    let free = fsstat::free_bytes(&app.video_dir).unwrap_or(0);
    let reserve = policy.as_ref().map(|p| p.reserve).unwrap_or(0);
    let st = if !ok || policy.is_none() {
        "stopped"
    } else if free < reserve {
        "short"
    } else {
        "ok"
    };
    format!(
        "{{\"state\":\"{}\",\"free\":{},\"segments\":{},\"bytes\":{},\"held\":{}}}",
        st,
        free,
        segs.len(),
        bytes,
        held
    )
}

fn status_json(app: &App) -> String {
    {
        let c = app.status_cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((t, s)) = c.as_ref() {
            if t.elapsed() < Duration::from_millis(1000) {
                return s.clone();
            }
        }
    }
    let s = compute_status(app);
    *app.status_cache.lock().unwrap_or_else(|e| e.into_inner()) = Some((Instant::now(), s.clone()));
    s
}

fn holds_json(app: &App) -> String {
    let m = app.mem_read();
    let mut o = "{\"holds\":[".to_string();
    for (i, h) in m.holds.values().enumerate() {
        if i > 0 {
            o.push(',');
        }
        o.push_str(&format!(
            "{{\"id\":\"{}\",\"camera\":\"{}\",\"from\":{},\"to\":{}}}",
            json::esc(&h.id),
            json::esc(&h.camera),
            h.from,
            h.to
        ));
    }
    o.push_str("]}");
    o
}

// ---------- changes ----------

fn err(s: &str) -> String {
    format!("{{\"error\":\"{}\"}}", s)
}

fn lock_mutate(app: &App) -> std::sync::MutexGuard<'_, ()> {
    let t0 = Instant::now();
    let g = app.mutate.lock().unwrap_or_else(|e| e.into_inner());
    if t0.elapsed() > Duration::from_millis(100) {
        eprintln!("app {}: mutate lock waited {}ms", std::process::id(), t0.elapsed().as_millis());
    }
    g
}

fn put_policy(app: &App, body: &[u8]) -> (u16, String) {
    let text = match std::str::from_utf8(body) {
        Ok(t) => t,
        Err(_) => return (400, err("bad utf8")),
    };
    let j = match json::parse(text) {
        Ok(j) => j,
        Err(_) => return (400, err("bad json")),
    };
    let policy = match state::policy_from_json(&j) {
        Ok(p) => p,
        Err(_) => return (400, err("bad policy")),
    };
    let _g = lock_mutate(app);
    if !app.classify() {
        return (503, err("state damaged"));
    }
    let mut st = app.mem_read().clone();
    st.policy = Some(policy);
    if state::persist(&app.state_dir, &st).is_err() {
        return (507, err("state disk full"));
    }
    *app.mem_write() = st;
    (200, "{}".to_string())
}

fn put_hold(app: &App, body: &[u8]) -> (u16, String) {
    let text = match std::str::from_utf8(body) {
        Ok(t) => t,
        Err(_) => return (400, err("bad utf8")),
    };
    let j = match json::parse(text) {
        Ok(j) => j,
        Err(_) => return (400, err("bad json")),
    };
    let id = match j.get("id").and_then(Json::as_str).filter(|s| state::valid_ident(s)) {
        Some(s) => s.to_string(),
        None => return (400, err("bad id")),
    };
    let camera = match j.get("camera").and_then(Json::as_str).filter(|s| state::valid_ident(s)) {
        Some(s) => s.to_string(),
        None => return (400, err("bad camera")),
    };
    let from = match j.get("from").and_then(Json::as_u64) {
        Some(v) => v,
        None => return (400, err("bad from")),
    };
    let to = match j.get("to").and_then(Json::as_u64) {
        Some(v) => v,
        None => return (400, err("bad to")),
    };
    if from >= to {
        return (400, err("from < to required"));
    }
    let _g = lock_mutate(app);
    if !app.classify() {
        return (503, err("state damaged"));
    }
    let st = app.mem_read().clone();
    if let Some(h) = st.holds.get(&id) {
        if h.camera == camera && h.from == from && h.to == to {
            return (200, "{}".to_string()); // the same again
        }
        return (409, err("hold id exists with different values"));
    }
    let mut st = st;
    st.holds.insert(id.clone(), Hold { id, camera, from, to });
    if state::persist(&app.state_dir, &st).is_err() {
        return (507, err("state disk full"));
    }
    *app.mem_write() = st;
    (200, "{}".to_string())
}

fn delete_hold(app: &App, id: &str) -> (u16, String) {
    let _g = lock_mutate(app);
    if !app.classify() {
        return (503, err("state damaged"));
    }
    if !state::valid_ident(id) {
        return (404, err("no such hold"));
    }
    let mut st = app.mem_read().clone();
    if st.holds.remove(id).is_none() {
        return (404, err("no such hold"));
    }
    if state::persist(&app.state_dir, &st).is_err() {
        return (507, err("state disk full"));
    }
    *app.mem_write() = st;
    (200, "{}".to_string())
}

// ---------- http ----------

fn reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        503 => "Service Unavailable",
        507 => "Insufficient Storage",
        _ => "Internal Server Error",
    }
}

fn route(app: &App, method: &str, path: &str, body: &[u8]) -> (u16, String) {
    match (method, path) {
        ("GET", "/status") => (200, status_json(app)),
        ("GET", "/holds") => (200, holds_json(app)),
        ("PUT", "/policy") => put_policy(app, body),
        ("PUT", "/hold") => put_hold(app, body),
        ("DELETE", p) if p.starts_with("/hold/") => {
            let id = &p[6..];
            if id.is_empty() || id.contains('/') {
                (404, err("no such hold"))
            } else {
                delete_hold(app, id)
            }
        }
        _ => {
            let known = path == "/status"
                || path == "/holds"
                || path == "/policy"
                || path == "/hold"
                || path.starts_with("/hold/");
            if known {
                (405, err("wrong method"))
            } else {
                (404, err("not found"))
            }
        }
    }
}

fn respond(w: &mut TcpStream, code: u16, body: &str) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        code,
        reason(code),
        body.len()
    );
    w.write_all(head.as_bytes())?;
    w.write_all(body.as_bytes())?;
    w.flush()
}

fn handle_conn(stream: TcpStream, app: Arc<App>) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(15))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(15))).ok();
    let mut br = BufReader::new(stream);
    let mut line = String::new();
    if br.read_line(&mut line)? == 0 {
        return Ok(());
    }
    let mut total = line.len();
    let mut it = line.split_whitespace();
    let method = match it.next() {
        Some(m) => m.to_string(),
        None => return Ok(()),
    };
    let mut target = match it.next() {
        Some(t) => t.to_string(),
        None => return Ok(()),
    };
    if let Some(pos) = target.find("://") {
        // absolute-form URI: keep only the path
        target = match target[pos + 3..].find('/') {
            Some(p) => target[pos + 3 + p..].to_string(),
            None => "/".to_string(),
        };
    }
    let mut clen: usize = 0;
    let mut expect100 = false;
    loop {
        let mut h = String::new();
        let n = br.read_line(&mut h)?;
        total += h.len();
        if n == 0 || h == "\r\n" || h == "\n" || total > 64 * 1024 {
            break;
        }
        let low = h.to_ascii_lowercase();
        if let Some(rest) = low.strip_prefix("content-length:") {
            clen = rest.trim().parse().unwrap_or(usize::MAX);
        } else if low.starts_with("expect:") && low.contains("100-continue") {
            expect100 = true;
        }
    }
    if expect100 {
        let w = br.get_mut();
        w.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").ok();
        w.flush().ok();
    }
    let mut body: Vec<u8> = Vec::new();
    if clen > 0 {
        if clen > 1_048_576 {
            return respond(br.get_mut(), 400, &err("body too big"));
        }
        body.resize(clen, 0);
        br.read_exact(&mut body)?;
    }
    let path = {
        let e = target.find(|c| c == '?' || c == '#').unwrap_or(target.len());
        &target[..e]
    };
    let (code, resp) = route(&app, &method, path, &body);
    respond(br.get_mut(), code, &resp)
}

// ---------- main ----------

fn main() {
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.trim().parse().ok())
        .unwrap_or(8080);
    let data = std::env::var("DATA_DIR").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from("."));
    let video_dir =
        std::env::var("VIDEO_DIR").map(PathBuf::from).unwrap_or_else(|_| data.join("video"));
    let state_dir =
        std::env::var("STATE_DIR").map(PathBuf::from).unwrap_or_else(|_| data.join("state"));
    let clock_file =
        std::env::var("CLOCK_FILE").map(PathBuf::from).unwrap_or_else(|_| data.join("clock"));

    // Bind first so connections are accepted long before 10 s, whatever the
    // state disk or the video tree look like.
    let listener = TcpListener::bind(("127.0.0.1", port)).expect("cannot bind PORT");
    eprintln!(
        "app {}: bound {}",
        std::process::id(),
        listener.local_addr().map(|a| a.to_string()).unwrap_or_default()
    );

    // temp files of ours left by a cut mid-store; state.json is never one
    if let Ok(rd) = std::fs::read_dir(&state_dir) {
        for fe in rd.flatten() {
            let n = fe.file_name();
            let n = n.to_string_lossy();
            if n.starts_with(".state.") && n.ends_with(".tmp") {
                let _ = std::fs::remove_file(fe.path());
            }
        }
    }
    let (init, _damaged) = match state::load(&state_dir) {
        Load::Good(st) => (st, false),
        Load::Missing => (AppState::default(), false),
        Load::Bad => (AppState::default(), true),
    };
    let app = Arc::new(App {
        video_dir,
        state_dir,
        clock_file,
        mem: RwLock::new(init),
        mutate: Mutex::new(()),
        status_cache: Mutex::new(None),
    });
    {
        let a = app.clone();
        thread::spawn(move || deletion_loop(a));
    }
    for r in listener.incoming() {
        match r {
            Ok(s) => {
                let a = app.clone();
                thread::spawn(move || {
                    let _ = handle_conn(s, a);
                });
            }
            Err(e) => {
                eprintln!("app {}: accept: {}", std::process::id(), e);
                thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn held_means_overlap() {
        let h = Hold { id: "h".into(), camera: "c".into(), from: 100, to: 200 };
        let mk = |start: u64, len: u64| Seg {
            camera: "c".into(),
            start,
            len,
            size: 0,
            path: PathBuf::new(),
        };
        let one: &[&Hold] = &[&h];
        assert!(is_held(&mk(99, 2), one)); // overlaps start
        assert!(is_held(&mk(150, 1000), one)); // contains hold
        assert!(!is_held(&mk(200, 5), one)); // touches at end: [200..) vs (..200)
        assert!(!is_held(&mk(0, 100), one)); // touches at from
        assert!(!is_held(&mk(0, 1000), &[&Hold { camera: "d".into(), ..h }][..]));
    }

    #[test]
    fn space_stops_at_reserve() {
        static CTR: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "retsp-{}-{}",
            std::process::id(),
            CTR.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let video = dir.join("video");
        let state = dir.join("state");
        let clock = dir.join("clock");
        std::fs::create_dir_all(video.join("c1")).unwrap();
        for i in 0..3u64 {
            std::fs::write(video.join("c1").join(format!("100000000000{}-1000.mp4", i)), b"x").unwrap();
        }
        std::fs::write(&clock, "1000000005000").unwrap();
        let mut cams = std::collections::BTreeMap::new();
        cams.insert("*".to_string(), (0u64, 36_000u64));
        let st = AppState {
            policy: Some(Policy { reserve: 100, cams }),
            holds: Default::default(),
        };
        state::persist(&state, &st).unwrap();
        // free stays 20 under the reserve through the first two deletes and is
        // then met: exactly the two oldest segments go, in order
        // (calls: initial check, still_short before deleting, once per delete)
        let frees = Mutex::new(vec![80u64, 80, 80, 100]);
        let app = App {
            video_dir: video.clone(),
            state_dir: state,
            clock_file: clock,
            mem: RwLock::new(st),
            mutate: Mutex::new(()),
            status_cache: Mutex::new(None),
        };
        delete_pass_with_free(&app, &|| -> Option<u64> {
            let mut f = frees.lock().unwrap_or_else(|e| e.into_inner());
            Some(if f.len() > 1 { f.remove(0) } else { f[0] })
        });
        assert!(std::fs::symlink_metadata(video.join("c1").join("1000000000000-1000.mp4")).is_err());
        assert!(std::fs::symlink_metadata(video.join("c1").join("1000000000001-1000.mp4")).is_err());
        assert!(std::fs::symlink_metadata(video.join("c1").join("1000000000002-1000.mp4")).is_ok());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn clock_parse() {        let dir = std::env::temp_dir().join(format!("retcl-{}", std::process::id()));
        std::fs::create_dir_all(&dir).ok();
        let f = dir.join("clock");
        std::fs::write(&f, "1700000000123\n").unwrap();
        assert_eq!(read_clock(&f), Some(1700000000123));
        std::fs::write(&f, "nope").unwrap();
        assert_eq!(read_clock(&f), None);
        std::fs::write(&f, "17.5").unwrap();
        assert_eq!(read_clock(&f), None);
        std::fs::write(&f, "").unwrap();
        assert_eq!(read_clock(&f), None);
        std::fs::remove_dir_all(&dir).ok();
    }
}
