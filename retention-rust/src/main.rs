//! Retention service: deletes old video so a disk never fills, while never
//! deleting anything a hold protects. See NOTES.md for the correctness story.

mod json;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use json::Json;

// ------------------------------------------------------------------ constants

const EN0PC: i32 = 28;
const POLL_MS: u64 = 100;
const MAGIC: &[u8; 8] = b"RETFIL01";

// ------------------------------------------------------------------ config

#[derive(Clone)]
struct Config {
    port: u16,
    video_dir: String,
    state_dir: String,
    clock_file: String,
}

// ------------------------------------------------------------------ models

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    Ready,
    Damaged,
}

#[derive(Clone)]
struct Policy {
    reserve: u64,
    // camera name -> (min_seconds, max_seconds); "*" is always present.
    cameras: BTreeMap<String, (u64, u64)>,
}

#[derive(Clone)]
struct Hold {
    id: String,
    camera: String,
    from: i64,
    to: i64,
}

#[derive(Clone)]
struct Segment {
    camera: String,
    start: u64,
    length: u64,
    path: String,
}

#[derive(Clone)]
struct State {
    mode: Mode,
    policy: Option<Policy>,
    holds: BTreeMap<String, Hold>,
}

// ------------------------------------------------------------------ state IO

fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

impl State {
    fn ready() -> State {
        State {
            mode: Mode::Ready,
            policy: None,
            holds: BTreeMap::new(),
        }
    }

    fn load(state_dir: &str) -> State {
        let path = format!("{}/state.log", state_dir);
        match fs::read(&path) {
            Ok(bytes) => match parse_state(&bytes) {
                Ok(Some(s)) => s,
                Ok(None) => State {
                    mode: Mode::Ready,
                    policy: None,
                    holds: BTreeMap::new(),
                },
                Err(_) => State {
                    mode: Mode::Damaged,
                    policy: None,
                    holds: BTreeMap::new(),
                },
            },
            // missing (or unreadable) records => before any policy: clean.
            Err(_) => State {
                mode: Mode::Ready,
                policy: None,
                holds: BTreeMap::new(),
            },
        }
    }
}

#[derive(Debug)]
enum PersistErr {
    Enospc,
    Other,
}

fn map_io(e: std::io::Error) -> PersistErr {
    if e.raw_os_error() == Some(EN0PC) {
        PersistErr::Enospc
    } else {
        PersistErr::Other
    }
}

fn persist(state_dir: &str, s: &State) -> Result<(), PersistErr> {
    let data = serialize_state(s);
    let mut buf = Vec::with_capacity(16 + data.len());
    buf.extend_from_slice(MAGIC);
    buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
    buf.extend_from_slice(&data);
    let crc = crc32(&buf);
    buf.extend_from_slice(&crc.to_le_bytes());

    let tmp = format!("{}/state.tmp", state_dir);
    let real = format!("{}/state.log", state_dir);
    {
        let mut f = fs::File::create(&tmp).map_err(map_io)?;
        f.write_all(&buf).map_err(map_io)?;
        f.sync_all().map_err(map_io)?;
    }
    // rename is atomic: a crash leaves either the old or the new good file.
    fs::rename(&tmp, &real).map_err(map_io)?;
    // make the rename itself durable.
    if let Ok(dir) = fs::File::open(state_dir) {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn serialize_state(s: &State) -> Vec<u8> {
    let policy_j = match &s.policy {
        None => Json::Null,
        Some(p) => Json::Obj(vec![
            ("reserve".into(), Json::Num(p.reserve as f64)),
            (
                "cameras".into(),
                Json::Obj(
                    p.cameras
                        .iter()
                        .map(|(k, (mn, mx))| {
                            (
                                k.clone(),
                                Json::Obj(vec![
                                    ("min".into(), Json::Num(*mn as f64)),
                                    ("max".into(), Json::Num(*mx as f64)),
                                ]),
                            )
                        })
                        .collect(),
                ),
            ),
        ]),
    };
    let holds_j = Json::Obj(
        s.holds
            .iter()
            .map(|(id, h)| {
                (
                    id.clone(),
                    Json::Obj(vec![
                        ("camera".into(), Json::Str(h.camera.clone())),
                        ("from".into(), Json::Num(h.from as f64)),
                        ("to".into(), Json::Num(h.to as f64)),
                    ]),
                )
            })
            .collect(),
    );
    Json::Obj(vec![
        ("policy".into(), policy_j),
        ("holds".into(), holds_j),
    ])
    .to_string()
    .into_bytes()
}

fn parse_state(bytes: &[u8]) -> Result<Option<State>, ()> {
    if bytes.len() < 16 {
        return Err(());
    }
    if &bytes[0..8] != MAGIC {
        return Err(());
    }
    let l =
        u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
    if bytes.len() < 16 + l {
        return Err(()); // truncated / missing end
    }
    let data = &bytes[12..12 + l];
    let stored = u32::from_le_bytes([
        bytes[12 + l],
        bytes[13 + l],
        bytes[14 + l],
        bytes[15 + l],
    ]);
    if crc32(&bytes[0..12 + l]) != stored {
        return Err(()); // any changed byte
    }
    let text = std::str::from_utf8(data).map_err(|_| ())?;
    let j = Json::parse(text).map_err(|_| ())?;
    Ok(Some(state_from_json(&j)?))
}

fn state_from_json(j: &Json) -> Result<State, ()> {
    let mut holds = BTreeMap::new();
    if let Some(hj) = j.get("holds") {
        if let Json::Obj(m) = hj {
            for (id, hv) in m {
                let camera = hv
                    .get("camera")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let from = hv.get("from").and_then(|v| v.as_i64()).unwrap_or(0);
                let to = hv.get("to").and_then(|v| v.as_i64()).unwrap_or(0);
                if from < 0 || to < 0 || from >= to {
                    return Err(());
                }
                holds.insert(
                    id.clone(),
                    Hold {
                        id: id.clone(),
                        camera,
                        from,
                        to,
                    },
                );
            }
        } else {
            return Err(());
        }
    }
    let policy = match j.get("policy") {
        None | Some(Json::Null) => None,
        Some(pj) => Some(parse_policy(pj).ok_or(())?),
    };
    Ok(State {
        mode: Mode::Ready,
        policy,
        holds,
    })
}

// ------------------------------------------------------------------ validation

fn parse_policy(j: &Json) -> Option<Policy> {
    let reserve = j.get("reserve")?.as_i64()?;
    if reserve < 0 {
        return None;
    }
    let cameras_j = j.get("cameras")?;
    let mut cameras = BTreeMap::new();
    if let Json::Obj(m) = cameras_j {
        for (name, cfg) in m {
            let mn = cfg.get("min")?.as_i64()?;
            let mx = cfg.get("max")?.as_i64()?;
            if mn < 0 || mx < 0 || mn > mx {
                return None;
            }
            cameras.insert(name.clone(), (mn as u64, mx as u64));
        }
    } else {
        return None;
    }
    if !cameras.contains_key("*") {
        return None;
    }
    Some(Policy {
        reserve: reserve as u64,
        cameras,
    })
}

fn parse_hold(j: &Json) -> Option<Hold> {
    let id = j.get("id")?.as_str()?;
    if !valid_id(id) {
        return None;
    }
    let camera = j.get("camera")?.as_str()?;
    if camera.is_empty() {
        return None;
    }
    let from = j.get("from")?.as_i64()?;
    let to = j.get("to")?.as_i64()?;
    if from < 0 || from >= to {
        return None;
    }
    Some(Hold {
        id: id.to_string(),
        camera: camera.to_string(),
        from,
        to,
    })
}

fn valid_id(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=40).contains(&b.len()) && b.iter().all(|c| {
        c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-'
    })
}

fn valid_camera(s: &str) -> bool {
    valid_id(s)
}

// ------------------------------------------------------------------ segment scanning

fn parse_segment_name(file: &str) -> Option<(u64, u64)> {
    // "<start>-<length>.mp4"
    let (start_s, rest) = file.split_once('-')?;
    if rest.contains('-') {
        return None;
    }
    let len_s = rest.strip_suffix(".mp4")?;
    if start_s.len() != 13 || !start_s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if len_s.is_empty() || !len_s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if len_s.len() > 1 && len_s.starts_with('0') {
        return None; // no leading zero
    }
    let start: u64 = start_s.parse().ok()?;
    let len: u64 = len_s.parse().ok()?;
    if len < 1 || len > 60_000 {
        return None;
    }
    Some((start, len))
}

/// Walk `$VIDEO_DIR/<camera>/` and collect the segments we may act on: real
/// directories as cameras, regular files (never links) whose names match the
/// segment pattern. Anything else (other names, temp files, links, directories,
/// deeper paths) is ignored and never followed.
fn scan_segments(video_dir: &str) -> Vec<Segment> {
    let mut out = Vec::new();
    let vd = match fs::read_dir(video_dir) {
        Ok(d) => d,
        Err(_) => return out,
    };
    for entry in vd {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        let sm = match fs::symlink_metadata(entry.path()) {
            Ok(m) => m,
            Err(_) => continue,
        };
        // camera must be a real directory, never a symlink.
        let ft = sm.file_type();
        if ft.is_symlink() || !ft.is_dir() {
            continue;
        }
        let cam_name = entry.file_name();
        let camera = match cam_name.to_str() {
            Some(s) => s,
            None => continue,
        };
        if !valid_camera(camera) {
            continue;
        }
        let mut base = video_dir.to_string();
        if !base.ends_with('/') {
            base.push('/');
        }
        let cam_dir = format!("{}{}", base, camera);
        let cd = match fs::read_dir(&cam_dir) {
            Ok(d) => d,
            Err(_) => continue,
        };
        for e2 in cd {
            let e2 = match e2 {
                Ok(e) => e,
                Err(_) => continue,
            };
            let sm2 = match fs::symlink_metadata(e2.path()) {
                Ok(m) => m,
                Err(_) => continue,
            };
            // a segment is a regular file: never a link, never a directory.
            let ft2 = sm2.file_type();
            if ft2.is_symlink() || !ft2.is_file() {
                continue;
            }
            let entry_name = e2.file_name();
            let name = match entry_name.to_str() {
                Some(s) => s,
                None => continue,
            };
            if let Some((start, length)) = parse_segment_name(name) {
                let mut path = cam_dir.clone();
                path.push('/');
                path.push_str(name);
                out.push(Segment {
                    camera: camera.to_string(),
                    start,
                    length,
                    path,
                });
            }
        }
    }
    out
}

fn seg_size(path: &str) -> u64 {
    fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

fn avail_bytes(dir: &str) -> u64 {
    let mut sv: _ = unsafe { std::mem::zeroed() };
    let cpath = std::ffi::CStr::from_bytes_with_nul_unchecked(format!("{}\0", dir).as_bytes());
    if unsafe { libc::statvfs(cpath.as_ptr(), &mut sv) } != 0 {
        return 0;
    }
    let frsize = sv.f_frsize;
    if frsize <= 0 {
        return 0;
    }
    sv.f_bavail.saturating_mul(frsize as u64)
}

// ------------------------------------------------------------------ policy helpers

impl Policy {
    fn min_max(&self, camera: &str) -> (i64, i64) {
        let (mn, mx) = self
            .cameras
            .get(camera)
            .or_else(|| self.cameras.get("*"))
            .map(|(a, b)| (*a, *b))
            .unwrap_or((0, 0));
        (mn as i64 * 1000, mx as i64 * 1000)
    }
}

fn overlaps(from: i64, to: i64, start: u64, length: u64) -> bool {
    // Does [from, to) overlap [start, start+length)?
    (from as u64) < (start + length) && (start as u64) < (to as u64)
}

fn is_protected(holds: &BTreeMap<String, Hold>, seg: &Segment) -> bool {
    holds
        .values()
        .any(|h| h.camera == seg.camera && overlaps(h.from, h.to, seg.start, seg.length))
}

fn read_clock(path: &str) -> Option<i64> {
    let data = fs::read(path).ok()?;
    parse_clock_bytes(&data)
}

fn parse_clock_bytes(data: &[u8]) -> Option<i64> {
    if data.is_empty() {
        return None;
    }
    let s = std::str::from_utf8(data).ok()?;
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    // A whole number: optional '-' then one or more digits. A decimal point,
    // letters, or an empty body mean the clock is not a whole number.
    let bytes = t.as_bytes();
    let (off, body) = match bytes.first() {
        Some(b'-') => (1, &t[1..]),
        _ => (0, t),
    };
    if body.is_empty() || !body.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    t[off..].parse::<i64>().ok()
}

// ------------------------------------------------------------------ deletion

/// Segments to drop for age (rule 3). Only meaningful when the clock is valid.
fn age_targets(
    segments: &[Segment],
    holds: &BTreeMap<String, Hold>,
    policy: &Policy,
    now: i64,
) -> Vec<String> {
    let mut v = Vec::new();
    for s in segments {
        if is_protected(holds, s) {
            continue;
        }
        let end = (s.start + s.length) as i64;
        let (_, max_ms) = policy.min_max(&s.camera);
        if now - end > max_ms {
            v.push(s.path.clone());
        }
    }
    v
}

/// Segments oldest-start-first for space (rule 2): first those that ended more
/// than their camera's `min` ago, then the rest. Empty first-pass when the
/// clock is unusable (every segment counts as inside its `min`).
fn space_targets(
    segments: &[Segment],
    holds: &BTreeMap<String, Hold>,
    policy: &Policy,
    now: Option<i64>,
) -> Vec<String> {
    let mut prot: Vec<&Segment> =
        segments.iter().filter(|s| !is_protected(holds, s)).collect();
    prot.sort_by_key(|s| s.start);

    let mut out: Vec<String> = Vec::new();
    if let Some(now) = now {
        for s in &prot {
            let end = (s.start + s.length) as i64;
            let (min_ms, _) = policy.min_max(&s.camera);
            if now - end > min_ms {
                out.push(s.path.clone());
            }
        }
    }
    let seen: std::collections::HashSet<String> = out.iter().cloned().collect();
    for s in &prot {
        if !seen.contains(&s.path) {
            out.push(s.path.clone());
        }
    }
    out
}

// ------------------------------------------------------------------ state IO (write)

impl State {
    fn persist_to(&self, state_dir: &str) -> Result<(), String> {
        persist(state_dir, self).map_err(|e| format!("{:?}", e))
    }
}

// ------------------------------------------------------------------ HTTP

fn empty_body() -> String {
    "{}".to_string()
}

fn err_body(msg: &str) -> String {
    format!("{{\"error\":\"{}\"}}", msg)
}

fn respond(stream: &mut TcpStream, status: u16, body: &str, close: bool) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        500 => "Internal Server Error",
        503 => "Unavailable",
        507 => "Storage Full",
        _ => "Status",
    };
    let out = format!(
        "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nContent-Type: application/json\r\nConnection: {}\r\n\r\n{}",
        status,
        reason,
        body.as_bytes().len(),
        if close { "close" } else { "keep-alive" },
        body
    );
    let _ = stream.write_all(out.as_bytes());
    let _ = stream.flush();
}

fn route(app: &App, method: &str, target: &str, body: &[u8]) -> (u16, String) {
    let path = target.split('?').next().unwrap_or(target);
    match path {
        "/policy" => {
            if method == "PUT" {
                return put_policy(body, app);
            }
            return (405, err_body("method not allowed"));
        }
        "/hold" => {
            if method == "PUT" {
                return put_hold(body, app);
            }
            return (405, err_body("method not allowed"));
        }
        "/holds" => {
            if method == "GET" {
                return get_holds(app);
            }
            return (405, err_body("method not allowed"));
        }
        "/status" => {
            if method == "GET" {
                return get_status(app);
            }
            return (405, err_body("method not allowed"));
        }
        _ => {
            if let Some(id) = path.strip_prefix("/hold/") {
                if method == "DELETE" {
                    return delete_hold(id, app);
                }
                return (405, err_body("method not allowed"));
            }
        }
    }
    (404, err_body("not found"))
}

fn utf8_parse(body: &[u8]) -> Option<Json> {
    let s = std::str::from_utf8(body).ok()?;
    Json::parse(s).ok()
}

fn put_policy(body: &[u8], app: &App) -> (u16, String) {
    let j = match utf8_parse(body) {
        Some(j) => j,
        None => return (400, err_body("malformed")),
    };
    let p = match parse_policy(&j) {
        Some(p) => p,
        None => return (400, err_body("bad policy")),
    };
    let mut s = app.state.lock().unwrap();
    if s.mode == Mode::Damaged {
        return (503, err_body("records damaged"));
    }
    let state_dir = app.cfg.state_dir.clone();
    let mut new = s.clone();
    new.policy = Some(p);
    match new.persist_to(&state_dir) {
        Ok(()) => {
            *s = new;
            (200, empty_body())
        }
        Err(_) => (500, err_body("persist failed")),
    }
}

fn put_hold(body: &[u8], app: &App) -> (u16, String) {
    let j = match utf8_parse(body) {
        Some(j) => j,
        None => return (400, err_body("malformed")),
    };
    let h = match parse_hold(&j) {
        Some(h) => h,
        None => return (400, err_body("bad hold")),
    };
    let mut s = app.state.lock().unwrap();
    if s.mode == Mode::Damaged {
        return (503, err_body("records damaged"));
    }
    match s.holds.get(&h.id) {
        Some(existing)
            if existing.camera == h.camera
                && existing.from == h.from
                && existing.to == h.to =>
        {
            (200, empty_body())
        }
        Some(_) => (409, err_body("conflict")),
        None => {
            let state_dir = app.cfg.state_dir.clone();
            let mut new = s.clone();
            new.holds.insert(h.id.clone(), h);
            match new.persist_to(&state_dir) {
                Ok(()) => {
                    *s = new;
                    (200, empty_body())
                }
                Err(_) => (500, err_body("persist failed")),
            }
        }
    }
}

fn delete_hold(id: &str, app: &App) -> (u16, String) {
    let mut s = app.state.lock().unwrap();
    if s.mode == Mode::Damaged {
        return (503, err_body("records damaged"));
    }
    if !s.holds.contains_key(id) {
        return (404, err_body("not found"));
    }
    let state_dir = app.cfg.state_dir.clone();
    let mut new = s.clone();
    new.holds.remove(id);
    match new.persist_to(&state_dir) {
        Ok(()) => {
            *s = new;
            (200, empty_body())
        }
        Err(_) => (500, err_body("persist failed")),
    }
}

fn get_holds(app: &App) -> (u16, String) {
    let s = app.state.lock().unwrap();
    let mut list: Vec<Json> = s
        .holds
        .values()
        .map(|h| {
            Json::Obj(vec![
                ("id".into(), Json::Str(h.id.clone())),
                ("camera".into(), Json::Str(h.camera.clone())),
                ("from".into(), Json::Num(h.from as f64)),
                ("to".into(), Json::Num(h.to as f64)),
            ])
        })
        .collect();
    list.sort_by(|a, b| id_of(a).cmp(&id_of(b)));
    (200, Json::Obj(vec![("holds".into(), Json::Arr(list))]).to_string())
}

fn id_of(j: &Json) -> String {
    match j {
        Json::Obj(m) => m
            .iter()
            .find(|(k, _)| k == "id")
            .and_then(|(_, v)| match v {
                Json::Str(s) => Some(s.clone()),
                _ => None,
            })
            .unwrap_or_default(),
        _ => String::new(),
    }
}

fn get_status(app: &App) -> (u16, String) {
    let (mode, policy, holds) = {
        let s = app.state.lock().unwrap();
        (s.mode, s.policy.clone(), s.holds.clone())
    };
    let segments = scan_segments(&app.cfg.video_dir);
    let free = avail_bytes(&app.cfg.video_dir);
    let bytes: u64 = segments.iter().map(|s| seg_size(&s.path)).sum();
    let held = segments.iter().filter(|s| is_protected(&holds, s)).count();

    let state = if mode == Mode::Damaged {
        "stopped"
    } else if policy.is_none() {
        "stopped"
    } else if free < policy.as_ref().unwrap().reserve {
        "short"
    } else {
        "ok"
    };

    let body = Json::Obj(vec![
        ("state".into(), Json::Str(state.into())),
        ("free".into(), Json::Num(free as f64)),
        ("segments".into(), Json::Num(segments.len() as f64)),
        ("bytes".into(), Json::Num(bytes as f64)),
        ("held".into(), Json::Num(held as f64)),
    ])
    .to_string();
    (200, body)
}

// ------------------------------------------------------------------ loop

fn reap(state: Arc<Mutex<State>>, cfg: Arc<Config>) {
    loop {
        let clock = read_clock(&cfg.clock_file);
        let segments = scan_segments(&cfg.video_dir);
        {
            let s = state.lock().unwrap();
            if s.mode == Mode::Damaged || s.policy.is_none() {
                // rule 6: nothing to delete until a policy exists.
                continue;
            }
            let policy = s.policy.clone().unwrap();

            // rule 3: age.
            if let Some(now) = clock {
                let newest_end = segments
                    .iter()
                    .map(|x| (x.start + x.length) as i64)
                    .max()
                    .unwrap_or(0);
                // rule 4: never treat the clock as later than 10 minutes after
                // the end of the newest segment of any camera.
                let capped = now.min(newest_end + 600_000);
                for p in age_targets(&segments, &s.holds, &policy, capped) {
                    let _ = fs::remove_file(&p);
                }
            }

            // rule 2: space.
            let free = avail_bytes(&cfg.video_dir);
            let reserve = policy.reserve;
            if free < reserve {
                let needed = reserve - free;
                let order = space_targets(&segments, &s.holds, &policy, clock);
                let mut to_delete: Vec<String> = Vec::new();
                let mut freed: u64 = 0;
                for p in order {
                    if freed >= needed {
                        break;
                    }
                    to_delete.push(p.clone());
                    if let Ok(m) = fs::metadata(&p) {
                        freed += m.len();
                    }
                }
                for p in &to_delete {
                    let _ = fs::remove_file(p);
                }
            }
        }
        std::thread::sleep(Duration::from_millis(POLL_MS));
    }
}

// ------------------------------------------------------------------ serving

fn serve(stream: &mut TcpStream, app: &App) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let peer = match stream.try_clone() {
        Ok(c) => c,
        Err(_) => return,
    };
    let mut reader = BufReader::new(peer);
    loop {
        let mut reqline = String::new();
        match reader.read_line(&mut reqline) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => break,
        }
        if reqline.starts_with('\n') || reqline.starts_with("\r\n") {
            continue;
        }
        let mut it = reqline.split_whitespace();
        let method = match it.next() {
            Some(m) => m,
            None => break,
        };
        let target = match it.next() {
            Some(t) => t,
            None => break,
        };

        let mut len = 0usize;
        let mut close = false;
        loop {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) => return,
                Ok(_) => {}
                Err(_) => return,
            }
            if line == "\r\n" || line == "\n" {
                break;
            }
            let low = line.to_ascii_lowercase();
            if let Some(rest) = low.strip_prefix("content-length:") {
                len = rest.trim().parse().unwrap_or(0);
            }
            if low.starts_with("connection:") && low.contains("close") {
                close = true;
            }
        }

        if len > 16 * 1024 * 1024 {
            respond(stream, 400, &err_body("body too large"), true);
            return;
        }

        let mut body = vec![0u8; len];
        if len > 0 && reader.read_exact(&mut body).is_err() {
            break;
        }

        let (status, resp) = route(app, method, target, &body);
        respond(stream, status, &resp, close);
        if close {
            break;
        }
    }
}

// ------------------------------------------------------------------ main

#[derive(Clone)]
struct App {
    state: Arc<Mutex<State>>,
    cfg: Arc<Config>,
}

fn main() {
    let port: u16 = env::var("PORT").expect("PORT").parse().expect("PORT is a number");
    let video_dir = env::var("VIDEO_DIR").expect("VIDEO_DIR");
    let state_dir = env::var("STATE_DIR").expect("STATE_DIR");
    let clock_file = env::var("CLOCK_FILE").expect("CLOCK_FILE");

    let _ = fs::create_dir_all(&state_dir);

    let cfg = Arc::new(Config {
        port,
        video_dir,
        state_dir,
        clock_file,
    });
    let state = Arc::new(Mutex::new(State::load(&cfg.state_dir)));

    {
        let state = state.clone();
        let cfg = cfg.clone();
        thread::spawn(move || reap(state, cfg));
    }

    let addr = format!("127.0.0.1:{}", cfg.port);
    let listener = TcpListener::bind(&addr).expect("bind PORT");
    let app = App { state, cfg };
    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                let app = app.clone();
                thread::spawn(move || {
                    let mut s = s;
                    serve(&mut s, &app);
                });
            }
            Err(_) => continue,
        }
    }
}
