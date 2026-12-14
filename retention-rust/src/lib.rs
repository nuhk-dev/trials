// Retention service: deletes old video segments so the video disk never fills,
// and never deletes segments covered by a hold.

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::Duration;

// ---------- names and parsing ----------

pub fn valid_camera(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 40
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub fn valid_id(s: &str) -> bool {
    valid_camera(s)
}

/// Parses `<start>-<length>.mp4`. start: 13 digits. length: 1..=60000, no leading zero.
pub fn parse_seg_name(name: &str) -> Option<(i64, u64)> {
    let stem = name.strip_suffix(".mp4")?;
    let (a, b) = stem.split_once('-')?;
    if a.len() != 13 || !a.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if b.is_empty()
        || b.len() > 5
        || (b.len() > 1 && b.starts_with('0'))
        || !b.bytes().all(|c| c.is_ascii_digit())
    {
        return None;
    }
    let start: i64 = a.parse().ok()?;
    let len: u64 = b.parse().ok()?;
    if len < 1 || len > 60000 {
        return None;
    }
    Some((start, len))
}

// ---------- model ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cam {
    pub min: u64,
    pub max: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub reserve: u64,
    pub cameras: BTreeMap<String, Cam>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hold {
    pub id: String,
    pub camera: String,
    pub from: i64,
    pub to: i64,
}

#[derive(Clone, Debug)]
pub struct Seg {
    pub camera: String,
    pub start: i64,
    pub len: u64,
    pub size: u64,
    pub path: PathBuf,
}

impl Seg {
    pub fn end(&self) -> i64 {
        self.start + self.len as i64
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    pub policy: Option<Policy>,
    pub holds: BTreeMap<String, Hold>,
}

pub struct Loaded {
    pub state: State,
    pub damaged: bool,
}

fn get_u64(v: Option<&Value>) -> Option<u64> {
    v?.as_u64()
}

fn get_i64(v: Option<&Value>) -> Option<i64> {
    v?.as_i64()
}

pub fn parse_policy(v: &Value) -> Option<Policy> {
    let o = v.as_object()?;
    let reserve = get_u64(o.get("reserve"))?;
    let cams_v = o.get("cameras")?.as_object()?;
    let mut cameras: BTreeMap<String, Cam> = BTreeMap::new();
    for (k, val) in cams_v {
        if k != "*" && !valid_camera(k) {
            return None;
        }
        let m = val.as_object()?;
        if m.len() != 2 {
            return None;
        }
        let min = get_u64(m.get("min"))?;
        let max = get_u64(m.get("max"))?;
        if min > max {
            return None;
        }
        cameras.insert(k.clone(), Cam { min, max });
    }
    if !cameras.contains_key("*") {
        return None;
    }
    Some(Policy { reserve, cameras })
}

pub fn parse_hold(v: &Value) -> Option<Hold> {
    let o = v.as_object()?;
    if o.len() != 4 {
        return None;
    }
    let id = o.get("id")?.as_str()?;
    if !valid_id(id) {
        return None;
    }
    let camera = o.get("camera")?.as_str()?;
    if !valid_camera(camera) {
        return None;
    }
    let from = get_i64(o.get("from"))?;
    let to = get_i64(o.get("to"))?;
    if from < 0 || to < 0 || from >= to {
        return None;
    }
    Some(Hold {
        id: id.to_string(),
        camera: camera.to_string(),
        from,
        to,
    })
}

// ---------- state file (SHA-256 sealed) ----------

pub fn state_path(dir: &Path) -> PathBuf {
    dir.join("state.json")
}

pub fn sha256_hex(b: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b);
    h.finalize().iter().map(|x| format!("{:02x}", x)).collect()
}

pub fn state_to_json(s: &State) -> Value {
    let policy = match &s.policy {
        None => Value::Null,
        Some(p) => {
            let mut m = Map::new();
            for (k, c) in &p.cameras {
                m.insert(k.clone(), json!({"min": c.min, "max": c.max}));
            }
            json!({"reserve": p.reserve, "cameras": m})
        }
    };
    let holds: Vec<Value> = s
        .holds
        .values()
        .map(|h| {
            json!({"id": h.id, "camera": h.camera, "from": h.from, "to": h.to})
        })
        .collect();
    json!({"policy": policy, "holds": holds})
}

fn parse_loaded(v: &Value) -> Option<State> {
    let o = v.as_object()?;
    if o.len() != 2 {
        return None;
    }
    let pol = match o.get("policy")? {
        Value::Null => None,
        p => Some(parse_policy(p)?),
    };
    let arr = o.get("holds")?.as_array()?;
    let mut holds = BTreeMap::new();
    for h in arr {
        let ho = h.as_object()?;
        if ho.len() != 4 {
            return None;
        }
        let id = ho.get("id")?.as_str()?;
        if !valid_id(id) {
            return None;
        }
        let camera = ho.get("camera")?.as_str()?;
        if !valid_camera(camera) {
            return None;
        }
        let from = get_i64(ho.get("from"))?;
        let to = get_i64(ho.get("to"))?;
        if from < 0 || to <= from {
            return None;
        }
        if holds.contains_key(id) {
            return None;
        }
        holds.insert(
            id.to_string(),
            Hold {
                id: id.to_string(),
                camera: camera.to_string(),
                from,
                to,
            },
        );
    }
    Some(State { policy: pol, holds })
}

fn damaged_result() -> Loaded {
    Loaded {
        state: State::default(),
        damaged: true,
    }
}

pub fn load_state(dir: &Path) -> Loaded {
    let data = match fs::read(state_path(dir)) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Loaded {
                state: State::default(),
                damaged: false,
            }
        }
        Err(_) => return damaged_result(),
    };
    if data.is_empty() {
        return damaged_result();
    }
    let text = match String::from_utf8(data) {
        Ok(t) => t,
        Err(_) => return damaged_result(),
    };
    let mut lines = text.splitn(2, '\n');
    let l1 = match lines.next() {
        Some(l) => l,
        None => return damaged_result(),
    };
    let l2 = match lines.next() {
        Some(l) => l,
        None => return damaged_result(),
    };
    let payload = l2.strip_suffix('\n').unwrap_or(l2);
    if sha256_hex(payload.as_bytes()) != l1 {
        return damaged_result();
    }
    let v: Value = match serde_json::from_str(payload) {
        Ok(v) => v,
        Err(_) => return damaged_result(),
    };
    match parse_loaded(&v) {
        Some(s) => Loaded {
            state: s,
            damaged: false,
        },
        None => damaged_result(),
    }
}

/// Writes the sealed state atomically: temp file, fsync the file, rename, fsync the
/// dir. Every step's error propagates: a change is answered 200 only when the new
/// file is durable (an answered change must survive a power cut), 507 when the state
/// disk is full. The old state.json stays valid until the rename; on any failure the
/// temp file is removed, so a later change can be stored once space returns.
pub fn save_state(dir: &Path, s: &State) -> std::io::Result<()> {
    fs::create_dir_all(dir)?;
    let payload = state_to_json(s).to_string();
    let content = format!("{}\n{}\n", sha256_hex(payload.as_bytes()), payload);
    let tmp = dir.join(".state.json.tmp");
    let r = (|| -> std::io::Result<()> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(content.as_bytes())?;
        f.flush()?;
        f.sync_all()?; // temp file's bytes durable
        drop(f);
        fs::rename(&tmp, state_path(dir))?; // atomic: old file or new file
        // Durable rename: fsync the dir; a failure means the rename can be lost,
        // so this is NOT a committed change (507), never a 200.
        let d = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY)
            .open(dir)?;
        d.sync_all()?;
        Ok(())
    })();
    if r.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    r
}

// ---------- filesystem ----------

pub fn free_bytes(p: &Path) -> Option<u64> {
    let c = std::ffi::CString::new(p.to_str()?).ok()?;
    let mut sf: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut sf) } != 0 {
        return None;
    }
    Some(sf.f_bavail as u64 * sf.f_frsize as u64)
}

/// Lists all valid segments: real camera directories, regular files with valid names.
pub fn scan(video_dir: &Path) -> Vec<Seg> {
    let mut out = Vec::new();
    let cams = match fs::read_dir(video_dir) {
        Ok(c) => c,
        Err(_) => return out,
    };
    for ce in cams.flatten() {
        let ft = match ce.file_type() {
            Ok(t) => t,
            Err(_) => continue,
        };
        if !ft.is_dir() {
            continue;
        }
        let cname = ce.file_name().to_string_lossy().to_string();
        if !valid_camera(&cname) {
            continue;
        }
        let files = match fs::read_dir(ce.path()) {
            Ok(f) => f,
            Err(_) => continue,
        };
        for fe in files.flatten() {
            let ft = match fe.file_type() {
                Ok(t) => t,
                Err(_) => continue,
            };
            if !ft.is_file() {
                continue;
            }
            let name = fe.file_name().to_string_lossy().to_string();
            let (start, len) = match parse_seg_name(&name) {
                Some(v) => v,
                None => continue,
            };
            let size = fe.metadata().map(|m| m.len()).unwrap_or(0);
            out.push(Seg {
                camera: cname.clone(),
                start,
                len,
                size,
                path: fe.path(),
            });
        }
    }
    out
}

pub fn read_clock(file: &Path) -> Option<i64> {
    let s = fs::read_to_string(file).ok()?;
    s.trim().parse::<i64>().ok()
}

// ---------- deletion plan ----------

/// Rule 4: the time is never later than 10 minutes after the newest segment end.
pub fn eff_now(clock: Option<i64>, segs: &[Seg]) -> Option<i64> {
    let c = clock?;
    let newest = segs.iter().map(|s| s.end()).max();
    Some(match newest {
        Some(e) => c.min(e.saturating_add(600_000)),
        None => c,
    })
}

pub fn cam_limits<'a>(p: &'a Policy, cam: &str) -> Option<&'a Cam> {
    p.cameras.get(cam).or_else(|| p.cameras.get("*"))
}

pub fn is_held(s: &Seg, holds: &BTreeMap<String, Hold>) -> bool {
    holds
        .values()
        .any(|h| h.camera == s.camera && s.start < h.to && s.end() > h.from)
}

/// Space-rule candidates in deletion order: first segments ended more than their
/// camera's min ago (oldest start first), then the rest (oldest start first).
/// Held segments are never included.
pub fn plan_space(
    segs: &[Seg],
    policy: &Policy,
    holds: &BTreeMap<String, Hold>,
    eff: Option<i64>,
) -> Vec<(PathBuf, u64)> {
    let mut cands: Vec<&Seg> = segs.iter().filter(|s| !is_held(s, holds)).collect();
    cands.sort_by_key(|s| (s.start, s.path.clone()));
    let mut out = Vec::new();
    let mut picked = vec![false; cands.len()];
    if let Some(t) = eff {
        for (i, s) in cands.iter().enumerate() {
            let eligible = cam_limits(policy, &s.camera)
                .map(|c| t.saturating_sub(s.end()) > (c.min as i64).saturating_mul(1000))
                .unwrap_or(false);
            if eligible {
                picked[i] = true;
                out.push((s.path.clone(), s.size));
            }
        }
    }
    for (i, s) in cands.iter().enumerate() {
        if !picked[i] {
            out.push((s.path.clone(), s.size));
        }
    }
    out
}

/// Age-rule candidates: non-held segments that ended more than max ago.
pub fn plan_age(
    segs: &[Seg],
    policy: &Policy,
    holds: &BTreeMap<String, Hold>,
    eff: Option<i64>,
) -> Vec<(PathBuf, u64)> {
    let mut out = Vec::new();
    if let Some(t) = eff {
        for s in segs.iter().filter(|s| !is_held(s, holds)) {
            if let Some(c) = cam_limits(policy, &s.camera) {
                if t.saturating_sub(s.end()) > (c.max as i64).saturating_mul(1000) {
                    out.push((s.path.clone(), s.size));
                }
            }
        }
    }
    out
}

/// Deletes along the space plan, oldest first. Free space is credited ONLY for files
/// the delete actually removed: a file that cannot be deleted (immutable, EPERM)
/// never counts toward the target and never stops the others. Stops the moment the
/// running free total reaches the reserve. Returns (new free, deleted paths).
pub fn exec_space(
    plan: &[(PathBuf, u64)],
    free: u64,
    reserve: u64,
    del: &mut dyn FnMut(&Path) -> std::io::Result<()>,
) -> (u64, Vec<PathBuf>) {
    let mut f = free;
    let mut gone = Vec::new();
    for (p, sz) in plan {
        if f >= reserve {
            break;
        }
        if del(p).is_ok() {
            f = f.saturating_add(*sz);
            gone.push(p.clone());
        }
    }
    (f, gone)
}

// ---------- server ----------

#[derive(Clone, Debug)]
pub struct Status {
    pub state: &'static str,
    pub free: u64,
    pub segments: u64,
    pub bytes: u64,
    pub held: u64,
}

pub struct App {
    pub state: Mutex<State>,
    pub damaged: AtomicBool,
    pub status: RwLock<Status>,
    /// Bumped on every committed change. Lets the engine tell a disk snapshot that
    /// predates a handler's commit from one that includes it (no lost-hold window).
    pub ver: std::sync::atomic::AtomicU64,
}

impl App {
    fn status_json(&self) -> String {
        let s = self.status.read().unwrap();
        json!({
            "state": s.state,
            "free": s.free,
            "segments": s.segments,
            "bytes": s.bytes,
            "held": s.held,
        })
        .to_string()
    }

    fn holds_json(&self) -> String {
        let st = self.state.lock().unwrap();
        let arr: Vec<Value> = st
            .holds
            .values()
            .map(|h| json!({"id": h.id, "camera": h.camera, "from": h.from, "to": h.to}))
            .collect();
        json!({"holds": arr}).to_string()
    }
}

fn engine(video_dir: PathBuf, state_dir: PathBuf, clock_file: PathBuf, app: Arc<App>) {
    loop {
        let clock = read_clock(&clock_file);
        let segs = scan(&video_dir);
        let v0 = app.ver.load(Ordering::SeqCst);
        let loaded = load_state(&state_dir);
        {
            // The state lock is held from planning through the LAST delete. A handler
            // commits its change (and answers 200) under this same lock, so a commit
            // is serialized against the whole plan+delete:
            //  - commit lands first  -> the plan sees the new hold, its segments are
            //    not planned, so nothing the hold covers is deleted after the 200;
            //  - deletes land first  -> those files are gone before the 200, so they
            //    are not "segments that existed when the hold was answered".
            // There is no window where a 200'ed hold's segments are deleted.
            let mut st = app.state.lock().unwrap();
            if loaded.damaged {
                app.damaged.store(true, Ordering::SeqCst);
            } else {
                app.damaged.store(false, Ordering::SeqCst);
                if app.ver.load(Ordering::SeqCst) == v0 {
                    *st = loaded.state;
                }
            }
            let bytes: u64 = segs.iter().map(|s| s.size).sum();
            let held = segs.iter().filter(|s| is_held(s, &st.holds)).count() as u64;
            let mut free = free_bytes(&video_dir).unwrap_or(0);
            let reserve = st.policy.as_ref().map(|p| p.reserve).unwrap_or(0);
            let stopped = app.damaged.load(Ordering::SeqCst) || st.policy.is_none();
            let state_str = if stopped {
                "stopped"
            } else if free < reserve {
                "short"
            } else {
                "ok"
            };
            {
                let mut g = app.status.write().unwrap();
                *g = Status {
                    state: state_str,
                    free,
                    segments: segs.len() as u64,
                    bytes,
                    held,
                };
            }
            if !stopped {
                let policy = st.policy.as_ref().unwrap();
                let eff = eff_now(clock, &segs);
                let mut deleted: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();
                if free < reserve {
                    let plan = plan_space(&segs, policy, &st.holds, eff);
                    let (f2, gone) = exec_space(&plan, free, reserve, &mut |p| fs::remove_file(p));
                    free = f2;
                    deleted.extend(gone);
                }
                for (p, _sz) in plan_age(&segs, policy, &st.holds, eff) {
                    if deleted.insert(p.clone()) {
                        let _ = fs::remove_file(&p);
                    }
                }
            }
        }
        thread::sleep(Duration::from_millis(250));
    }
}

fn respond(rq: tiny_http::Request, code: u16, body: &str) {
    let ct = tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap();
    let _ = rq.respond(
        tiny_http::Response::from_string(body)
            .with_status_code(tiny_http::StatusCode(code))
            .with_header(ct),
    );
}

fn json_body(body: &str) -> Option<Value> {
    serde_json::from_str(body).ok()
}

fn handle(mut rq: tiny_http::Request, app: &Arc<App>, state_dir: &Path) {
    use tiny_http::Method;
    let method = rq.method();
    let path = rq.url().split('?').next().unwrap_or("/").to_string();
    let known = matches!(path.as_str(), "/status" | "/holds" | "/policy" | "/hold")
        || path.starts_with("/hold/");
    if !known {
        return respond(rq, 404, "{\"error\":\"not found\"}");
    }
    let is_get = matches!(method, Method::Get | Method::Head);
    if is_get && path == "/status" {
        return respond(rq, 200, &app.status_json());
    }
    if is_get && path == "/holds" {
        return respond(rq, 200, &app.holds_json());
    }
    let is_put = matches!(method, Method::Put);
    let is_del = matches!(method, Method::Delete);
    if !(is_put || is_del) {
        return respond(rq, 405, "{\"error\":\"method not allowed\"}");
    }
    let mut raw = Vec::new();
    if is_put {
        let _ = rq.as_reader().read_to_end(&mut raw);
    }
    let body = String::from_utf8_lossy(&raw).to_string();

    if app.damaged.load(Ordering::SeqCst) {
        return respond(rq, 503, "{\"error\":\"damaged records\"}");
    }

    if is_put && path == "/policy" {
        let v = match json_body(&body) {
            Some(v) => v,
            None => return respond(rq, 400, "{\"error\":\"malformed\"}"),
        };
        let policy = match parse_policy(&v) {
            Some(p) => p,
            None => return respond(rq, 400, "{\"error\":\"malformed\"}"),
        };
        let mut st = app.state.lock().unwrap();
        let mut cand = st.clone();
        cand.policy = Some(policy);
        if let Err(_) = save_state(state_dir, &cand) {
            return respond(rq, 507, "{\"error\":\"state disk full\"}");
        }
        *st = cand;
        app.ver.fetch_add(1, Ordering::SeqCst);
        return respond(rq, 200, "{}");
    }

    if is_put && path == "/hold" {
        let v = match json_body(&body) {
            Some(v) => v,
            None => return respond(rq, 400, "{\"error\":\"malformed\"}"),
        };
        let h = match parse_hold(&v) {
            Some(h) => h,
            None => return respond(rq, 400, "{\"error\":\"malformed\"}"),
        };
        let mut st = app.state.lock().unwrap();
        let mut cand = st.clone();
        if let Some(ex) = cand.holds.get(&h.id) {
            if ex == &h {
                return respond(rq, 200, "{}");
            }
            return respond(rq, 409, "{\"error\":\"conflict\"}");
        }
        cand.holds.insert(h.id.clone(), h);
        if let Err(_) = save_state(state_dir, &cand) {
            return respond(rq, 507, "{\"error\":\"state disk full\"}");
        }
        *st = cand;
        app.ver.fetch_add(1, Ordering::SeqCst);
        return respond(rq, 200, "{}");
    }

    if is_del && path.starts_with("/hold/") {
        let id = &path["/hold/".len()..];
        if !valid_id(id) {
            return respond(rq, 400, "{\"error\":\"malformed\"}");
        }
        let mut st = app.state.lock().unwrap();
        let mut cand = st.clone();
        if cand.holds.remove(id).is_none() {
            return respond(rq, 404, "{\"error\":\"not found\"}");
        }
        if let Err(_) = save_state(state_dir, &cand) {
            return respond(rq, 507, "{\"error\":\"state disk full\"}");
        }
        *st = cand;
        app.ver.fetch_add(1, Ordering::SeqCst);
        return respond(rq, 200, "{}");
    }

    respond(rq, 405, "{\"error\":\"method not allowed\"}");
}

// ---------- unit tests ----------

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn seg(cam: &str, start: i64, len: u64, size: u64) -> Seg {
        Seg {
            camera: cam.into(),
            start,
            len,
            size,
            path: PathBuf::from(format!("/v/{cam}/{start}-{len}.mp4")),
        }
    }

    fn pol(reserve: u64, min: u64, max: u64) -> Policy {
        let mut cameras = BTreeMap::new();
        cameras.insert("*".into(), Cam { min, max });
        Policy { reserve, cameras }
    }

    fn names(paths: &[PathBuf]) -> Vec<String> {
        paths
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().to_string())
            .collect()
    }

    #[test]
    fn parse_seg_name_ok_and_bad() {
        assert_eq!(parse_seg_name("1700000000000-5000.mp4"), Some((1700000000000, 5000)));
        assert_eq!(parse_seg_name("1700000000000-1.mp4"), Some((1700000000000, 1)));
        assert_eq!(parse_seg_name("1700000000000-60000.mp4"), Some((1700000000000, 60000)));
        for bad in [
            "1700000000000-0.mp4",
            "1700000000000-01.mp4",
            "1700000000000-60001.mp4",
            "17000000000000-1.mp4",
            "170000000000-1.mp4",
            "-1700000000000-1.mp4",
            "1700000000000-.mp4",
            ".mp4",
            "tmp.mp4",
            "1700000000000-1.mp4.tmp",
            "1700000000000-1.MP4",
            "1700000000000a-1.mp4",
        ] {
            assert_eq!(parse_seg_name(bad), None, "should not parse: {bad}");
        }
    }

    #[test]
    fn parse_policy_ok() {
        let p = parse_policy(&json!({
            "reserve": 0,
            "cameras": {"*": {"min": 0, "max": 0}, "cam-1": {"min": 5, "max": 10}}
        }))
        .unwrap();
        assert_eq!(p.reserve, 0);
        assert_eq!(p.cameras.get("*"), Some(&Cam { min: 0, max: 0 }));
        assert_eq!(p.cameras.get("cam-1"), Some(&Cam { min: 5, max: 10 }));
    }

    #[test]
    fn parse_policy_bad() {
        assert!(parse_policy(&json!({"reserve": 1, "cameras": {"a": {"min": 0, "max": 1}}})).is_none());
        assert!(parse_policy(&json!({"reserve": 1, "cameras": {"*": {"min": 3, "max": 2}}})).is_none());
        assert!(parse_policy(&json!({"reserve": -1, "cameras": {"*": {"min": 0, "max": 1}}})).is_none());
        assert!(parse_policy(&json!({"reserve": 1.5, "cameras": {"*": {"min": 0, "max": 1}}})).is_none());
        assert!(parse_policy(&json!({"reserve": 1, "cameras": "x"})).is_none());
        assert!(parse_policy(&json!({"reserve": 1})).is_none());
        assert!(parse_policy(&json!({"cameras": {"*": {"min": 0, "max": 1}}})).is_none());
        assert!(parse_policy(&json!({"reserve": 1, "cameras": {"*": {"min": 0}}})).is_none());
        assert!(
            parse_policy(&json!({"reserve": 1, "cameras": {"*": {"min": 0, "max": 1, "x": 2}}})).is_none()
        );
        assert!(parse_policy(&json!({"reserve": 1, "cameras": {"Bad": {"min": 0, "max": 1}, "*": {"min": 0, "max": 1}}})).is_none());
        assert!(parse_policy(&json!({"reserve": 1, "cameras": {"*": {"min": 0, "max": "1"}}})).is_none());
    }

    #[test]
    fn parse_hold_ok_bad() {
        let h = parse_hold(&json!({"id": "my-hold", "camera": "cam-1", "from": 0, "to": 10})).unwrap();
        assert_eq!(h.id, "my-hold");
        assert_eq!(h.from, 0);
        assert_eq!(h.to, 10);
        assert!(parse_hold(&json!({"id": "AB", "camera": "c", "from": 0, "to": 10})).is_none());
        assert!(parse_hold(&json!({"id": "a", "camera": "C", "from": 0, "to": 10})).is_none());
        assert!(parse_hold(&json!({"id": "a", "camera": "c", "from": 5, "to": 5})).is_none());
        assert!(parse_hold(&json!({"id": "a", "camera": "c", "from": 6, "to": 5})).is_none());
        assert!(parse_hold(&json!({"id": "a", "camera": "c", "from": -1, "to": 5})).is_none());
        assert!(parse_hold(&json!({"id": "a", "camera": "c", "from": 1.5, "to": 5})).is_none());
        assert!(parse_hold(&json!({"id": "a", "camera": "c", "to": 5})).is_none());
        assert!(parse_hold(&json!({"id": "a", "camera": "c", "from": 0, "to": 5, "x": 1})).is_none());
    }

    #[test]
    fn state_roundtrip_and_damage() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = State::default();
        s.policy = Some(parse_policy(&json!({"reserve": 10, "cameras": {"*": {"min": 1, "max": 2}}})).unwrap());
        s.holds.insert(
            "a".into(),
            parse_hold(&json!({"id": "a", "camera": "c1", "from": 0, "to": 5})).unwrap(),
        );
        save_state(dir.path(), &s).unwrap();
        let l = load_state(dir.path());
        assert!(!l.damaged);
        assert_eq!(l.state, s);

        let p = state_path(dir.path());
        let mut bytes = fs::read(&p).unwrap();
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0x01;
        fs::write(&p, &bytes).unwrap();
        assert!(load_state(dir.path()).damaged);

        // truncate the end
        let mut bytes = fs::read(state_path(dir.path())).unwrap();
        let n = bytes.len();
        bytes.truncate(n - 5);
        fs::write(&p, &bytes).unwrap();
        assert!(load_state(dir.path()).damaged);

        // emptied file
        fs::write(&p, "").unwrap();
        assert!(load_state(dir.path()).damaged);

        // missing file: no policy, not damaged
        fs::remove_file(&p).unwrap();
        let l = load_state(dir.path());
        assert!(!l.damaged);
        assert!(l.state.policy.is_none());
    }

    #[test]
    fn held_overlap() {
        let mut holds = BTreeMap::new();
        holds.insert(
            "h".into(),
            Hold {
                id: "h".into(),
                camera: "c".into(),
                from: 1000,
                to: 1500,
            },
        );
        assert!(!is_held(&seg("c", 1500, 500, 1), &holds)); // touches at 1500 only
        assert!(!is_held(&seg("c", 500, 500, 1), &holds)); // ends exactly at 1000
        assert!(is_held(&seg("c", 1499, 1, 1), &holds));
        assert!(is_held(&seg("c", 1200, 100, 1), &holds));
        assert!(!is_held(&seg("other", 1200, 100, 1), &holds));
    }

    #[test]
    fn eff_now_capped() {
        let segs = vec![seg("c", 999_000_000_000, 1000, 1)]; // end 999_000_001_000
        assert_eq!(eff_now(Some(999_000_000_500), &segs), Some(999_000_000_500)); // under the cap
        assert_eq!(eff_now(Some(1_000_000_000_000), &segs), Some(999_000_601_000)); // capped
        assert_eq!(eff_now(Some(1e15 as i64), &segs), Some(999_000_601_000));
        assert_eq!(eff_now(None, &segs), None);
    }

    /// Mirrors what the engine loop does: space plan executed with real accounting,
    /// then age. `real` = the files that exist; deleting a missing one fails, like
    /// an immutable file that cannot be unlinked.
    fn run_del(
        segs: &[Seg],
        p: &Policy,
        holds: &BTreeMap<String, Hold>,
        clock: Option<i64>,
        free: u64,
        reserve: u64,
    ) -> Vec<String> {
        let eff = eff_now(clock, segs);
        let mut real: std::collections::HashSet<PathBuf> =
            segs.iter().map(|s| s.path.clone()).collect();
        let mut gone: Vec<PathBuf> = Vec::new();
        if free < reserve {
            let plan = plan_space(segs, p, holds, eff);
            let (_f, g) = exec_space(&plan, free, reserve, &mut |pp| {
                if real.remove(pp) {
                    Ok(())
                } else {
                    Err(std::io::Error::from_raw_os_error(1))
                }
            });
            gone = g;
        }
        for (pp, _sz) in plan_age(segs, p, holds, eff) {
            if !gone.contains(&pp) && real.remove(&pp) {
                gone.push(pp);
            }
        }
        names(&gone)
    }

    #[test]
    fn plan_space_oldest_first() {
        let segs = vec![
            seg("c", 30, 1000, 10),
            seg("c", 10, 1000, 10),
            seg("c", 20, 1000, 10),
        ];
        let p = pol(10, 0, 1000);
        let plan = run_del(&segs, &p, &BTreeMap::new(), Some(1_000_000), 0, 10);
        assert_eq!(plan, vec!["10-1000.mp4"]);
        let plan = run_del(&segs, &p, &BTreeMap::new(), Some(1_000_000), 0, 15);
        assert_eq!(plan, vec!["10-1000.mp4", "20-1000.mp4"]);
        let plan = run_del(&segs, &p, &BTreeMap::new(), Some(1_000_000), 0, 25);
        assert_eq!(plan, vec!["10-1000.mp4", "20-1000.mp4", "30-1000.mp4"]);
        // never deletes more than needed
        let plan = run_del(&segs, &p, &BTreeMap::new(), Some(1_000_000), 100, 10);
        assert!(plan.is_empty());
    }

    #[test]
    fn plan_min_phase_then_rest() {
        // t = 100000. A ended 99000ms ago (min 5000 -> eligible). B ended 4000ms ago (not).
        let segs = vec![seg("c", 0, 1000, 10), seg("c", 95000, 1000, 10)];
        let p = pol(10, 5, 1000);
        let plan = run_del(&segs, &p, &BTreeMap::new(), Some(100_000), 0, 10);
        assert_eq!(plan, vec!["0-1000.mp4"]);
        let plan = run_del(&segs, &p, &BTreeMap::new(), Some(100_000), 0, 15);
        assert_eq!(plan, vec!["0-1000.mp4", "95000-1000.mp4"]);
    }

    #[test]
    fn plan_clock_unreadable() {
        // no age deletes
        let segs = vec![seg("c", 0, 1000, 10)]; // ended long ago, max 1s
        let p = pol(0, 5000, 1);
        let plan = run_del(&segs, &p, &BTreeMap::new(), None, 1000, 0);
        assert!(plan.is_empty());
        // space still deletes: all count as inside min, so phase 2 oldest first
        let segs = vec![seg("c", 10, 1000, 10), seg("c", 20, 1000, 10)];
        let p = pol(10, 5000, 1);
        let plan = run_del(&segs, &p, &BTreeMap::new(), None, 0, 10);
        assert_eq!(plan, vec!["10-1000.mp4"]);
    }

    #[test]
    fn plan_age_rule() {
        let t = 100_000;
        let segs = vec![seg("c", 94_000, 1000, 10), seg("c", 98_500, 1000, 10)];
        let p = pol(0, 0, 1); // max 1s
        let plan = run_del(&segs, &p, &BTreeMap::new(), Some(t), 1000, 0);
        assert_eq!(plan, vec!["94000-1000.mp4"]);
        // clock capped at newest end + 10min: eff = 100000+600000... newest end = 99500
        let p = pol(0, 0, 700); // max 700s: eff-end = 600000 <= 700000 -> not deleted
        let plan = run_del(&segs, &p, &BTreeMap::new(), Some(1e15 as i64), 1000, 0);
        assert!(plan.is_empty());
        let p = pol(0, 0, 605); // eff-end: 604500/600000, both <= 605000 -> not deleted
        let plan = run_del(&segs, &p, &BTreeMap::new(), Some(1e15 as i64), 1000, 0);
        assert!(plan.is_empty());
        let p = pol(0, 0, 604); // 604500 > 604000 -> the older one is deleted
        let plan = run_del(&segs, &p, &BTreeMap::new(), Some(1e15 as i64), 1000, 0);
        assert_eq!(plan, vec!["94000-1000.mp4"]);
    }

    #[test]
    fn plan_held_never_deleted() {
        let segs = vec![seg("c", 10, 1000, 10), seg("c", 20, 1000, 10)];
        let mut holds = BTreeMap::new();
        holds.insert(
            "h".into(),
            Hold {
                id: "h".into(),
                camera: "c".into(),
                from: 0,
                to: 1_000_000,
            },
        );
        let p = pol(10, 0, 1000);
        let plan = run_del(&segs, &p, &holds, Some(1_000_000), 0, 10);
        assert!(plan.is_empty());
    }

    #[test]
    fn exec_space_credits_only_real_deletes() {
        // Five 1 MiB segments; the 3 oldest cannot be deleted (like chattr +i: EPERM).
        let plan: Vec<(PathBuf, u64)> = (0..5u64)
            .map(|i| (PathBuf::from(format!("/v/c/{i}-1000.mp4")), 1_048_576u64))
            .collect();
        let mi = 1_048_576u64;
        let mut attempts = 0;
        let (f, gone) = exec_space(&plan, 0, 5 * mi, &mut |p| {
            attempts += 1;
            let n = p.file_name().unwrap().to_string_lossy().to_string();
            if n.starts_with('0') || n.starts_with('1') || n.starts_with('2') {
                Err(std::io::Error::from_raw_os_error(1))
            } else {
                Ok(())
            }
        });
        assert_eq!(attempts, 5, "failures must not stop the others");
        assert_eq!(gone.len(), 2, "only the two real deletes count toward the target");
        assert_eq!(f, 2 * mi, "the 3 failures contributed no space");
        // stop the moment the target is reached, never overshoot
        let (f2, gone2) = exec_space(&plan, 0, 3 * mi, &mut |_| Ok(()));
        assert_eq!(gone2.len(), 3);
        assert_eq!(f2, 3 * mi);
        // delete everything if the target is unreachable
        let (f3, gone3) = exec_space(&plan, 0, 99 * mi, &mut |_| Ok(()));
        assert_eq!(gone3.len(), 5);
        assert_eq!(f3, 5 * mi);
    }

    #[test]
    fn camera_name_validation() {
        assert!(valid_camera("a"));
        assert!(valid_camera("cam-01"));
        assert!(!valid_camera(""));
        assert!(!valid_camera("Cam"));
        assert!(!valid_camera(&"a".repeat(41)));
        assert!(!valid_camera("cam_1"));
        assert!(!valid_camera("cam 1"));
    }
}

pub fn start() -> std::io::Result<()> {
    let port: u16 = env::var("PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(8080);
    let video_dir = PathBuf::from(env::var("VIDEO_DIR").unwrap_or_else(|_| "video".into()));
    let state_dir = PathBuf::from(env::var("STATE_DIR").unwrap_or_else(|_| "state".into()));
    let clock_file = PathBuf::from(env::var("CLOCK_FILE").unwrap_or_else(|_| "clock".into()));

    let loaded = load_state(&state_dir);
    let app = Arc::new(App {
        state: Mutex::new(loaded.state),
        damaged: AtomicBool::new(loaded.damaged),
        ver: std::sync::atomic::AtomicU64::new(0),
        status: RwLock::new(Status {
            state: "stopped",
            free: 0,
            segments: 0,
            bytes: 0,
            held: 0,
        }),
    });

    let engine_state_dir = state_dir.clone();
    let engine_app = app.clone();
    thread::spawn(move || engine(video_dir, engine_state_dir, clock_file, engine_app));

    let server = tiny_http::Server::http(("127.0.0.1", port))
        .map_err(|e| std::io::Error::other(format!("bind: {e}")))?;
    for rq in server.incoming_requests() {
        let a = app.clone();
        let sd = state_dir.clone();
        thread::spawn(move || handle(rq, &a, &sd));
    }
    Ok(())
}
