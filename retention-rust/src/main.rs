// Retention: deletes old video so the video disk never fills, and never
// deletes video under a hold. See NOTES.md.

use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap};
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

const RECORDS: &str = "records";
const RECORDS_TMP: &str = "records.tmp";
const MAGIC: &str = "NUHK-RETENTION-1";
const MAX_BODY: usize = 1 << 20;
const CLOCK_SLACK_MS: i128 = 600_000;

// ---------------------------------------------------------------- model

#[derive(Clone, PartialEq, Debug)]
struct Hold {
    camera: String,
    from: u64,
    to: u64,
}

#[derive(Clone, Debug)]
struct Policy {
    reserve: u64,
    cams: HashMap<String, (u64, u64)>,
}

impl Policy {
    /// (min, max) in seconds for a camera. "*" is always present after
    /// validation; the fallback never deletes for age.
    fn limits(&self, cam: &str) -> (u64, u64) {
        self.cams
            .get(cam)
            .or_else(|| self.cams.get("*"))
            .copied()
            .unwrap_or((u64::MAX, u64::MAX))
    }
}

struct State {
    damaged: bool,
    policy: Option<Policy>,
    holds: BTreeMap<String, Hold>,
    /// Bumped on every policy change; deletion passes abort if it moves.
    gen: u64,
}

impl State {
    fn active(&self) -> bool {
        !self.damaged && self.policy.is_some()
    }
}

struct Seg {
    cam: Arc<str>,
    start: u64,
    len: u32,
    size: u64,
    deleted: AtomicBool,
}

impl Seg {
    fn end(&self) -> i128 {
        self.start as i128 + self.len as i128
    }
    fn file_name(&self) -> String {
        format!("{:013}-{}.mp4", self.start, self.len)
    }
}

struct Index {
    segs: Vec<Seg>,
    newest_end: Option<i128>,
}

#[derive(Clone, Default)]
struct StatusCache {
    segments: u64,
    bytes: u64,
    held: u64,
}

struct Shared {
    video_dir: PathBuf,
    state_dir: PathBuf,
    clock_file: PathBuf,
    state: Mutex<State>,
    index: Mutex<Option<Arc<Index>>>,
    status: Mutex<StatusCache>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

// ---------------------------------------------------------------- validation

fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 40
        && s
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn parse_policy(v: &Value) -> Option<Policy> {
    let o = v.as_object()?;
    let reserve = o.get("reserve")?.as_u64()?;
    let cams_v = o.get("cameras")?.as_object()?;
    let mut cams = HashMap::new();
    for (k, cv) in cams_v {
        if k != "*" && !valid_name(k) {
            return None;
        }
        let co = cv.as_object()?;
        let min = co.get("min")?.as_u64()?;
        let max = co.get("max")?.as_u64()?;
        if min > max {
            return None;
        }
        cams.insert(k.clone(), (min, max));
    }
    if !cams.contains_key("*") {
        return None;
    }
    Some(Policy { reserve, cams })
}

fn parse_hold(v: &Value) -> Option<(String, Hold)> {
    let o = v.as_object()?;
    let id = o.get("id")?.as_str()?;
    let camera = o.get("camera")?.as_str()?;
    let from = o.get("from")?.as_u64()?;
    let to = o.get("to")?.as_u64()?;
    if !valid_name(id) || !valid_name(camera) || from >= to {
        return None;
    }
    Some((
        id.to_string(),
        Hold {
            camera: camera.to_string(),
            from,
            to,
        },
    ))
}

fn policy_to_value(p: &Policy) -> Value {
    let mut keys: Vec<&String> = p.cams.keys().collect();
    keys.sort();
    let mut cams = Map::new();
    for k in keys {
        let (mn, mx) = p.cams[k];
        cams.insert(k.clone(), json!({"min": mn, "max": mx}));
    }
    json!({"reserve": p.reserve, "cameras": Value::Object(cams)})
}

fn hold_to_value(id: &str, h: &Hold) -> Value {
    json!({"id": id, "camera": h.camera, "from": h.from, "to": h.to})
}

// ---------------------------------------------------------------- records

fn crc32(data: &[u8]) -> u32 {
    let mut c: u32 = 0xFFFF_FFFF;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            let mask = (c & 1).wrapping_neg();
            c = (c >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !c
}

fn header(body: &[u8]) -> String {
    format!("{} {} {:08x}\n", MAGIC, body.len(), crc32(body))
}

fn encode_records(policy: &Option<Policy>, holds: &BTreeMap<String, Hold>) -> Vec<u8> {
    let hv: Vec<Value> = holds.iter().map(|(id, h)| hold_to_value(id, h)).collect();
    let pv = match policy {
        Some(p) => policy_to_value(p),
        None => Value::Null,
    };
    let body = serde_json::to_vec(&json!({"policy": pv, "holds": hv})).unwrap_or_default();
    let mut out = header(&body).into_bytes();
    out.extend_from_slice(&body);
    out
}

type Records = (Option<Policy>, BTreeMap<String, Hold>);

/// Any difference from exactly what encode_records writes is damage.
fn decode_records(data: &[u8]) -> Option<Records> {
    let nl = data.iter().position(|&b| b == b'\n')?;
    let body = &data[nl + 1..];
    if &data[..nl + 1] != header(body).as_bytes() {
        return None;
    }
    let v: Value = serde_json::from_slice(body).ok()?;
    let o = v.as_object()?;
    let policy = match o.get("policy")? {
        Value::Null => None,
        pv => Some(parse_policy(pv)?),
    };
    let mut holds = BTreeMap::new();
    for hv in o.get("holds")?.as_array()? {
        let (id, h) = parse_hold(hv)?;
        if holds.insert(id, h).is_some() {
            return None;
        }
    }
    Some((policy, holds))
}

fn load_state(dir: &Path) -> State {
    let fresh = |damaged: bool| State {
        damaged,
        policy: None,
        holds: BTreeMap::new(),
        gen: 0,
    };
    match fs::read(dir.join(RECORDS)) {
        Ok(data) => match decode_records(&data) {
            Some((policy, holds)) => State {
                damaged: false,
                policy,
                holds,
                gen: 0,
            },
            None => {
                eprintln!("records damaged: stopped, changes refused");
                fresh(true)
            }
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => fresh(false),
        Err(e) => {
            eprintln!("records unreadable ({}): stopped, changes refused", e);
            fresh(true)
        }
    }
}

fn write_sync(p: &Path, data: &[u8]) -> io::Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(p)?;
    f.write_all(data)?;
    f.sync_all()
}

fn sync_dir(dir: &Path) {
    // Some filesystems refuse fsync on a directory; that is not fatal.
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}

/// Write-temp, fsync temp, fsync dir, rename, fsync the final file under its
/// final name, fsync dir. Err((e, renamed)): `renamed` tells whether the
/// final records may already hold the new content.
fn store(
    dir: &Path,
    policy: &Option<Policy>,
    holds: &BTreeMap<String, Hold>,
) -> Result<(), (io::Error, bool)> {
    let data = encode_records(policy, holds);
    let tmp = dir.join(RECORDS_TMP);
    let fin = dir.join(RECORDS);
    if let Err(e) = write_sync(&tmp, &data) {
        let _ = fs::remove_file(&tmp);
        return Err((e, false));
    }
    sync_dir(dir);
    if let Err(e) = fs::rename(&tmp, &fin) {
        let _ = fs::remove_file(&tmp);
        return Err((e, false));
    }
    // Force the records again under their final name, then the directory
    // entry, so the new content is on disk whatever the rename's fate.
    if let Err(e) = File::open(&fin).and_then(|f| f.sync_all()) {
        return Err((e, true));
    }
    sync_dir(dir);
    Ok(())
}

/// Stores the new records durably before anything is answered. If storing
/// fails after the rename, the old records are put back (best effort) so a
/// change answered 507 changes nothing.
fn persist(
    dir: &Path,
    policy: &Option<Policy>,
    holds: &BTreeMap<String, Hold>,
    old_policy: &Option<Policy>,
    old_holds: &BTreeMap<String, Hold>,
) -> io::Result<()> {
    match store(dir, policy, holds) {
        Ok(()) => Ok(()),
        Err((e, renamed)) => {
            if renamed {
                let _ = store(dir, old_policy, old_holds);
            }
            Err(e)
        }
    }
}

// ---------------------------------------------------------------- disk

fn free_bytes(p: &Path) -> Option<u64> {
    let c = CString::new(p.as_os_str().as_bytes()).ok()?;
    unsafe {
        let mut st: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c.as_ptr(), &mut st) != 0 {
            return None;
        }
        Some((st.f_bavail as u64).saturating_mul(st.f_frsize as u64))
    }
}

fn read_clock(p: &Path) -> Option<i128> {
    let s = fs::read_to_string(p).ok()?;
    let t = s.trim();
    if t.is_empty() || t.len() > 30 || !t.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    t.parse::<i128>().ok()
}

fn effective_now(clock: Option<i128>, newest_end: Option<i128>) -> Option<i128> {
    clock.map(|c| match newest_end {
        Some(e) => c.min(e + CLOCK_SLACK_MS),
        None => c,
    })
}

fn parse_seg_name(name: &str) -> Option<(u64, u32)> {
    let stem = name.strip_suffix(".mp4")?;
    let (s, l) = stem.split_once('-')?;
    if s.len() != 13 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if l.is_empty() || l.len() > 5 || !l.bytes().all(|b| b.is_ascii_digit()) || l.starts_with('0') {
        return None;
    }
    let start: u64 = s.parse().ok()?;
    let len: u32 = l.parse().ok()?;
    if !(1..=60000).contains(&len) {
        return None;
    }
    Some((start, len))
}

fn scan(video_dir: &Path) -> Vec<Seg> {
    let mut out = Vec::new();
    let rd = match fs::read_dir(video_dir) {
        Ok(r) => r,
        Err(_) => return out,
    };
    for ent in rd.flatten() {
        let os = ent.file_name();
        let name = match os.to_str() {
            Some(s) => s,
            None => continue,
        };
        if !valid_name(name) {
            continue;
        }
        // DirEntry::file_type does not follow symlinks.
        match ent.file_type() {
            Ok(t) if t.is_dir() => {}
            _ => continue,
        }
        let cam: Arc<str> = Arc::from(name);
        let rd2 = match fs::read_dir(ent.path()) {
            Ok(r) => r,
            Err(_) => continue,
        };
        for f in rd2.flatten() {
            let fos = f.file_name();
            let fname = match fos.to_str() {
                Some(s) => s,
                None => continue,
            };
            let (start, len) = match parse_seg_name(fname) {
                Some(x) => x,
                None => continue,
            };
            match f.file_type() {
                Ok(t) if t.is_file() => {}
                _ => continue,
            }
            let size = match f.metadata() {
                Ok(m) if m.is_file() => m.len(),
                _ => continue,
            };
            out.push(Seg {
                cam: cam.clone(),
                start,
                len,
                size,
                deleted: AtomicBool::new(false),
            });
        }
    }
    out
}

/// Deletes one segment without following any link: the camera directory is
/// opened with O_NOFOLLOW, the entry must be a regular file.
fn unlink_segment(video_dir: &Path, cam: &str, name: &str) -> io::Result<u64> {
    let dir = video_dir.join(cam);
    let dc = CString::new(dir.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "nul in path"))?;
    let nc = CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "nul in name"))?;
    let fd = unsafe {
        libc::open(
            dc.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let res = unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        if libc::fstatat(fd, nc.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) != 0 {
            Err(io::Error::last_os_error())
        } else if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            Err(io::Error::new(io::ErrorKind::Other, "not a regular file"))
        } else if libc::unlinkat(fd, nc.as_ptr(), 0) != 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(st.st_size as u64)
        }
    };
    unsafe {
        libc::close(fd);
    }
    res
}

// ---------------------------------------------------------------- deletion

fn overlaps(from: u64, to: u64, start: u64, end: i128) -> bool {
    (start as i128) < (to as i128) && (from as i128) < end
}

fn is_held(holds: &BTreeMap<String, Hold>, cam: &str, start: u64, end: i128) -> bool {
    holds
        .values()
        .any(|h| h.camera == cam && overlaps(h.from, h.to, start, end))
}

enum Del {
    Done(u64),
    Skip,
    Abort,
}

/// The hold check and the unlink happen under the state lock, so a hold
/// answered 200 is always seen by every later deletion.
fn try_delete(sh: &Shared, seg: &Seg, gen: u64) -> Del {
    let st = lock(&sh.state);
    if !st.active() || st.gen != gen {
        return Del::Abort;
    }
    if is_held(&st.holds, &seg.cam, seg.start, seg.end()) {
        return Del::Skip;
    }
    match unlink_segment(&sh.video_dir, &seg.cam, &seg.file_name()) {
        Ok(sz) => {
            seg.deleted.store(true, Ordering::Relaxed);
            Del::Done(sz)
        }
        Err(e) => {
            if e.kind() == io::ErrorKind::NotFound {
                seg.deleted.store(true, Ordering::Relaxed);
            }
            Del::Skip
        }
    }
}

fn snapshot(sh: &Shared) -> Option<(Policy, u64)> {
    let st = lock(&sh.state);
    if !st.active() {
        return None;
    }
    Some((st.policy.clone()?, st.gen))
}

fn age_pass(sh: &Shared, idx: &Index) {
    let (policy, gen) = match snapshot(sh) {
        Some(x) => x,
        None => return,
    };
    let now = match effective_now(read_clock(&sh.clock_file), idx.newest_end) {
        Some(n) => n,
        None => return,
    };
    for seg in &idx.segs {
        if seg.deleted.load(Ordering::Relaxed) {
            continue;
        }
        let (_, max) = policy.limits(&seg.cam);
        if now - seg.end() > (max as i128) * 1000 {
            if let Del::Abort = try_delete(sh, seg, gen) {
                return;
            }
        }
    }
}

fn space_pass(sh: &Shared) {
    let (policy, gen) = match snapshot(sh) {
        Some(x) => x,
        None => return,
    };
    let free = match free_bytes(&sh.video_dir) {
        Some(f) => f,
        None => return,
    };
    if free >= policy.reserve {
        return;
    }
    let idx_opt = lock(&sh.index).clone();
    let idx = match idx_opt {
        Some(i) => i,
        None => return,
    };
    let now = effective_now(read_clock(&sh.clock_file), idx.newest_end);
    let mut freed: u64 = 0;
    for phase in 0..2 {
        for seg in &idx.segs {
            if seg.deleted.load(Ordering::Relaxed) {
                continue;
            }
            let past_min = match now {
                Some(n) => {
                    let (min, _) = policy.limits(&seg.cam);
                    n - seg.end() > (min as i128) * 1000
                }
                None => false,
            };
            if (phase == 0) != past_min {
                continue;
            }
            match try_delete(sh, seg, gen) {
                Del::Abort => return,
                Del::Skip => continue,
                Del::Done(sz) => {
                    freed = freed.saturating_add(sz);
                    let measured = free_bytes(&sh.video_dir).unwrap_or(0);
                    let estimated = free.saturating_add(freed);
                    if measured.max(estimated) >= policy.reserve {
                        return;
                    }
                }
            }
        }
    }
}

fn scan_cycle(sh: &Shared) -> Duration {
    let t0 = Instant::now();
    let mut segs = scan(&sh.video_dir);
    segs.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then_with(|| a.cam.cmp(&b.cam))
            .then_with(|| a.len.cmp(&b.len))
    });
    let newest_end = segs.iter().map(|s| s.end()).max();
    let idx = Arc::new(Index { segs, newest_end });
    *lock(&sh.index) = Some(idx.clone());

    age_pass(sh, &idx);

    let by_cam: HashMap<String, Vec<(u64, u64)>> = {
        let st = lock(&sh.state);
        let mut m: HashMap<String, Vec<(u64, u64)>> = HashMap::new();
        for h in st.holds.values() {
            m.entry(h.camera.clone()).or_default().push((h.from, h.to));
        }
        m
    };
    let mut c = StatusCache::default();
    for s in &idx.segs {
        if s.deleted.load(Ordering::Relaxed) {
            continue;
        }
        c.segments += 1;
        c.bytes = c.bytes.saturating_add(s.size);
        if let Some(v) = by_cam.get(&*s.cam) {
            if v.iter().any(|&(f, t)| overlaps(f, t, s.start, s.end())) {
                c.held += 1;
            }
        }
    }
    *lock(&sh.status) = c;

    let target = Duration::from_millis(1000);
    let el = t0.elapsed();
    if el < target {
        target - el
    } else {
        Duration::from_millis(100)
    }
}

fn space_cycle(sh: &Shared) -> Duration {
    space_pass(sh);
    Duration::from_millis(25)
}

fn spawn_worker(sh: Arc<Shared>, f: fn(&Shared) -> Duration) {
    let _ = thread::Builder::new().spawn(move || loop {
        let d = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&sh)))
            .unwrap_or(Duration::from_secs(1));
        thread::sleep(d);
    });
}

// ---------------------------------------------------------------- API

type Resp = (u16, String);

fn reason(code: u16) -> &'static str {
    match code {
        100 => "Continue",
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        507 => "Insufficient Storage",
        _ => "Unknown",
    }
}

fn ok() -> Resp {
    (200, "{}".to_string())
}

fn err(code: u16) -> Resp {
    (code, json!({"error": reason(code)}).to_string())
}

fn put_policy(sh: &Shared, body: &[u8]) -> Resp {
    let v: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => return err(400),
    };
    let pol = match parse_policy(&v) {
        Some(p) => p,
        None => return err(400),
    };
    let mut st = lock(&sh.state);
    if st.damaged {
        return err(503);
    }
    let np = Some(pol);
    if persist(&sh.state_dir, &np, &st.holds, &st.policy, &st.holds).is_err() {
        return err(507);
    }
    st.policy = np;
    st.gen = st.gen.wrapping_add(1);
    ok()
}

fn put_hold(sh: &Shared, body: &[u8]) -> Resp {
    let v: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => return err(400),
    };
    let (id, h) = match parse_hold(&v) {
        Some(x) => x,
        None => return err(400),
    };
    let mut st = lock(&sh.state);
    if st.damaged {
        return err(503);
    }
    if let Some(existing) = st.holds.get(&id) {
        return if *existing == h { ok() } else { err(409) };
    }
    let mut nh = st.holds.clone();
    nh.insert(id, h);
    if persist(&sh.state_dir, &st.policy, &nh, &st.policy, &st.holds).is_err() {
        return err(507);
    }
    st.holds = nh;
    ok()
}

fn delete_hold(sh: &Shared, id: &str) -> Resp {
    let mut st = lock(&sh.state);
    if st.damaged {
        return err(503);
    }
    if !st.holds.contains_key(id) {
        return err(404);
    }
    let mut nh = st.holds.clone();
    nh.remove(id);
    if persist(&sh.state_dir, &st.policy, &nh, &st.policy, &st.holds).is_err() {
        return err(507);
    }
    st.holds = nh;
    ok()
}

fn get_holds(sh: &Shared) -> Resp {
    let st = lock(&sh.state);
    let list: Vec<Value> = st
        .holds
        .iter()
        .map(|(id, h)| hold_to_value(id, h))
        .collect();
    (200, json!({"holds": list}).to_string())
}

fn get_status(sh: &Shared) -> Resp {
    let (stopped, reserve) = {
        let st = lock(&sh.state);
        let reserve = st.policy.as_ref().map(|p| p.reserve).unwrap_or(0);
        (!st.active(), reserve)
    };
    let free = free_bytes(&sh.video_dir).unwrap_or(0);
    let c = lock(&sh.status).clone();
    let state = if stopped {
        "stopped"
    } else if free < reserve {
        "short"
    } else {
        "ok"
    };
    (
        200,
        json!({
            "state": state,
            "free": free,
            "segments": c.segments,
            "bytes": c.bytes,
            "held": c.held
        })
        .to_string(),
    )
}

fn route(sh: &Shared, req: &Request) -> Resp {
    let m = req.method.as_str();
    match req.path.as_str() {
        "/policy" => {
            if m == "PUT" {
                put_policy(sh, &req.body)
            } else {
                err(405)
            }
        }
        "/hold" => {
            if m == "PUT" {
                put_hold(sh, &req.body)
            } else {
                err(405)
            }
        }
        "/holds" => {
            if m == "GET" {
                get_holds(sh)
            } else {
                err(405)
            }
        }
        "/status" => {
            if m == "GET" {
                get_status(sh)
            } else {
                err(405)
            }
        }
        p => match p.strip_prefix("/hold/") {
            Some(id) if valid_name(id) => {
                if m == "DELETE" {
                    delete_hold(sh, id)
                } else {
                    err(405)
                }
            }
            _ => err(404),
        },
    }
}

// ---------------------------------------------------------------- HTTP

struct Request {
    method: String,
    path: String,
    body: Vec<u8>,
    close: bool,
}

enum ReadErr {
    Close,
    Bad(u16),
}

fn read_line(r: &mut BufReader<TcpStream>, buf: &mut Vec<u8>) -> Result<(), ReadErr> {
    buf.clear();
    let n = r
        .by_ref()
        .take(16 * 1024)
        .read_until(b'\n', buf)
        .map_err(|_| ReadErr::Close)?;
    if n == 0 {
        return Err(ReadErr::Close);
    }
    if buf.last() != Some(&b'\n') {
        return Err(ReadErr::Bad(400));
    }
    while matches!(buf.last().copied(), Some(b'\n') | Some(b'\r')) {
        buf.pop();
    }
    Ok(())
}

fn read_request(r: &mut BufReader<TcpStream>, w: &mut TcpStream) -> Result<Request, ReadErr> {
    let mut line = Vec::new();
    loop {
        read_line(r, &mut line)?;
        if !line.is_empty() {
            break;
        }
    }
    let text = String::from_utf8(line.clone()).map_err(|_| ReadErr::Bad(400))?;
    let parts: Vec<&str> = text.split_whitespace().collect();
    if parts.len() != 3 || !parts[2].starts_with("HTTP/1.") {
        return Err(ReadErr::Bad(400));
    }
    let method = parts[0].to_string();
    let path = parts[1].split('?').next().unwrap_or("").to_string();
    let mut close = parts[2] == "HTTP/1.0";
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut expect = false;
    let mut count = 0;
    loop {
        read_line(r, &mut line)?;
        if line.is_empty() {
            break;
        }
        count += 1;
        if count > 200 {
            return Err(ReadErr::Bad(400));
        }
        let h = String::from_utf8_lossy(&line).to_string();
        let (name, value) = match h.split_once(':') {
            Some(x) => x,
            None => return Err(ReadErr::Bad(400)),
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        match name.as_str() {
            "content-length" => {
                let n: usize = value.parse().map_err(|_| ReadErr::Bad(400))?;
                content_length = Some(n);
            }
            "transfer-encoding" => {
                if value.to_ascii_lowercase().contains("chunked") {
                    chunked = true;
                }
            }
            "connection" => {
                let v = value.to_ascii_lowercase();
                if v.contains("close") {
                    close = true;
                } else if v.contains("keep-alive") {
                    close = false;
                }
            }
            "expect" => {
                if value.eq_ignore_ascii_case("100-continue") {
                    expect = true;
                }
            }
            _ => {}
        }
    }
    if expect && (chunked || content_length.unwrap_or(0) > 0) {
        let _ = w.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
        let _ = w.flush();
    }
    let mut body: Vec<u8> = Vec::new();
    if chunked {
        loop {
            read_line(r, &mut line)?;
            let s = String::from_utf8_lossy(&line).to_string();
            let hex = s.split(';').next().unwrap_or("").trim();
            let n = usize::from_str_radix(hex, 16).map_err(|_| ReadErr::Bad(400))?;
            if n == 0 {
                loop {
                    read_line(r, &mut line)?;
                    if line.is_empty() {
                        break;
                    }
                }
                break;
            }
            if body.len().saturating_add(n) > MAX_BODY {
                return Err(ReadErr::Bad(413));
            }
            let old = body.len();
            body.resize(old + n, 0);
            r.read_exact(&mut body[old..]).map_err(|_| ReadErr::Close)?;
            read_line(r, &mut line)?;
        }
    } else if let Some(n) = content_length {
        if n > MAX_BODY {
            return Err(ReadErr::Bad(413));
        }
        body.resize(n, 0);
        r.read_exact(&mut body).map_err(|_| ReadErr::Close)?;
    }
    Ok(Request {
        method,
        path,
        body,
        close,
    })
}

fn write_response(w: &mut TcpStream, code: u16, body: &str, close: bool) -> io::Result<()> {
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n",
        code,
        reason(code),
        body.len(),
        if close { "close" } else { "keep-alive" }
    );
    let mut buf = head.into_bytes();
    buf.extend_from_slice(body.as_bytes());
    w.write_all(&buf)?;
    w.flush()
}

fn handle_conn(stream: TcpStream, sh: Arc<Shared>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(300)));
    let _ = stream.set_nodelay(true);
    let mut w = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut r = BufReader::new(stream);
    loop {
        match read_request(&mut r, &mut w) {
            Ok(req) => {
                let (code, body) = route(&sh, &req);
                if write_response(&mut w, code, &body, req.close).is_err() || req.close {
                    return;
                }
            }
            Err(ReadErr::Close) => return,
            Err(ReadErr::Bad(code)) => {
                let (_, body) = err(code);
                let _ = write_response(&mut w, code, &body, true);
                return;
            }
        }
    }
}

// ---------------------------------------------------------------- main

fn env_path(name: &str) -> PathBuf {
    PathBuf::from(std::env::var_os(name).unwrap_or_default())
}

fn main() {
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.trim().parse().ok())
        .unwrap_or(8080);
    let video_dir = env_path("VIDEO_DIR");
    let state_dir = env_path("STATE_DIR");
    let clock_file = env_path("CLOCK_FILE");

    let state = load_state(&state_dir);
    let sh = Arc::new(Shared {
        video_dir,
        state_dir,
        clock_file,
        state: Mutex::new(state),
        index: Mutex::new(None),
        status: Mutex::new(StatusCache::default()),
    });

    let listener = loop {
        match TcpListener::bind(("127.0.0.1", port)) {
            Ok(l) => break l,
            Err(e) => {
                eprintln!("bind 127.0.0.1:{}: {}", port, e);
                thread::sleep(Duration::from_millis(200));
            }
        }
    };

    spawn_worker(sh.clone(), scan_cycle);
    spawn_worker(sh.clone(), space_cycle);

    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                let sh2 = sh.clone();
                let _ = thread::Builder::new().spawn(move || handle_conn(s, sh2));
            }
            Err(_) => thread::sleep(Duration::from_millis(10)),
        }
    }
}
