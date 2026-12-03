// Retention service: deletes old video segments so the video disk never fills,
// and never deletes a segment covered by a hold.

use std::collections::{BTreeMap, HashMap};
use std::env;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

// ---------------------------------------------------------------------------
// Model
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Debug)]
struct CamPolicy {
    min: u64,
    max: u64,
}

#[derive(Clone, PartialEq, Debug)]
struct Policy {
    reserve: u64,
    star: CamPolicy,
    named: BTreeMap<String, CamPolicy>,
}

impl Policy {
    fn for_camera(&self, cam: &str) -> &CamPolicy {
        self.named.get(cam).unwrap_or(&self.star)
    }
}

#[derive(Clone, PartialEq, Debug)]
struct Hold {
    id: String,
    camera: String,
    from: u64,
    to: u64,
}

struct Shared {
    policy: Option<Policy>,
    holds: BTreeMap<String, Hold>,
    hold_index: HashMap<String, Vec<(u64, u64)>>,
}

impl Shared {
    fn rebuild_index(&mut self) {
        let mut idx: HashMap<String, Vec<(u64, u64)>> = HashMap::new();
        for h in self.holds.values() {
            idx.entry(h.camera.clone()).or_default().push((h.from, h.to));
        }
        self.hold_index = idx;
    }

    fn is_held(&self, cam: &str, start: u64, end: u64) -> bool {
        match self.hold_index.get(cam) {
            Some(v) => v.iter().any(|&(f, t)| start < t && f < end),
            None => false,
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Snapshot {
    segments: u64,
    bytes: u64,
    held: u64,
}

struct App {
    video_dir: PathBuf,
    state_dir: PathBuf,
    clock_file: Option<PathBuf>,
    // Set once at startup when the records are unreadable or damaged; never cleared.
    damaged: bool,
    shared: Mutex<Shared>,
    snap: Mutex<Snapshot>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 40
        && s
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

// ---------------------------------------------------------------------------
// JSON parsing / encoding of policy and holds
// ---------------------------------------------------------------------------

fn parse_cam_policy(v: &Value) -> Option<CamPolicy> {
    let o = v.as_object()?;
    let min = o.get("min")?.as_u64()?;
    let max = o.get("max")?.as_u64()?;
    if min > max {
        return None;
    }
    Some(CamPolicy { min, max })
}

fn parse_policy(v: &Value) -> Option<Policy> {
    let o = v.as_object()?;
    let reserve = o.get("reserve")?.as_u64()?;
    let cams = o.get("cameras")?.as_object()?;
    let mut star: Option<CamPolicy> = None;
    let mut named = BTreeMap::new();
    for (k, cv) in cams {
        let cp = parse_cam_policy(cv)?;
        if k == "*" {
            star = Some(cp);
        } else if valid_name(k) {
            named.insert(k.clone(), cp);
        } else {
            return None;
        }
    }
    Some(Policy {
        reserve,
        star: star?,
        named,
    })
}

fn parse_hold(v: &Value) -> Option<Hold> {
    let o = v.as_object()?;
    let id = o.get("id")?.as_str()?;
    let camera = o.get("camera")?.as_str()?;
    let from = o.get("from")?.as_u64()?;
    let to = o.get("to")?.as_u64()?;
    if !valid_name(id) || !valid_name(camera) || from >= to {
        return None;
    }
    Some(Hold {
        id: id.to_string(),
        camera: camera.to_string(),
        from,
        to,
    })
}

fn cam_policy_json(c: &CamPolicy) -> Value {
    json!({"min": c.min, "max": c.max})
}

fn policy_json(p: &Policy) -> Value {
    let mut cams = Map::new();
    cams.insert("*".to_string(), cam_policy_json(&p.star));
    for (k, c) in &p.named {
        cams.insert(k.clone(), cam_policy_json(c));
    }
    json!({"reserve": p.reserve, "cameras": Value::Object(cams)})
}

fn hold_json(h: &Hold) -> Value {
    json!({"id": h.id.clone(), "camera": h.camera.clone(), "from": h.from, "to": h.to})
}

// ---------------------------------------------------------------------------
// Durable records
// ---------------------------------------------------------------------------

const STATE_NAME: &str = "retention.state";
const TMP_NAME: &str = "retention.state.tmp";
const MAGIC: &str = "NUHK-RETENTION-1";
const TRAILER: &[u8] = b"\nEND\n";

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

fn encode_state(policy: &Option<Policy>, holds: &BTreeMap<String, Hold>) -> Vec<u8> {
    let pv = match policy {
        Some(p) => policy_json(p),
        None => Value::Null,
    };
    let hv: Vec<Value> = holds.values().map(hold_json).collect();
    let body = serde_json::to_string(&json!({"policy": pv, "holds": hv}))
        .unwrap_or_else(|_| String::from("{}"));
    let header = format!("{} {} {:08x}\n", MAGIC, body.len(), crc32(body.as_bytes()));
    let mut out = header.into_bytes();
    out.extend_from_slice(body.as_bytes());
    out.extend_from_slice(TRAILER);
    out
}

type StateData = (Option<Policy>, BTreeMap<String, Hold>);

fn decode_state(data: &[u8]) -> Option<StateData> {
    let nl = data.iter().position(|&b| b == b'\n')?;
    let header = std::str::from_utf8(&data[..nl]).ok()?;
    let mut parts = header.split(' ');
    let magic = parts.next()?;
    let len_s = parts.next()?;
    let crc_s = parts.next()?;
    if parts.next().is_some() || magic != MAGIC {
        return None;
    }
    let len: usize = len_s.parse().ok()?;
    let crc = u32::from_str_radix(crc_s, 16).ok()?;
    // The header must be byte-for-byte what we would have written.
    if format!("{} {} {:08x}", MAGIC, len, crc) != header {
        return None;
    }
    let rest = &data[nl + 1..];
    if rest.len() != len.checked_add(TRAILER.len())? {
        return None;
    }
    let body = &rest[..len];
    if &rest[len..] != TRAILER {
        return None;
    }
    if crc32(body) != crc {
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
        let h = parse_hold(hv)?;
        if holds.insert(h.id.clone(), h).is_some() {
            return None;
        }
    }
    Some((policy, holds))
}

enum Loaded {
    Fresh,
    Good(StateData),
    Damaged,
}

fn load_state(dir: &Path) -> Loaded {
    let path = dir.join(STATE_NAME);
    let data = match fs::read(&path) {
        Ok(d) => d,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Loaded::Fresh,
        Err(_) => return Loaded::Damaged,
    };
    match decode_state(&data) {
        Some(s) => Loaded::Good(s),
        None => Loaded::Damaged,
    }
}

/// Writes the full state to a temporary file, forces it to disk, renames it
/// over the record and forces the directory. Either the old or the new record
/// survives a power cut.
fn persist(dir: &Path, policy: &Option<Policy>, holds: &BTreeMap<String, Hold>) -> io::Result<()> {
    let data = encode_state(policy, holds);
    let tmp = dir.join(TMP_NAME);
    let fin = dir.join(STATE_NAME);
    let res = (|| -> io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(&data)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, &fin)?;
        File::open(dir)?.sync_all()?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

// ---------------------------------------------------------------------------
// Video scanning and deletion
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct Seg {
    cam: u32,
    start: u64,
    len: u32,
    size: u64,
}

impl Seg {
    fn end(&self) -> u64 {
        self.start + self.len as u64
    }
}

#[derive(Default)]
struct Scan {
    cams: Vec<String>,
    segs: Vec<Seg>, // sorted by (start, camera name)
}

fn parse_seg_name(n: &str) -> Option<(u64, u32)> {
    let stem = n.strip_suffix(".mp4")?;
    let (a, b) = stem.split_once('-')?;
    if a.len() != 13 || !a.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if b.is_empty() || b.len() > 5 || !b.bytes().all(|c| c.is_ascii_digit()) || b.starts_with('0') {
        return None;
    }
    let len: u32 = b.parse().ok()?;
    if !(1..=60000).contains(&len) {
        return None;
    }
    let start: u64 = a.parse().ok()?;
    Some((start, len))
}

fn do_scan(video_dir: &Path) -> Scan {
    let mut cams: Vec<String> = Vec::new();
    if let Ok(rd) = fs::read_dir(video_dir) {
        for e in rd {
            let e = match e {
                Ok(e) => e,
                Err(_) => continue,
            };
            let name = match e.file_name().into_string() {
                Ok(s) => s,
                Err(_) => continue,
            };
            if !valid_name(&name) {
                continue;
            }
            // file_type() does not follow symlinks: a link to a directory is not a camera.
            match e.file_type() {
                Ok(ft) if ft.is_dir() => cams.push(name),
                _ => {}
            }
        }
    }
    cams.sort();
    let mut segs: Vec<Seg> = Vec::new();
    for (i, c) in cams.iter().enumerate() {
        let rd = match fs::read_dir(video_dir.join(c)) {
            Ok(r) => r,
            Err(_) => continue,
        };
        for e in rd {
            let e = match e {
                Ok(e) => e,
                Err(_) => continue,
            };
            let name = e.file_name();
            let name = match name.to_str() {
                Some(s) => s,
                None => continue,
            };
            let (start, len) = match parse_seg_name(name) {
                Some(x) => x,
                None => continue,
            };
            // DirEntry::metadata does not follow symlinks.
            let md = match e.metadata() {
                Ok(m) => m,
                Err(_) => continue,
            };
            if !md.file_type().is_file() {
                continue;
            }
            segs.push(Seg {
                cam: i as u32,
                start,
                len,
                size: md.len(),
            });
        }
    }
    segs.sort_by_key(|s| (s.start, s.cam));
    Scan { cams, segs }
}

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

enum Outcome {
    Deleted,
    Gone,
    Failed,
    Skip,
    Stop,
}

fn errno_is(code: i32) -> bool {
    io::Error::last_os_error().raw_os_error() == Some(code)
}

/// Deletes one segment without following any link: the camera directory is
/// opened with O_NOFOLLOW, and the entry must be a regular file right before unlinking.
fn delete_segment(video_dir: &Path, cam: &str, start: u64, len: u32) -> Outcome {
    let dir = match CString::new(video_dir.join(cam).as_os_str().as_bytes()) {
        Ok(c) => c,
        Err(_) => return Outcome::Failed,
    };
    let name = match CString::new(format!("{:013}-{}.mp4", start, len)) {
        Ok(c) => c,
        Err(_) => return Outcome::Failed,
    };
    unsafe {
        let fd = libc::open(
            dir.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        );
        if fd < 0 {
            return if errno_is(libc::ENOENT) {
                Outcome::Gone
            } else {
                Outcome::Failed
            };
        }
        let mut st: libc::stat = std::mem::zeroed();
        let out = if libc::fstatat(fd, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) != 0 {
            if errno_is(libc::ENOENT) {
                Outcome::Gone
            } else {
                Outcome::Failed
            }
        } else if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            Outcome::Failed
        } else if libc::unlinkat(fd, name.as_ptr(), 0) != 0 {
            if errno_is(libc::ENOENT) {
                Outcome::Gone
            } else {
                Outcome::Failed
            }
        } else {
            Outcome::Deleted
        };
        libc::close(fd);
        out
    }
}

/// Every deletion happens under the shared lock, after re-checking the
/// current policy and holds, so an answered hold is never raced.
fn try_delete(app: &App, cam: &str, s: &Seg, still: &dyn Fn(&Policy) -> bool) -> Outcome {
    if app.damaged {
        return Outcome::Stop;
    }
    let g = lock(&app.shared);
    let p = match g.policy.as_ref() {
        Some(p) => p,
        None => return Outcome::Stop,
    };
    if !still(p) {
        return Outcome::Skip;
    }
    if g.is_held(cam, s.start, s.end()) {
        return Outcome::Skip;
    }
    delete_segment(&app.video_dir, cam, s.start, s.len)
}

fn read_clock(app: &App) -> Option<i64> {
    let p = app.clock_file.as_ref()?;
    let s = fs::read_to_string(p).ok()?;
    s.trim().parse::<i64>().ok()
}

fn effective_now(app: &App, scan: &Scan) -> Option<i128> {
    let c = read_clock(app)? as i128;
    let newest = scan.segs.iter().map(|s| s.end()).max();
    Some(match newest {
        Some(n) => c.min(n as i128 + 600_000),
        None => c,
    })
}

fn ended_more_than(now: i128, s: &Seg, secs: u64) -> bool {
    now - s.end() as i128 > (secs as i128) * 1000
}

fn age_pass(app: &App, scan: &Scan, cam_pol: &[CamPolicy], now: Option<i128>, removed: &mut [bool]) {
    let now = match now {
        Some(n) => n,
        None => return,
    };
    for (i, s) in scan.segs.iter().enumerate() {
        if removed[i] {
            continue;
        }
        if !ended_more_than(now, s, cam_pol[s.cam as usize].max) {
            continue;
        }
        let cam = &scan.cams[s.cam as usize];
        let still = |p: &Policy| ended_more_than(now, s, p.for_camera(cam).max);
        match try_delete(app, cam, s, &still) {
            Outcome::Deleted | Outcome::Gone => removed[i] = true,
            Outcome::Stop => return,
            _ => {}
        }
    }
}

/// Returns true when free space is at or above the reserve (or cannot be measured).
fn space_pass(
    app: &App,
    scan: &Scan,
    p: &Policy,
    cam_pol: &[CamPolicy],
    now: Option<i128>,
    removed: &mut [bool],
) -> bool {
    let free = match free_bytes(&app.video_dir) {
        Some(f) => f,
        None => return true,
    };
    if free >= p.reserve {
        return true;
    }
    let mut first: Vec<usize> = Vec::new();
    let mut rest: Vec<usize> = Vec::new();
    for (i, s) in scan.segs.iter().enumerate() {
        if removed[i] {
            continue;
        }
        let outside_min = match now {
            Some(n) => ended_more_than(n, s, cam_pol[s.cam as usize].min),
            None => false,
        };
        if outside_min {
            first.push(i);
        } else {
            rest.push(i);
        }
    }
    for i in first.into_iter().chain(rest.into_iter()) {
        let free = match free_bytes(&app.video_dir) {
            Some(f) => f,
            None => return true,
        };
        if free >= p.reserve {
            return true;
        }
        let s = &scan.segs[i];
        let cam = &scan.cams[s.cam as usize];
        let still = |cur: &Policy| free < cur.reserve;
        match try_delete(app, cam, s, &still) {
            Outcome::Deleted | Outcome::Gone => removed[i] = true,
            Outcome::Stop => return true,
            _ => {}
        }
    }
    free_bytes(&app.video_dir).map_or(true, |f| f >= p.reserve)
}

fn publish(app: &App, scan: &Scan) {
    let ranges: Vec<Vec<(u64, u64)>> = {
        let g = lock(&app.shared);
        scan.cams
            .iter()
            .map(|c| g.hold_index.get(c).cloned().unwrap_or_default())
            .collect()
    };
    let mut held: u64 = 0;
    let mut bytes: u64 = 0;
    for s in &scan.segs {
        bytes = bytes.saturating_add(s.size);
        let end = s.end();
        if ranges[s.cam as usize].iter().any(|&(f, t)| s.start < t && f < end) {
            held += 1;
        }
    }
    *lock(&app.snap) = Snapshot {
        segments: scan.segs.len() as u64,
        bytes,
        held,
    };
}

fn worker(app: Arc<App>) {
    let mut scan = Scan::default();
    let mut last_scan: Option<Instant> = None;
    let mut short = false;
    loop {
        let every = if short {
            Duration::from_millis(250)
        } else {
            Duration::from_millis(1000)
        };
        if last_scan.map_or(true, |t| t.elapsed() >= every) {
            scan = do_scan(&app.video_dir);
            last_scan = Some(Instant::now());
        }
        let policy = if app.damaged {
            None
        } else {
            lock(&app.shared).policy.clone()
        };
        let mut removed = vec![false; scan.segs.len()];
        short = false;
        if let Some(p) = policy {
            let cam_pol: Vec<CamPolicy> = scan.cams.iter().map(|c| p.for_camera(c).clone()).collect();
            let now = effective_now(&app, &scan);
            age_pass(&app, &scan, &cam_pol, now, &mut removed);
            if !space_pass(&app, &scan, &p, &cam_pol, now, &mut removed) {
                short = true;
            }
        }
        if removed.iter().any(|&r| r) {
            let mut i = 0usize;
            scan.segs.retain(|_| {
                let keep = !removed[i];
                i += 1;
                keep
            });
        }
        publish(&app, &scan);
        thread::sleep(Duration::from_millis(100));
    }
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

const MAX_LINE: u64 = 16 * 1024;
const MAX_BODY: usize = 8 * 1024 * 1024;

struct Req {
    method: String,
    target: String,
    body: Vec<u8>,
    close: bool,
}

enum ReqErr {
    Closed,
    Bad,
}

fn read_line<R: BufRead>(r: &mut R) -> io::Result<Option<String>> {
    let mut buf = Vec::new();
    let n = (&mut *r).take(MAX_LINE).read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.last() != Some(&b'\n') {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
    }
    buf.pop();
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
}

fn read_request<R: BufRead>(r: &mut R) -> Result<Req, ReqErr> {
    let line = loop {
        match read_line(r) {
            Ok(Some(l)) => {
                if !l.trim().is_empty() {
                    break l;
                }
            }
            Ok(None) => return Err(ReqErr::Closed),
            Err(_) => return Err(ReqErr::Closed),
        }
    };
    let mut it = line.split_whitespace();
    let method = it.next().ok_or(ReqErr::Bad)?.to_string();
    let target = it.next().ok_or(ReqErr::Bad)?.to_string();
    let version = it.next().unwrap_or("HTTP/1.0").to_string();
    let mut close = version == "HTTP/1.0";
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut count = 0usize;
    loop {
        let h = match read_line(r) {
            Ok(Some(h)) => h,
            _ => return Err(ReqErr::Closed),
        };
        if h.is_empty() {
            break;
        }
        count += 1;
        if count > 200 {
            return Err(ReqErr::Bad);
        }
        let (name, val) = match h.split_once(':') {
            Some(x) => x,
            None => return Err(ReqErr::Bad),
        };
        let name = name.trim().to_ascii_lowercase();
        let val = val.trim().to_ascii_lowercase();
        match name.as_str() {
            "content-length" => {
                let n: usize = val.parse().map_err(|_| ReqErr::Bad)?;
                content_length = Some(n);
            }
            "transfer-encoding" => {
                if val.contains("chunked") {
                    chunked = true;
                }
            }
            "connection" => {
                if val.contains("close") {
                    close = true;
                } else if val.contains("keep-alive") {
                    close = false;
                }
            }
            _ => {}
        }
    }
    let mut body: Vec<u8> = Vec::new();
    if chunked {
        loop {
            let l = match read_line(r) {
                Ok(Some(l)) => l,
                _ => return Err(ReqErr::Closed),
            };
            let size_s = l.split(';').next().unwrap_or("").trim().to_string();
            let size = usize::from_str_radix(&size_s, 16).map_err(|_| ReqErr::Bad)?;
            if size == 0 {
                loop {
                    match read_line(r) {
                        Ok(Some(t)) => {
                            if t.is_empty() {
                                break;
                            }
                        }
                        _ => return Err(ReqErr::Closed),
                    }
                }
                break;
            }
            if body.len() + size > MAX_BODY {
                return Err(ReqErr::Bad);
            }
            let start = body.len();
            body.resize(start + size, 0);
            r.read_exact(&mut body[start..]).map_err(|_| ReqErr::Closed)?;
            match read_line(r) {
                Ok(Some(_)) => {}
                _ => return Err(ReqErr::Closed),
            }
        }
    } else if let Some(n) = content_length {
        if n > MAX_BODY {
            return Err(ReqErr::Bad);
        }
        body = vec![0u8; n];
        r.read_exact(&mut body).map_err(|_| ReqErr::Closed)?;
    }
    Ok(Req {
        method,
        target,
        body,
        close,
    })
}

fn reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        507 => "Insufficient Storage",
        _ => "Unknown",
    }
}

fn write_response(w: &mut TcpStream, code: u16, body: &Value, close: bool) -> io::Result<()> {
    let b = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n",
        code,
        reason(code),
        b.len(),
        if close { "close" } else { "keep-alive" }
    );
    let mut out = head.into_bytes();
    out.extend_from_slice(&b);
    w.write_all(&out)?;
    w.flush()
}

fn err(code: u16, msg: &str) -> (u16, Value) {
    (code, json!({ "error": msg }))
}

fn ok_empty() -> (u16, Value) {
    (200, json!({}))
}

fn route(app: &App, req: &Req) -> (u16, Value) {
    let path = req.target.split('?').next().unwrap_or("");
    let m = req.method.as_str();
    match path {
        "/policy" => {
            if m == "PUT" {
                put_policy(app, &req.body)
            } else {
                err(405, "method not allowed")
            }
        }
        "/hold" => {
            if m == "PUT" {
                put_hold(app, &req.body)
            } else {
                err(405, "method not allowed")
            }
        }
        "/holds" => {
            if m == "GET" {
                get_holds(app)
            } else {
                err(405, "method not allowed")
            }
        }
        "/status" => {
            if m == "GET" {
                get_status(app)
            } else {
                err(405, "method not allowed")
            }
        }
        _ => {
            if let Some(id) = path.strip_prefix("/hold/") {
                if m == "DELETE" {
                    delete_hold(app, id)
                } else {
                    err(405, "method not allowed")
                }
            } else {
                err(404, "not found")
            }
        }
    }
}

fn put_policy(app: &App, body: &[u8]) -> (u16, Value) {
    if app.damaged {
        return err(503, "records are damaged");
    }
    let v: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => return err(400, "malformed json"),
    };
    let p = match parse_policy(&v) {
        Some(p) => p,
        None => return err(400, "invalid policy"),
    };
    let mut g = lock(&app.shared);
    if g.policy.as_ref() == Some(&p) {
        return ok_empty();
    }
    let newp = Some(p);
    match persist(&app.state_dir, &newp, &g.holds) {
        Ok(()) => {
            g.policy = newp;
            ok_empty()
        }
        Err(_) => err(507, "cannot store records"),
    }
}

fn put_hold(app: &App, body: &[u8]) -> (u16, Value) {
    if app.damaged {
        return err(503, "records are damaged");
    }
    let v: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => return err(400, "malformed json"),
    };
    let h = match parse_hold(&v) {
        Some(h) => h,
        None => return err(400, "invalid hold"),
    };
    let mut g = lock(&app.shared);
    if let Some(ex) = g.holds.get(&h.id) {
        return if *ex == h {
            ok_empty()
        } else {
            err(409, "hold id exists with different values")
        };
    }
    let id = h.id.clone();
    g.holds.insert(id.clone(), h);
    let res = persist(&app.state_dir, &g.policy, &g.holds);
    match res {
        Ok(()) => {
            g.rebuild_index();
            ok_empty()
        }
        Err(_) => {
            g.holds.remove(&id);
            err(507, "cannot store records")
        }
    }
}

fn delete_hold(app: &App, id: &str) -> (u16, Value) {
    if app.damaged {
        return err(503, "records are damaged");
    }
    let mut g = lock(&app.shared);
    let old = match g.holds.remove(id) {
        Some(h) => h,
        None => return err(404, "no such hold"),
    };
    let res = persist(&app.state_dir, &g.policy, &g.holds);
    match res {
        Ok(()) => {
            g.rebuild_index();
            ok_empty()
        }
        Err(_) => {
            g.holds.insert(old.id.clone(), old);
            err(507, "cannot store records")
        }
    }
}

fn get_holds(app: &App) -> (u16, Value) {
    let g = lock(&app.shared);
    let list: Vec<Value> = g.holds.values().map(hold_json).collect();
    (200, json!({ "holds": list }))
}

fn get_status(app: &App) -> (u16, Value) {
    let free = free_bytes(&app.video_dir).unwrap_or(0);
    let snap = *lock(&app.snap);
    let state = {
        let g = lock(&app.shared);
        match (&g.policy, app.damaged) {
            (_, true) | (None, _) => "stopped",
            (Some(p), false) => {
                if free < p.reserve {
                    "short"
                } else {
                    "ok"
                }
            }
        }
    };
    (
        200,
        json!({
            "state": state,
            "free": free,
            "segments": snap.segments,
            "bytes": snap.bytes,
            "held": snap.held,
        }),
    )
}

fn handle_conn(app: Arc<App>, stream: TcpStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(120)));
    let _ = stream.set_nodelay(true);
    let rs = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut reader = BufReader::new(rs);
    let mut w = stream;
    loop {
        match read_request(&mut reader) {
            Ok(req) => {
                let (code, body) = route(&app, &req);
                if write_response(&mut w, code, &body, req.close).is_err() || req.close {
                    return;
                }
            }
            Err(ReqErr::Bad) => {
                let _ = write_response(&mut w, 400, &json!({"error": "bad request"}), true);
                return;
            }
            Err(ReqErr::Closed) => return,
        }
    }
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

fn main() {
    let port: u16 = env::var("PORT")
        .ok()
        .and_then(|p| p.trim().parse().ok())
        .unwrap_or(8080);
    let video_dir = PathBuf::from(env::var_os("VIDEO_DIR").unwrap_or_else(|| "video".into()));
    let state_dir = PathBuf::from(env::var_os("STATE_DIR").unwrap_or_else(|| "state".into()));
    let clock_file = env::var_os("CLOCK_FILE").map(PathBuf::from);

    if !state_dir.exists() {
        let _ = fs::create_dir_all(&state_dir);
    }

    let (damaged, policy, holds) = match load_state(&state_dir) {
        Loaded::Fresh => (false, None, BTreeMap::new()),
        Loaded::Good((p, h)) => (false, p, h),
        Loaded::Damaged => {
            eprintln!("retention: records are damaged or unreadable; deletion stopped");
            (true, None, BTreeMap::new())
        }
    };
    let mut shared = Shared {
        policy,
        holds,
        hold_index: HashMap::new(),
    };
    shared.rebuild_index();

    let app = Arc::new(App {
        video_dir,
        state_dir,
        clock_file,
        damaged,
        shared: Mutex::new(shared),
        snap: Mutex::new(Snapshot::default()),
    });

    let listener = loop {
        match TcpListener::bind(("127.0.0.1", port)) {
            Ok(l) => break l,
            Err(e) => {
                eprintln!("retention: bind 127.0.0.1:{} failed: {}", port, e);
                thread::sleep(Duration::from_millis(200));
            }
        }
    };

    {
        let a = app.clone();
        thread::spawn(move || worker(a));
    }

    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                let a = app.clone();
                thread::spawn(move || handle_conn(a, s));
            }
            Err(_) => thread::sleep(Duration::from_millis(10)),
        }
    }
}
