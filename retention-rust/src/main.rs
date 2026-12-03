// Retention service: deletes old video so the video disk never fills,
// and never deletes video under a hold.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::env;
use std::ffi::CString;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

// ---------------------------------------------------------------------------
// Basic types
// ---------------------------------------------------------------------------

struct Config {
    video_dir: PathBuf,
    state_dir: PathBuf,
    clock_file: PathBuf,
}

#[derive(Clone, PartialEq, Debug)]
struct Policy {
    reserve: u64,
    // camera name or "*" -> (min seconds, max seconds)
    cameras: BTreeMap<String, (u64, u64)>,
}

impl Policy {
    fn limits(&self, cam: &str) -> (u64, u64) {
        self.cameras
            .get(cam)
            .or_else(|| self.cameras.get("*"))
            .copied()
            .unwrap_or((u64::MAX, u64::MAX))
    }

    fn to_json(&self) -> Value {
        let mut cams = Map::new();
        for (k, (mn, mx)) in self.cameras.iter() {
            let mn: u64 = *mn;
            let mx: u64 = *mx;
            cams.insert(k.clone(), json!({"min": mn, "max": mx}));
        }
        let reserve: u64 = self.reserve;
        json!({"reserve": reserve, "cameras": Value::Object(cams)})
    }
}

#[derive(Clone, PartialEq, Debug)]
struct Hold {
    id: String,
    camera: String,
    from: u64,
    to: u64,
}

fn hold_json(h: &Hold) -> Value {
    let from: u64 = h.from;
    let to: u64 = h.to;
    json!({"id": h.id.clone(), "camera": h.camera.clone(), "from": from, "to": to})
}

struct State {
    damaged: bool,
    policy: Option<Policy>,
    holds: BTreeMap<String, Hold>,
    // Exact bytes of the records file as last written or loaded by us.
    expected: Option<Vec<u8>>,
}

impl State {
    fn can_delete(&self) -> bool {
        !self.damaged && self.policy.is_some()
    }
}

#[derive(Clone)]
struct Seg {
    cam: Arc<str>,
    start: u64,
    len: u64,
    size: u64,
}

type SegKey = (Arc<str>, u64, u64);

struct Index {
    segs: Vec<Seg>,
    scanned: bool,
    // Segments deleted since the current scan started.
    deleted: HashSet<SegKey>,
}

struct Shared {
    cfg: Config,
    // Held only briefly, never across state-disk I/O.
    state: Mutex<State>,
    index: Mutex<Index>,
    // Serialises every write (and the integrity check) of the records file.
    // Held across state-disk I/O so a slow or stalled save never blocks
    // deleting, status or holds.
    save: Mutex<()>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    match m.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    }
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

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
    let cams = o.get("cameras")?.as_object()?;
    let mut cameras = BTreeMap::new();
    for (k, cv) in cams.iter() {
        if k.as_str() != "*" && !valid_name(k.as_str()) {
            return None;
        }
        let co = cv.as_object()?;
        let mn = co.get("min")?.as_u64()?;
        let mx = co.get("max")?.as_u64()?;
        if mn > mx {
            return None;
        }
        cameras.insert(k.clone(), (mn, mx));
    }
    if !cameras.contains_key("*") {
        return None;
    }
    Some(Policy { reserve, cameras })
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

fn overlaps(h: &Hold, cam: &str, start: u64, len: u64) -> bool {
    h.camera.as_str() == cam && start < h.to && start + len > h.from
}

fn is_held(holds: &BTreeMap<String, Hold>, cam: &str, start: u64, len: u64) -> bool {
    holds.values().any(|h| overlaps(h, cam, start, len))
}

// ---------------------------------------------------------------------------
// Records on the state disk
// ---------------------------------------------------------------------------

const MAGIC: &str = "NUHK-RETENTION-1";
const RECORDS: &str = "records";
const RECORDS_TMP: &str = "records.tmp";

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

fn encode_records(policy: &Option<Policy>, holds: &BTreeMap<String, Hold>) -> Vec<u8> {
    let hs: Vec<Value> = holds.values().map(hold_json).collect();
    let pv = match policy {
        Some(p) => p.to_json(),
        None => Value::Null,
    };
    let body_v = json!({"policy": pv, "holds": hs});
    let body = serde_json::to_vec(&body_v).unwrap_or_default();
    let mut out = format!("{} {} {:08x}\n", MAGIC, body.len(), crc32(&body)).into_bytes();
    out.extend_from_slice(&body);
    out.extend_from_slice(b"\nEND\n");
    out
}

type Records = (Option<Policy>, BTreeMap<String, Hold>);

fn decode_records(data: &[u8]) -> Option<Records> {
    let nl = data.iter().position(|&b| b == b'\n')?;
    let header = std::str::from_utf8(&data[..nl]).ok()?;
    let parts: Vec<&str> = header.split(' ').collect();
    if parts.len() != 3 || parts[0] != MAGIC {
        return None;
    }
    let len: usize = parts[1].parse().ok()?;
    if parts[2].len() != 8 {
        return None;
    }
    let crc = u32::from_str_radix(parts[2], 16).ok()?;
    if format!("{} {} {:08x}", MAGIC, len, crc) != header {
        return None;
    }
    let rest = &data[nl + 1..];
    if rest.len() != len.checked_add(5)? {
        return None;
    }
    let body = &rest[..len];
    let trailer: &[u8] = &rest[len..];
    if trailer != &b"\nEND\n"[..] {
        return None;
    }
    if crc32(body) != crc {
        return None;
    }
    let v: Value = serde_json::from_slice(body).ok()?;
    let o = v.as_object()?;
    let policy = match o.get("policy")? {
        Value::Null => None,
        p => Some(parse_policy(p)?),
    };
    let mut holds = BTreeMap::new();
    for hv in o.get("holds")?.as_array()?.iter() {
        let h = parse_hold(hv)?;
        if holds.insert(h.id.clone(), h).is_some() {
            return None;
        }
    }
    Some((policy, holds))
}

/// Write the records durably: temp file, fsync, rename, fsync directory.
fn store_records(dir: &Path, data: &[u8]) -> io::Result<()> {
    let tmp = dir.join(RECORDS_TMP);
    let fin = dir.join(RECORDS);
    let res = (|| -> io::Result<()> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, &fin)?;
        Ok(())
    })();
    if let Err(e) = res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    // The rename is done; from here the new records are in place, so errors
    // are ignored (the old contents can no longer come back by our doing).
    if let Ok(d) = fs::File::open(dir) {
        let _ = d.sync_all();
    }
    // Force the file again under its final name as well.
    if let Ok(f) = fs::File::open(&fin) {
        let _ = f.sync_all();
    }
    if let Ok(d) = fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

fn load_records(dir: &Path) -> State {
    match fs::read(dir.join(RECORDS)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => State {
            damaged: false,
            policy: None,
            holds: BTreeMap::new(),
            expected: None,
        },
        Err(_) => damaged_state(),
        Ok(data) => match decode_records(&data) {
            Some((policy, holds)) => State {
                damaged: false,
                policy,
                holds,
                expected: Some(data),
            },
            None => damaged_state(),
        },
    }
}

fn damaged_state() -> State {
    State {
        damaged: true,
        policy: None,
        holds: BTreeMap::new(),
        expected: None,
    }
}

/// If the records file no longer matches what we wrote, treat it as damaged.
/// Runs without the state lock held across I/O, and skips a round while a
/// save is in progress (the file is then legitimately changing).
fn integrity_check(sh: &Shared) {
    let _g = match sh.save.try_lock() {
        Ok(g) => g,
        Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => return,
    };
    let expected = {
        let st = lock(&sh.state);
        if st.damaged {
            return;
        }
        match &st.expected {
            None => return,
            Some(e) => e.clone(),
        }
    };
    let bad = match fs::read(sh.cfg.state_dir.join(RECORDS)) {
        Ok(d) => d != expected,
        Err(e) => e.kind() == io::ErrorKind::NotFound,
    };
    if bad {
        lock(&sh.state).damaged = true;
    }
}

fn integrity_loop(sh: Arc<Shared>) {
    loop {
        thread::sleep(Duration::from_secs(1));
        integrity_check(&sh);
    }
}

// ---------------------------------------------------------------------------
// Filesystem helpers
// ---------------------------------------------------------------------------

fn parse_seg_name(n: &str) -> Option<(u64, u64)> {
    let stem = n.strip_suffix(".mp4")?;
    if !stem.is_ascii() {
        return None;
    }
    let b = stem.as_bytes();
    if b.len() < 15 || b[13] != b'-' {
        return None;
    }
    let s = &stem[..13];
    let l = &stem[14..];
    if !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if l.is_empty()
        || l.len() > 5
        || !l.bytes().all(|c| c.is_ascii_digit())
        || l.as_bytes()[0] == b'0'
    {
        return None;
    }
    let start: u64 = s.parse().ok()?;
    let len: u64 = l.parse().ok()?;
    if !(1..=60000).contains(&len) {
        return None;
    }
    Some((start, len))
}

fn seg_name(start: u64, len: u64) -> String {
    format!("{:013}-{}.mp4", start, len)
}

fn free_bytes(p: &Path) -> Option<u64> {
    let c = CString::new(p.as_os_str().as_bytes()).ok()?;
    unsafe {
        let mut s: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c.as_ptr(), &mut s) != 0 {
            return None;
        }
        Some((s.f_bavail as u64).saturating_mul(s.f_frsize as u64))
    }
}

fn read_clock(p: &Path) -> Option<i64> {
    let s = fs::read_to_string(p).ok()?;
    s.trim().parse::<i64>().ok()
}

enum Unlink {
    Done(u64),
    Gone,
    Failed,
}

fn last_errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// Delete one segment without following links: open the camera directory with
/// O_NOFOLLOW, check the entry is a regular file, then unlinkat.
fn unlink_segment(video_dir: &Path, cam: &str, start: u64, len: u64) -> Unlink {
    let dpath = video_dir.join(cam);
    let cdir = match CString::new(dpath.as_os_str().as_bytes()) {
        Ok(c) => c,
        Err(_) => return Unlink::Failed,
    };
    let cname = match CString::new(seg_name(start, len)) {
        Ok(c) => c,
        Err(_) => return Unlink::Failed,
    };
    unsafe {
        let fd = libc::open(
            cdir.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        );
        if fd < 0 {
            let e = last_errno();
            return if e == libc::ENOENT || e == libc::ENOTDIR || e == libc::ELOOP {
                Unlink::Gone
            } else {
                Unlink::Failed
            };
        }
        let mut st: libc::stat = std::mem::zeroed();
        let result;
        if libc::fstatat(fd, cname.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) != 0 {
            let e = last_errno();
            result = if e == libc::ENOENT {
                Unlink::Gone
            } else {
                Unlink::Failed
            };
        } else if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            result = Unlink::Gone;
        } else if libc::unlinkat(fd, cname.as_ptr(), 0) == 0 {
            let blocks = if st.st_blocks > 0 { st.st_blocks as u64 } else { 0 };
            result = Unlink::Done(blocks.saturating_mul(512));
        } else {
            let e = last_errno();
            result = if e == libc::ENOENT {
                Unlink::Gone
            } else {
                Unlink::Failed
            };
        }
        libc::close(fd);
        result
    }
}

// ---------------------------------------------------------------------------
// Scanner
// ---------------------------------------------------------------------------

fn scan(video_dir: &Path) -> Option<Vec<Seg>> {
    let rd = fs::read_dir(video_dir).ok()?;
    let mut segs: Vec<Seg> = Vec::new();
    for ent in rd {
        let ent = match ent {
            Ok(e) => e,
            Err(_) => continue,
        };
        let os = ent.file_name();
        let name = match os.to_str() {
            Some(s) => s,
            None => continue,
        };
        if !valid_name(name) {
            continue;
        }
        match ent.file_type() {
            Ok(t) if t.is_dir() => {}
            _ => continue,
        }
        let cam: Arc<str> = Arc::from(name);
        let sub = match fs::read_dir(ent.path()) {
            Ok(r) => r,
            Err(_) => continue,
        };
        for f in sub {
            let f = match f {
                Ok(f) => f,
                Err(_) => continue,
            };
            let fos = f.file_name();
            let fname = match fos.to_str() {
                Some(s) => s,
                None => continue,
            };
            let (start, len) = match parse_seg_name(fname) {
                Some(x) => x,
                None => continue,
            };
            // DirEntry::metadata does not follow symlinks.
            let md = match f.metadata() {
                Ok(m) => m,
                Err(_) => continue,
            };
            if !md.file_type().is_file() {
                continue;
            }
            segs.push(Seg {
                cam: cam.clone(),
                start,
                len,
                size: md.len(),
            });
        }
    }
    segs.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then_with(|| a.cam.cmp(&b.cam))
            .then_with(|| a.len.cmp(&b.len))
    });
    Some(segs)
}

fn scanner(sh: Arc<Shared>) {
    loop {
        {
            lock(&sh.index).deleted.clear();
        }
        let res = scan(&sh.cfg.video_dir);
        {
            let mut idx = lock(&sh.index);
            if let Some(mut segs) = res {
                if !idx.deleted.is_empty() {
                    let del = &idx.deleted;
                    segs.retain(|s| !del.contains(&(s.cam.clone(), s.start, s.len)));
                }
                idx.segs = segs;
                idx.deleted.clear();
            }
            idx.scanned = true;
        }
        thread::sleep(Duration::from_millis(500));
    }
}

// ---------------------------------------------------------------------------
// Janitor: space and age deletion
// ---------------------------------------------------------------------------

/// Time used for rules 2 and 3: the clock, capped at 10 minutes after the end
/// of the newest segment. None if the clock cannot be read.
fn effective_now(clock: Option<i64>, segs: &[Seg]) -> Option<i128> {
    let c = clock? as i128;
    let newest = segs.iter().map(|s| (s.start + s.len) as i128).max();
    Some(match newest {
        Some(e) => c.min(e + 600_000),
        None => c,
    })
}

fn snapshot(sh: &Shared) -> Option<(Policy, BTreeMap<String, Hold>)> {
    let st = lock(&sh.state);
    if !st.can_delete() {
        return None;
    }
    let p = st.policy.clone()?;
    Some((p, st.holds.clone()))
}

enum DelOutcome {
    Deleted(u64),
    Gone,
    Kept,
    Stop,
}

/// Delete one segment while holding the state lock, so that no hold can be
/// answered between the hold check and the unlink.
fn try_delete(sh: &Shared, s: &Seg) -> DelOutcome {
    let st = lock(&sh.state);
    if !st.can_delete() {
        return DelOutcome::Stop;
    }
    if is_held(&st.holds, &s.cam, s.start, s.len) {
        return DelOutcome::Kept;
    }
    let r = unlink_segment(&sh.cfg.video_dir, &s.cam, s.start, s.len);
    drop(st);
    match r {
        Unlink::Done(n) => DelOutcome::Deleted(n),
        Unlink::Gone => DelOutcome::Gone,
        Unlink::Failed => DelOutcome::Kept,
    }
}

fn remove_from_index(sh: &Shared, removed: &[Seg]) {
    if removed.is_empty() {
        return;
    }
    let keys: HashSet<SegKey> = removed
        .iter()
        .map(|s| (s.cam.clone(), s.start, s.len))
        .collect();
    let mut idx = lock(&sh.index);
    idx.segs
        .retain(|s| !keys.contains(&(s.cam.clone(), s.start, s.len)));
    idx.deleted.extend(keys);
}

fn space_pass(sh: &Shared) {
    let (policy, holds) = match snapshot(sh) {
        Some(x) => x,
        None => return,
    };
    let start_free = match free_bytes(&sh.cfg.video_dir) {
        Some(f) => f,
        None => return,
    };
    if start_free >= policy.reserve {
        return;
    }
    let clock = read_clock(&sh.cfg.clock_file);
    let cands: Vec<Seg> = {
        let idx = lock(&sh.index);
        let now = effective_now(clock, &idx.segs);
        let mut p1: Vec<Seg> = Vec::new();
        let mut p2: Vec<Seg> = Vec::new();
        for s in idx.segs.iter() {
            if is_held(&holds, &s.cam, s.start, s.len) {
                continue;
            }
            let (mn, _) = policy.limits(&s.cam);
            let end = (s.start + s.len) as i128;
            let past_min = match now {
                Some(n) => n - end > (mn as i128) * 1000,
                None => false,
            };
            if past_min {
                p1.push(s.clone());
            } else {
                p2.push(s.clone());
            }
        }
        p1.extend(p2);
        p1
    };
    let mut freed: u64 = 0;
    let mut removed: Vec<Seg> = Vec::new();
    for s in cands.iter() {
        let measured = free_bytes(&sh.cfg.video_dir).unwrap_or(0);
        // Guard against free space that is not yet visible (lagging statfs,
        // files still open): never delete past what the estimate says.
        let est = measured.max(start_free.saturating_add(freed));
        if est >= policy.reserve {
            break;
        }
        match try_delete(sh, s) {
            DelOutcome::Deleted(n) => {
                freed = freed.saturating_add(n);
                removed.push(s.clone());
            }
            DelOutcome::Gone => removed.push(s.clone()),
            DelOutcome::Kept => {}
            DelOutcome::Stop => break,
        }
    }
    remove_from_index(sh, &removed);
}

fn age_pass(sh: &Shared) {
    let (policy, holds) = match snapshot(sh) {
        Some(x) => x,
        None => return,
    };
    let clock = read_clock(&sh.cfg.clock_file);
    if clock.is_none() {
        return;
    }
    let cands: Vec<Seg> = {
        let idx = lock(&sh.index);
        let now = match effective_now(clock, &idx.segs) {
            Some(n) => n,
            None => return,
        };
        idx.segs
            .iter()
            .filter(|s| {
                let (_, mx) = policy.limits(&s.cam);
                let end = (s.start + s.len) as i128;
                now - end > (mx as i128) * 1000 && !is_held(&holds, &s.cam, s.start, s.len)
            })
            .cloned()
            .collect()
    };
    let mut removed: Vec<Seg> = Vec::new();
    for s in cands.iter() {
        match try_delete(sh, s) {
            DelOutcome::Deleted(_) | DelOutcome::Gone => removed.push(s.clone()),
            DelOutcome::Kept => {}
            DelOutcome::Stop => break,
        }
        // Keep the space rule responsive during long age passes.
        if removed.len() % 256 == 255 {
            remove_from_index(sh, &removed);
            removed.clear();
            space_pass(sh);
        }
    }
    remove_from_index(sh, &removed);
}

fn janitor(sh: Arc<Shared>) {
    let mut last_age: Option<Instant> = None;
    loop {
        thread::sleep(Duration::from_millis(100));
        space_pass(&sh);
        let due = match last_age {
            None => true,
            Some(t) => t.elapsed() >= Duration::from_millis(500),
        };
        if due {
            age_pass(&sh);
            last_age = Some(Instant::now());
        }
    }
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

struct Request {
    method: String,
    path: String,
    body: Vec<u8>,
}

enum ReqErr {
    Closed,
    Bad,
}

const MAX_BODY: usize = 4 * 1024 * 1024;

fn read_line(r: &mut BufReader<TcpStream>) -> Result<Option<String>, ReqErr> {
    let mut buf: Vec<u8> = Vec::new();
    let mut lim = Read::take(&mut *r, 16384);
    let n = lim.read_until(b'\n', &mut buf).map_err(|_| ReqErr::Bad)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.last() != Some(&b'\n') {
        return Err(ReqErr::Bad);
    }
    buf.pop();
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    String::from_utf8(buf).map(Some).map_err(|_| ReqErr::Bad)
}

fn read_request(r: &mut BufReader<TcpStream>, w: &mut TcpStream) -> Result<Request, ReqErr> {
    let mut line = String::new();
    for _ in 0..4 {
        match read_line(r) {
            Ok(Some(l)) => {
                if l.is_empty() {
                    continue;
                }
                line = l;
                break;
            }
            Ok(None) | Err(_) => return Err(ReqErr::Closed),
        }
    }
    if line.is_empty() {
        return Err(ReqErr::Bad);
    }
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() != 3 || !parts[2].starts_with("HTTP/") {
        return Err(ReqErr::Bad);
    }
    let method = parts[0].to_string();
    let target = parts[1];
    let path = match target.find('?') {
        Some(i) => target[..i].to_string(),
        None => target.to_string(),
    };

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut expect_continue = false;
    let mut count = 0;
    loop {
        let l = read_line(r)?.ok_or(ReqErr::Bad)?;
        if l.is_empty() {
            break;
        }
        count += 1;
        if count > 200 {
            return Err(ReqErr::Bad);
        }
        let (name, value) = match l.split_once(':') {
            Some(x) => x,
            None => return Err(ReqErr::Bad),
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        if name == "content-length" {
            let n: usize = value.parse().map_err(|_| ReqErr::Bad)?;
            content_length = Some(n);
        } else if name == "transfer-encoding" {
            if value.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
        } else if name == "expect" && value.eq_ignore_ascii_case("100-continue") {
            expect_continue = true;
        }
    }

    if expect_continue {
        let _ = w.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
        let _ = w.flush();
    }

    let mut body: Vec<u8> = Vec::new();
    if chunked {
        loop {
            let l = read_line(r)?.ok_or(ReqErr::Bad)?;
            let size_str = l.split(';').next().unwrap_or("").trim();
            let size = usize::from_str_radix(size_str, 16).map_err(|_| ReqErr::Bad)?;
            if size == 0 {
                loop {
                    let t = read_line(r)?.ok_or(ReqErr::Bad)?;
                    if t.is_empty() {
                        break;
                    }
                }
                break;
            }
            if body.len().saturating_add(size) > MAX_BODY {
                return Err(ReqErr::Bad);
            }
            let start = body.len();
            body.resize(start + size, 0);
            r.read_exact(&mut body[start..]).map_err(|_| ReqErr::Bad)?;
            let crlf = read_line(r)?.ok_or(ReqErr::Bad)?;
            if !crlf.is_empty() {
                return Err(ReqErr::Bad);
            }
        }
    } else if let Some(n) = content_length {
        if n > MAX_BODY {
            return Err(ReqErr::Bad);
        }
        body.resize(n, 0);
        r.read_exact(&mut body[..]).map_err(|_| ReqErr::Bad)?;
    }
    Ok(Request { method, path, body })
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

fn write_response(w: &mut TcpStream, code: u16, body: &Value) {
    let b = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        code,
        reason(code),
        b.len()
    );
    let mut out = head.into_bytes();
    out.extend_from_slice(&b);
    let _ = w.write_all(&out);
    let _ = w.flush();
}

fn handle_conn(sh: Arc<Shared>, stream: TcpStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_nodelay(true);
    let mut writer = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut reader = BufReader::new(stream);
    let (code, body) = match read_request(&mut reader, &mut writer) {
        Ok(req) => route(&sh, &req),
        Err(ReqErr::Closed) => return,
        Err(ReqErr::Bad) => err(400, "bad request"),
    };
    write_response(&mut writer, code, &body);
    // Close gracefully so the client always receives the answer.
    let _ = writer.shutdown(Shutdown::Write);
    let _ = writer.set_read_timeout(Some(Duration::from_millis(500)));
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut sink = [0u8; 4096];
    let mut total = 0usize;
    while Instant::now() < deadline && total < MAX_BODY {
        match reader.read(&mut sink) {
            Ok(0) | Err(_) => break,
            Ok(n) => total += n,
        }
    }
}

fn err(code: u16, msg: &str) -> (u16, Value) {
    (code, json!({ "error": msg }))
}

fn ok_empty() -> (u16, Value) {
    (200, json!({}))
}

fn route(sh: &Shared, req: &Request) -> (u16, Value) {
    let m = req.method.as_str();
    let p = req.path.as_str();
    match p {
        "/policy" => {
            if m == "PUT" {
                put_policy(sh, &req.body)
            } else {
                err(405, "method not allowed")
            }
        }
        "/hold" => {
            if m == "PUT" {
                put_hold(sh, &req.body)
            } else {
                err(405, "method not allowed")
            }
        }
        "/holds" => {
            if m == "GET" {
                get_holds(sh)
            } else {
                err(405, "method not allowed")
            }
        }
        "/status" => {
            if m == "GET" {
                get_status(sh)
            } else {
                err(405, "method not allowed")
            }
        }
        _ => match p.strip_prefix("/hold/") {
            Some(id) if !id.is_empty() && !id.contains('/') => {
                if m == "DELETE" {
                    delete_hold(sh, id)
                } else {
                    err(405, "method not allowed")
                }
            }
            _ => err(404, "not found"),
        },
    }
}

fn put_policy(sh: &Shared, body: &[u8]) -> (u16, Value) {
    let v: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => return err(400, "malformed"),
    };
    let p = match parse_policy(&v) {
        Some(p) => p,
        None => return err(400, "malformed"),
    };
    let _g = lock(&sh.save);
    let newp = Some(p);
    let data = {
        let st = lock(&sh.state);
        if st.damaged {
            return err(503, "records damaged");
        }
        if st.policy == newp {
            return ok_empty();
        }
        encode_records(&newp, &st.holds)
    };
    // Only writers change policy/holds, and they all hold `save`, so the
    // state read above is still current when we install below.
    match store_records(&sh.cfg.state_dir, &data) {
        Ok(()) => {
            let mut st = lock(&sh.state);
            st.policy = newp;
            st.expected = Some(data);
            ok_empty()
        }
        Err(_) => err(507, "cannot store"),
    }
}

fn put_hold(sh: &Shared, body: &[u8]) -> (u16, Value) {
    let v: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => return err(400, "malformed"),
    };
    let h = match parse_hold(&v) {
        Some(h) => h,
        None => return err(400, "malformed"),
    };
    let _g = lock(&sh.save);
    let (nh, data) = {
        let st = lock(&sh.state);
        if st.damaged {
            return err(503, "records damaged");
        }
        if let Some(ex) = st.holds.get(&h.id) {
            return if *ex == h {
                ok_empty()
            } else {
                err(409, "conflict")
            };
        }
        let mut nh = st.holds.clone();
        nh.insert(h.id.clone(), h);
        let data = encode_records(&st.policy, &nh);
        (nh, data)
    };
    match store_records(&sh.cfg.state_dir, &data) {
        Ok(()) => {
            // Installed under the state lock before answering: any unlink
            // re-checks holds under that lock, so after this no covered
            // segment can be deleted.
            let mut st = lock(&sh.state);
            st.holds = nh;
            st.expected = Some(data);
            ok_empty()
        }
        Err(_) => err(507, "cannot store"),
    }
}

fn delete_hold(sh: &Shared, id: &str) -> (u16, Value) {
    let _g = lock(&sh.save);
    let (nh, data) = {
        let st = lock(&sh.state);
        if st.damaged {
            return err(503, "records damaged");
        }
        if !st.holds.contains_key(id) {
            return err(404, "not found");
        }
        let mut nh = st.holds.clone();
        nh.remove(id);
        let data = encode_records(&st.policy, &nh);
        (nh, data)
    };
    match store_records(&sh.cfg.state_dir, &data) {
        Ok(()) => {
            let mut st = lock(&sh.state);
            st.holds = nh;
            st.expected = Some(data);
            ok_empty()
        }
        Err(_) => err(507, "cannot store"),
    }
}

fn get_holds(sh: &Shared) -> (u16, Value) {
    let st = lock(&sh.state);
    let hs: Vec<Value> = st.holds.values().map(hold_json).collect();
    (200, json!({ "holds": hs }))
}

fn get_status(sh: &Shared) -> (u16, Value) {
    // Give the first scan after a start a moment to finish.
    let t0 = Instant::now();
    loop {
        if lock(&sh.index).scanned || t0.elapsed() >= Duration::from_secs(3) {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let (stopped, reserve, holds) = {
        let st = lock(&sh.state);
        (
            !st.can_delete(),
            st.policy.as_ref().map(|p| p.reserve).unwrap_or(0),
            st.holds.clone(),
        )
    };
    let free = free_bytes(&sh.cfg.video_dir).unwrap_or(0);
    let mut by_cam: HashMap<&str, Vec<(u64, u64)>> = HashMap::new();
    for h in holds.values() {
        by_cam
            .entry(h.camera.as_str())
            .or_default()
            .push((h.from, h.to));
    }
    let mut n: u64 = 0;
    let mut bytes: u64 = 0;
    let mut held: u64 = 0;
    {
        let idx = lock(&sh.index);
        for s in idx.segs.iter() {
            n += 1;
            bytes = bytes.saturating_add(s.size);
            let cam: &str = &s.cam;
            if let Some(v) = by_cam.get(cam) {
                let e = s.start + s.len;
                if v.iter().any(|&(f, t)| s.start < t && e > f) {
                    held += 1;
                }
            }
        }
    }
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
            "segments": n,
            "bytes": bytes,
            "held": held
        }),
    )
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

fn env_path(name: &str) -> PathBuf {
    match env::var_os(name) {
        Some(v) => PathBuf::from(v),
        None => {
            eprintln!("missing environment variable {}", name);
            std::process::exit(2);
        }
    }
}

fn main() {
    let port: u16 = match env::var("PORT").ok().and_then(|p| p.trim().parse::<u16>().ok()) {
        Some(p) => p,
        None => {
            eprintln!("PORT must be set to a port number");
            std::process::exit(2);
        }
    };
    let cfg = Config {
        video_dir: env_path("VIDEO_DIR"),
        state_dir: env_path("STATE_DIR"),
        clock_file: env_path("CLOCK_FILE"),
    };

    let mut listener: Option<TcpListener> = None;
    let t0 = Instant::now();
    while listener.is_none() {
        match TcpListener::bind(("127.0.0.1", port)) {
            Ok(l) => listener = Some(l),
            Err(e) => {
                if t0.elapsed() > Duration::from_secs(30) {
                    eprintln!("cannot listen on port {}: {}", port, e);
                    std::process::exit(1);
                }
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
    let listener = match listener {
        Some(l) => l,
        None => return,
    };

    if !cfg.state_dir.exists() {
        let _ = fs::create_dir_all(&cfg.state_dir);
    }
    let state = load_records(&cfg.state_dir);
    if state.damaged {
        eprintln!("records are damaged or unreadable: deleting nothing");
    }

    let sh = Arc::new(Shared {
        cfg,
        state: Mutex::new(state),
        index: Mutex::new(Index {
            segs: Vec::new(),
            scanned: false,
            deleted: HashSet::new(),
        }),
        save: Mutex::new(()),
    });

    {
        let s = sh.clone();
        thread::Builder::new()
            .name("scanner".into())
            .spawn(move || scanner(s))
            .expect("spawn scanner");
    }
    {
        let s = sh.clone();
        thread::Builder::new()
            .name("janitor".into())
            .spawn(move || janitor(s))
            .expect("spawn janitor");
    }
    {
        let s = sh.clone();
        thread::Builder::new()
            .name("integrity".into())
            .spawn(move || integrity_loop(s))
            .expect("spawn integrity");
    }

    for conn in listener.incoming() {
        match conn {
            Ok(stream) => {
                let s = sh.clone();
                let _ = thread::Builder::new()
                    .stack_size(256 * 1024)
                    .spawn(move || handle_conn(s, stream));
            }
            Err(_) => thread::sleep(Duration::from_millis(5)),
        }
    }
}
