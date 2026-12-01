// Retention service: deletes old video, never deletes held video.
// Pure std; records live in a checksummed, fsynced snapshot in STATE_DIR.

use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Configuration and shared state
// ---------------------------------------------------------------------------

struct Config {
    video_dir: PathBuf,
    state_dir: PathBuf,
    clock_file: PathBuf,
}

#[derive(Clone)]
struct CamCfg {
    min_sec: i64,
    max_sec: i64,
}

#[derive(Clone)]
struct Policy {
    reserve: u64,
    cameras: BTreeMap<String, CamCfg>,
}

impl Policy {
    fn cam(&self, name: &str) -> Option<&CamCfg> {
        self.cameras.get(name).or_else(|| self.cameras.get("*"))
    }
}

#[derive(Clone, PartialEq, Eq)]
struct Hold {
    id: String,
    camera: String,
    from: i64,
    to: i64,
}

#[derive(Clone)]
struct State {
    policy: Option<Policy>,
    holds: BTreeMap<String, Hold>,
    damaged: bool,
}

struct Shared {
    cfg: Config,
    state: Mutex<State>,
    cv: Condvar,
    // Cached scan for GET /status so concurrent requests share one directory
    // walk instead of each allocating its own segment list.
    scan_cache: Mutex<Option<(Instant, Arc<Vec<Seg>>)>>,
}

fn guard<'a, T>(m: &'a Mutex<T>) -> MutexGuard<'a, T> {
    match m.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    }
}

fn lock<'a>(m: &'a Mutex<State>) -> MutexGuard<'a, State> {
    guard(m)
}

// ---------------------------------------------------------------------------
// Small validators
// ---------------------------------------------------------------------------

fn valid_camera(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 40
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

fn valid_id(s: &str) -> bool {
    valid_camera(s)
}

fn parse_seg_name(name: &str) -> Option<(i64, i64)> {
    let stem = name.strip_suffix(".mp4")?;
    let dash = stem.rfind('-')?;
    let (s, l) = stem.split_at(dash);
    let l = &l[1..];
    let sb = s.as_bytes();
    if sb.len() != 13 || !sb.iter().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let lb = l.as_bytes();
    if lb.is_empty() || lb.len() > 5 || !lb.iter().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if lb.len() > 1 && lb[0] == b'0' {
        return None;
    }
    let length: i64 = l.parse().ok()?;
    if !(1..=60000).contains(&length) {
        return None;
    }
    let start: i64 = s.parse().ok()?;
    Some((start, length))
}

// ---------------------------------------------------------------------------
// Segment scan
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct Seg {
    camera: String,
    name: String,
    start: i64,
    length: i64,
    size: u64,
}

impl Seg {
    fn end(&self) -> i64 {
        self.start.saturating_add(self.length)
    }
}

fn scan(video: &Path) -> Vec<Seg> {
    let mut out = Vec::new();
    let rd = match fs::read_dir(video) {
        Ok(r) => r,
        Err(_) => return out,
    };
    for ent in rd.flatten() {
        let cam_name = match ent.file_name().into_string() {
            Ok(s) => s,
            Err(_) => continue,
        };
        if !valid_camera(&cam_name) {
            continue;
        }
        let cam_path = ent.path();
        let md = match fs::symlink_metadata(&cam_path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if !md.is_dir() {
            continue; // symlinks are not real directories
        }
        let crd = match fs::read_dir(&cam_path) {
            Ok(r) => r,
            Err(_) => continue,
        };
        for fe in crd.flatten() {
            let fname = match fe.file_name().into_string() {
                Ok(s) => s,
                Err(_) => continue,
            };
            let (start, length) = match parse_seg_name(&fname) {
                Some(v) => v,
                None => continue,
            };
            let fmd = match fs::symlink_metadata(fe.path()) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if !fmd.is_file() {
                continue; // symlinks and non-regular files are not segments
            }
            out.push(Seg {
                camera: cam_name.clone(),
                name: fname,
                start,
                length,
                size: fmd.len(),
            });
        }
    }
    out
}

// Index holds by camera so checking a segment costs only the holds for its
// own camera, not every hold in the system.
fn build_hold_index<'a>(holds: &'a BTreeMap<String, Hold>) -> BTreeMap<&'a str, Vec<&'a Hold>> {
    let mut m: BTreeMap<&'a str, Vec<&'a Hold>> = BTreeMap::new();
    for h in holds.values() {
        m.entry(h.camera.as_str()).or_default().push(h);
    }
    m
}

fn seg_held<'a>(seg: &Seg, index: &BTreeMap<&'a str, Vec<&'a Hold>>) -> bool {
    let end = seg.end();
    match index.get(seg.camera.as_str()) {
        Some(v) => v.iter().any(|h| seg.start < h.to && h.from < end),
        None => false,
    }
}

// ---------------------------------------------------------------------------
// Clock
// ---------------------------------------------------------------------------

fn read_clock(p: &Path) -> Option<i64> {
    let s = fs::read_to_string(p).ok()?;
    s.trim().parse::<i64>().ok()
}

// ---------------------------------------------------------------------------
// Free space (statvfs via libc; 64-bit Unix only)
// ---------------------------------------------------------------------------

#[cfg(all(unix, target_pointer_width = "64"))]
mod disk {
    use std::ffi::CString;
    use std::os::raw::{c_char, c_int};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    // Layout of the leading fields is identical on 64-bit Linux and macOS.
    // The trailing padding makes the buffer large enough for any variant.
    #[repr(C)]
    #[allow(dead_code)]
    struct StatVfs {
        f_bsize: u64,
        f_frsize: u64,
        f_blocks: u64,
        f_bfree: u64,
        f_bavail: u64,
        f_files: u64,
        f_ffree: u64,
        f_favail: u64,
        f_fsid: u64,
        f_flag: u64,
        f_namemax: u64,
        _spare: [u64; 24],
    }

    extern "C" {
        fn statvfs(path: *const c_char, buf: *mut StatVfs) -> c_int;
    }

    pub fn free_bytes(p: &Path) -> Option<u64> {
        let c = CString::new(p.as_os_str().as_bytes()).ok()?;
        let mut s: StatVfs = unsafe { std::mem::zeroed() };
        let r = unsafe { statvfs(c.as_ptr(), &mut s) };
        if r != 0 {
            return None;
        }
        let unit = if s.f_frsize != 0 {
            s.f_frsize
        } else {
            s.f_bsize
        };
        if unit == 0 {
            return None;
        }
        Some(s.f_bavail.saturating_mul(unit))
    }
}

#[cfg(not(all(unix, target_pointer_width = "64")))]
mod disk {
    use std::path::Path;
    pub fn free_bytes(_p: &Path) -> Option<u64> {
        None
    }
}

// ---------------------------------------------------------------------------
// Durable state: CRC32-checked snapshot with magic and end marker
// ---------------------------------------------------------------------------

const MAGIC: &[u8; 8] = b"RTSTATE1";
const TRAILER: &[u8; 8] = b"RTEND001";

fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn put_i64(out: &mut Vec<u8>, v: i64) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn put_str(out: &mut Vec<u8>, s: &str) {
    put_u32(out, s.len() as u32);
    out.extend_from_slice(s.as_bytes());
}

fn serialize(st: &State) -> Vec<u8> {
    let mut p = Vec::new();
    match &st.policy {
        None => p.push(0),
        Some(pol) => {
            p.push(1);
            put_u64(&mut p, pol.reserve);
            put_u32(&mut p, pol.cameras.len() as u32);
            for (name, cfg) in &pol.cameras {
                put_str(&mut p, name);
                put_i64(&mut p, cfg.min_sec);
                put_i64(&mut p, cfg.max_sec);
            }
        }
    }
    put_u32(&mut p, st.holds.len() as u32);
    for h in st.holds.values() {
        put_str(&mut p, &h.id);
        put_str(&mut p, &h.camera);
        put_i64(&mut p, h.from);
        put_i64(&mut p, h.to);
    }
    p
}

struct Reader<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Reader<'a> {
    fn u8(&mut self) -> Option<u8> {
        if self.p >= self.b.len() {
            None
        } else {
            let v = self.b[self.p];
            self.p += 1;
            Some(v)
        }
    }
    fn u32(&mut self) -> Option<u32> {
        if self.p + 4 > self.b.len() {
            return None;
        }
        let v = u32::from_le_bytes(self.b[self.p..self.p + 4].try_into().ok()?);
        self.p += 4;
        Some(v)
    }
    fn u64(&mut self) -> Option<u64> {
        if self.p + 8 > self.b.len() {
            return None;
        }
        let v = u64::from_le_bytes(self.b[self.p..self.p + 8].try_into().ok()?);
        self.p += 8;
        Some(v)
    }
    fn i64(&mut self) -> Option<i64> {
        self.u64().map(|v| v as i64)
    }
    fn bytes(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()? as usize;
        let all: &'a [u8] = self.b;
        if self.p + n > all.len() {
            return None;
        }
        let s = &all[self.p..self.p + n];
        self.p += n;
        Some(s)
    }
    fn string(&mut self) -> Option<String> {
        let b = self.bytes()?;
        std::str::from_utf8(b).ok().map(|s| s.to_string())
    }
}

fn parse_state(bytes: &[u8]) -> Option<State> {
    if bytes.len() < 24 {
        return None;
    }
    if &bytes[..8] != &MAGIC[..] {
        return None;
    }
    let plen = u32::from_le_bytes(bytes[8..12].try_into().ok()?) as usize;
    let payload_end = 12usize.checked_add(plen)?;
    if payload_end.checked_add(12)? != bytes.len() {
        return None;
    }
    let crc_stored = u32::from_le_bytes(bytes[payload_end..payload_end + 4].try_into().ok()?);
    if &bytes[payload_end + 4..payload_end + 12] != &TRAILER[..] {
        return None;
    }
    let payload = &bytes[12..payload_end];
    if crc32(payload) != crc_stored {
        return None;
    }

    let mut r = Reader { b: payload, p: 0 };
    let hp = r.u8()?;
    let policy = if hp == 0 {
        None
    } else if hp == 1 {
        let reserve = r.u64()?;
        let n = r.u32()? as usize;
        if n > 1_000_000 {
            return None;
        }
        let mut cameras = BTreeMap::new();
        for _ in 0..n {
            let name = r.string()?;
            let min = r.i64()?;
            let max = r.i64()?;
            if name != "*" && !valid_camera(&name) {
                return None;
            }
            if min < 0 || max < min {
                return None;
            }
            if cameras
                .insert(
                    name,
                    CamCfg {
                        min_sec: min,
                        max_sec: max,
                    },
                )
                .is_some()
            {
                return None;
            }
        }
        if !cameras.contains_key("*") {
            return None;
        }
        Some(Policy { reserve, cameras })
    } else {
        return None;
    };

    let nh = r.u32()? as usize;
    if nh > 10_000_000 {
        return None;
    }
    let mut holds = BTreeMap::new();
    for _ in 0..nh {
        let id = r.string()?;
        let camera = r.string()?;
        let from = r.i64()?;
        let to = r.i64()?;
        if !valid_id(&id) || !valid_camera(&camera) {
            return None;
        }
        if from < 0 || to <= from {
            return None;
        }
        let h = Hold {
            id: id.clone(),
            camera,
            from,
            to,
        };
        if holds.insert(id, h).is_some() {
            return None;
        }
    }
    if r.p != payload.len() {
        return None;
    }
    Some(State {
        policy,
        holds,
        damaged: false,
    })
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "ios"))))]
extern "C" {
    fn sync() -> std::os::raw::c_int;
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "ios"))))]
fn full_sync() {
    unsafe {
        let _ = sync();
    }
}

#[cfg(not(all(unix, not(any(target_os = "macos", target_os = "ios")))))]
fn full_sync() {}

// Flush a directory so that renames and file creations inside it survive a
// power cut. Some filesystems (notably macOS) do not support fsync on a
// directory; there we fall back to a whole-system sync where it is available.
// A failure here never fails the save.
fn fsync_dir(p: &Path) {
    if let Ok(d) = File::open(p) {
        if d.sync_all().is_ok() {
            return;
        }
    }
    full_sync();
}

// Remove a temp file left by a failed save. If it cannot be removed, empty it
// so that a later start cannot adopt a change that was reported as failed.
fn discard_tmp(cfg: &Config) {
    let tmp = cfg.state_dir.join("state.tmp");
    if fs::remove_file(&tmp).is_ok() {
        fsync_dir(&cfg.state_dir);
        return;
    }
    if tmp.exists() {
        if let Ok(f) = OpenOptions::new().write(true).truncate(true).open(&tmp) {
            let _ = f.sync_all();
        }
    }
}

fn persist(cfg: &Config, st: &State) -> Result<(), ()> {
    let payload = serialize(st);
    if payload.len() > u32::MAX as usize {
        return Err(());
    }
    let mut buf = Vec::with_capacity(payload.len() + 24);
    buf.extend_from_slice(MAGIC);
    buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    buf.extend_from_slice(&payload);
    buf.extend_from_slice(&crc32(&payload).to_le_bytes());
    buf.extend_from_slice(TRAILER);

    let tmp = cfg.state_dir.join("state.tmp");
    let dst = cfg.state_dir.join("state.bin");
    let wrote = (|| -> Result<(), ()> {
        let mut f = File::create(&tmp).map_err(|_| ())?;
        f.write_all(&buf).map_err(|_| ())?;
        f.sync_all().map_err(|_| ())?;
        Ok(())
    })();
    if wrote.is_err() {
        discard_tmp(cfg);
        return Err(());
    }
    // Make the temp name durable first: if the power goes during the rename or
    // the directory flush that follows, a complete state still exists.
    fsync_dir(&cfg.state_dir);
    if fs::rename(&tmp, &dst).is_err() {
        discard_tmp(cfg);
        return Err(());
    }
    // Flush the new name under its own path, then the directory entry that
    // makes the rename itself survive.
    if let Ok(f) = File::open(&dst) {
        let _ = f.sync_all();
    }
    fsync_dir(&cfg.state_dir);
    Ok(())
}

fn fresh_state() -> State {
    State {
        policy: None,
        holds: BTreeMap::new(),
        damaged: false,
    }
}

fn damaged_state() -> State {
    State {
        policy: None,
        holds: BTreeMap::new(),
        damaged: true,
    }
}

enum Loaded {
    Missing,
    Invalid,
    Valid(State),
}

fn read_state_file(path: &Path) -> Loaded {
    let md = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Loaded::Missing,
        Err(_) => return Loaded::Invalid,
    };
    if !md.is_file() {
        return Loaded::Invalid;
    }
    // A legitimate state file is small; a much larger one is corrupt and must
    // not be pulled into memory.
    if md.len() > 64 * 1024 * 1024 {
        return Loaded::Invalid;
    }
    match fs::read(path) {
        Ok(bytes) => match parse_state(&bytes) {
            Some(s) => Loaded::Valid(s),
            None => Loaded::Invalid,
        },
        Err(_) => Loaded::Invalid,
    }
}

fn load(cfg: &Config) -> State {
    match read_state_file(&cfg.state_dir.join("state.bin")) {
        Loaded::Valid(s) => s,
        // The record exists but cannot be read: rule 6, delete nothing and
        // leave it alone. Never fall back to the temp file here.
        Loaded::Invalid => damaged_state(),
        Loaded::Missing => {
            // A power cut after the temp file was flushed but before the
            // rename can leave a complete state under the temp name while the
            // record itself is gone. Recover it; a torn temp is ignored.
            match read_state_file(&cfg.state_dir.join("state.tmp")) {
                Loaded::Valid(s) => {
                    // Promote it to the canonical name now, so the next save
                    // cannot overwrite our only copy.
                    let tmp = cfg.state_dir.join("state.tmp");
                    let dst = cfg.state_dir.join("state.bin");
                    if fs::rename(&tmp, &dst).is_ok() {
                        if let Ok(f) = File::open(&dst) {
                            let _ = f.sync_all();
                        }
                        fsync_dir(&cfg.state_dir);
                    }
                    s
                }
                _ => fresh_state(),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Deletion cycle
// ---------------------------------------------------------------------------

fn try_delete(video: &Path, seg: &Seg) -> bool {
    let cam_path = video.join(&seg.camera);
    match fs::symlink_metadata(&cam_path) {
        Ok(m) if m.is_dir() => {}
        _ => return false,
    }
    let path = cam_path.join(&seg.name);
    match fs::symlink_metadata(&path) {
        Ok(m) if m.is_file() => {}
        _ => return false,
    }
    fs::remove_file(&path).is_ok()
}

// Returns (still_short, made_progress). `still_short` means free is under the
// reserve after this pass; `made_progress` means at least one file was removed.
fn delete_cycle(
    cfg: &Config,
    segs: &[Seg],
    policy: &Policy,
    holds: &BTreeMap<String, Hold>,
    clock: Option<i64>,
) -> (bool, bool) {
    let n = segs.len();
    if n == 0 {
        return (false, false);
    }
    let mut deleted = vec![false; n];
    let hold_index = build_hold_index(holds);

    // Effective time: min(clock, newest segment end + 10 minutes).
    let eff: Option<i128> = match clock {
        None => None,
        Some(c) => {
            let newest_end = segs.iter().map(|s| s.end() as i128).max();
            match newest_end {
                Some(ne) => Some((c as i128).min(ne + 600_000)),
                None => Some(c as i128),
            }
        }
    };

    // Rule 3: age.
    if let Some(t) = eff {
        for i in 0..n {
            let s = &segs[i];
            if seg_held(s, &hold_index) {
                continue;
            }
            let cam = match policy.cam(&s.camera) {
                Some(c) => c,
                None => continue,
            };
            let age = t - s.end() as i128;
            if age > (cam.max_sec as i128) * 1000 && try_delete(&cfg.video_dir, s) {
                deleted[i] = true;
            }
        }
    }

    // Rule 2: space.
    let mut free = match disk::free_bytes(&cfg.video_dir) {
        Some(f) => f,
        None => return (false, false),
    };
    let reserve = policy.reserve as u128;
    if (free as u128) >= reserve {
        return (false, false);
    }

    let mut order: Vec<usize> = (0..n)
        .filter(|&i| {
            !deleted[i]
                && !seg_held(&segs[i], &hold_index)
                && policy.cam(&segs[i].camera).is_some()
        })
        .collect();
    order.sort_by(|&a, &b| {
        segs[a]
            .start
            .cmp(&segs[b].start)
            .then_with(|| segs[a].camera.cmp(&segs[b].camera))
            .then_with(|| segs[a].name.cmp(&segs[b].name))
    });

    let eligible = |s: &Seg| -> bool {
        match eff {
            None => false,
            Some(t) => match policy.cam(&s.camera) {
                Some(c) => (t - s.end() as i128) > (c.min_sec as i128) * 1000,
                None => false,
            },
        }
    };

    let mut any = false;

    // First pass: segments older than their camera's min.
    for &i in order.iter() {
        if !eligible(&segs[i]) {
            continue;
        }
        if try_delete(&cfg.video_dir, &segs[i]) {
            deleted[i] = true;
            any = true;
            match disk::free_bytes(&cfg.video_dir) {
                Some(f) => {
                    free = f;
                    if (free as u128) >= reserve {
                        return (false, any);
                    }
                }
                None => return (false, any), // cannot measure: delete no more
            }
        }
    }

    // Second pass: the rest, oldest first.
    for &i in order.iter() {
        if deleted[i] || eligible(&segs[i]) {
            continue;
        }
        if try_delete(&cfg.video_dir, &segs[i]) {
            deleted[i] = true;
            any = true;
            match disk::free_bytes(&cfg.video_dir) {
                Some(f) => {
                    free = f;
                    if (free as u128) >= reserve {
                        return (false, any);
                    }
                }
                None => return (false, any), // cannot measure: delete no more
            }
        }
    }

    let still = match disk::free_bytes(&cfg.video_dir) {
        Some(f) => (f as u128) < reserve,
        None => false,
    };
    (still, any)
}

// ---------------------------------------------------------------------------
// Background worker
// ---------------------------------------------------------------------------

fn worker(shared: Arc<Shared>) {
    loop {
        let mut busy = false;
        {
            let active = {
                let st = lock(&shared.state);
                !st.damaged && st.policy.is_some()
            };
            if active {
                let segs = scan(&shared.cfg.video_dir);
                let clock = read_clock(&shared.cfg.clock_file);
                let st = lock(&shared.state);
                if !st.damaged {
                    if let Some(policy) = &st.policy {
                        let (still, any) =
                            delete_cycle(&shared.cfg, &segs, policy, &st.holds, clock);
                        busy = still && any;
                    }
                }
            }
        }
        if busy {
            continue;
        }
        let g = lock(&shared.state);
        let _ = shared
            .cv
            .wait_timeout(g, Duration::from_millis(200));
    }
}

// ---------------------------------------------------------------------------
// Minimal JSON
// ---------------------------------------------------------------------------

#[derive(Debug)]
#[allow(dead_code)]
enum Json {
    Null,
    Bool(bool),
    Num(i128),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

struct JP<'a> {
    s: &'a str,
    b: &'a [u8],
    i: usize,
    depth: usize,
}

impl<'a> JP<'a> {
    fn new(s: &'a str) -> Self {
        JP {
            s,
            b: s.as_bytes(),
            i: 0,
            depth: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.i < self.b.len() {
            match self.b[self.i] {
                b' ' | b'\t' | b'\n' | b'\r' => self.i += 1,
                _ => break,
            }
        }
    }

    fn parse(&mut self) -> Result<Json, ()> {
        self.skip_ws();
        let v = self.value()?;
        self.skip_ws();
        if self.i != self.b.len() {
            return Err(());
        }
        Ok(v)
    }

    fn value(&mut self) -> Result<Json, ()> {
        if self.depth > 128 {
            return Err(());
        }
        self.skip_ws();
        if self.i >= self.b.len() {
            return Err(());
        }
        match self.b[self.i] {
            b'n' => {
                self.lit("null")?;
                Ok(Json::Null)
            }
            b't' => {
                self.lit("true")?;
                Ok(Json::Bool(true))
            }
            b'f' => {
                self.lit("false")?;
                Ok(Json::Bool(false))
            }
            b'"' => Ok(Json::Str(self.string()?)),
            b'[' => self.array(),
            b'{' => self.object(),
            b'-' | b'0'..=b'9' => self.number(),
            _ => Err(()),
        }
    }

    fn lit(&mut self, w: &str) -> Result<(), ()> {
        if self.b[self.i..].starts_with(w.as_bytes()) {
            self.i += w.len();
            Ok(())
        } else {
            Err(())
        }
    }

    fn array(&mut self) -> Result<Json, ()> {
        self.depth += 1;
        if self.depth > 128 {
            self.depth -= 1;
            return Err(());
        }
        self.i += 1; // [
        let mut v = Vec::new();
        self.skip_ws();
        if self.i < self.b.len() && self.b[self.i] == b']' {
            self.i += 1;
            self.depth -= 1;
            return Ok(Json::Arr(v));
        }
        loop {
            let item = self.value()?;
            v.push(item);
            self.skip_ws();
            if self.i >= self.b.len() {
                self.depth -= 1;
                return Err(());
            }
            match self.b[self.i] {
                b',' => {
                    self.i += 1;
                }
                b']' => {
                    self.i += 1;
                    self.depth -= 1;
                    return Ok(Json::Arr(v));
                }
                _ => {
                    self.depth -= 1;
                    return Err(());
                }
            }
        }
    }

    fn object(&mut self) -> Result<Json, ()> {
        self.depth += 1;
        if self.depth > 128 {
            self.depth -= 1;
            return Err(());
        }
        self.i += 1; // {
        let mut v = Vec::new();
        self.skip_ws();
        if self.i < self.b.len() && self.b[self.i] == b'}' {
            self.i += 1;
            self.depth -= 1;
            return Ok(Json::Obj(v));
        }
        loop {
            self.skip_ws();
            if self.i >= self.b.len() || self.b[self.i] != b'"' {
                self.depth -= 1;
                return Err(());
            }
            let k = self.string()?;
            self.skip_ws();
            if self.i >= self.b.len() || self.b[self.i] != b':' {
                self.depth -= 1;
                return Err(());
            }
            self.i += 1;
            let val = self.value()?;
            v.push((k, val));
            self.skip_ws();
            if self.i >= self.b.len() {
                self.depth -= 1;
                return Err(());
            }
            match self.b[self.i] {
                b',' => {
                    self.i += 1;
                }
                b'}' => {
                    self.i += 1;
                    self.depth -= 1;
                    return Ok(Json::Obj(v));
                }
                _ => {
                    self.depth -= 1;
                    return Err(());
                }
            }
        }
    }

    fn string(&mut self) -> Result<String, ()> {
        // current byte is '"'
        self.i += 1;
        let mut out = String::new();
        let mut start = self.i;
        loop {
            if self.i >= self.b.len() {
                return Err(());
            }
            let c = self.b[self.i];
            match c {
                b'"' => {
                    out.push_str(&self.s[start..self.i]);
                    self.i += 1;
                    return Ok(out);
                }
                b'\\' => {
                    out.push_str(&self.s[start..self.i]);
                    self.i += 1;
                    if self.i >= self.b.len() {
                        return Err(());
                    }
                    let e = self.b[self.i];
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let cp = self.hex4()?;
                            if (0xD800..=0xDBFF).contains(&cp) {
                                if self.i + 1 >= self.b.len()
                                    || self.b[self.i] != b'\\'
                                    || self.b[self.i + 1] != b'u'
                                {
                                    return Err(());
                                }
                                self.i += 2;
                                let lo = self.hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&lo) {
                                    return Err(());
                                }
                                let c = 0x10000u32
                                    + (((cp - 0xD800) as u32) << 10)
                                    + ((lo - 0xDC00) as u32);
                                out.push(char::from_u32(c).ok_or(())?);
                            } else if (0xDC00..=0xDFFF).contains(&cp) {
                                return Err(());
                            } else {
                                out.push(char::from_u32(cp as u32).ok_or(())?);
                            }
                        }
                        _ => return Err(()),
                    }
                    start = self.i;
                }
                0x00..=0x1f => return Err(()),
                _ => {
                    self.i += 1;
                }
            }
        }
    }

    fn hex4(&mut self) -> Result<u16, ()> {
        if self.i + 4 > self.b.len() {
            return Err(());
        }
        let mut v: u16 = 0;
        for k in 0..4 {
            let c = self.b[self.i + k];
            let d = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => return Err(()),
            };
            v = (v << 4) | (d as u16);
        }
        self.i += 4;
        Ok(v)
    }

    fn number(&mut self) -> Result<Json, ()> {
        let start = self.i;
        if self.i < self.b.len() && self.b[self.i] == b'-' {
            self.i += 1;
        }
        if self.i >= self.b.len() {
            return Err(());
        }
        if self.b[self.i] == b'0' {
            self.i += 1;
            if self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                return Err(());
            }
        } else if (b'1'..=b'9').contains(&self.b[self.i]) {
            while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                self.i += 1;
            }
        } else {
            return Err(());
        }
        if self.i < self.b.len()
            && (self.b[self.i] == b'.' || self.b[self.i] == b'e' || self.b[self.i] == b'E')
        {
            return Err(());
        }
        let txt = &self.s[start..self.i];
        let v: i128 = txt.parse().map_err(|_| ())?;
        Ok(Json::Num(v))
    }
}

fn jget<'a>(o: &'a [(String, Json)], key: &str) -> Option<&'a Json> {
    o.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v)
}
fn jint(j: &Json) -> Option<i128> {
    if let Json::Num(n) = j {
        Some(*n)
    } else {
        None
    }
}
fn jstr(j: &Json) -> Option<&str> {
    if let Json::Str(s) = j {
        Some(s.as_str())
    } else {
        None
    }
}
fn jobj(j: &Json) -> Option<&[(String, Json)]> {
    if let Json::Obj(o) = j {
        Some(o.as_slice())
    } else {
        None
    }
}

fn parse_policy(body: &[u8]) -> Option<Policy> {
    let s = std::str::from_utf8(body).ok()?;
    let j = JP::new(s).parse().ok()?;
    let o = jobj(&j)?;
    let reserve_i = jint(jget(o, "reserve")?)?;
    if reserve_i < 0 || reserve_i > u64::MAX as i128 {
        return None;
    }
    let reserve = reserve_i as u64;
    let co = jobj(jget(o, "cameras")?)?;
    let mut cameras = BTreeMap::new();
    for (name, val) in co {
        if name != "*" && !valid_camera(name) {
            return None;
        }
        let vo = jobj(val)?;
        let min_i = jint(jget(vo, "min")?)?;
        let max_i = jint(jget(vo, "max")?)?;
        if min_i < 0 || max_i < min_i || max_i > i64::MAX as i128 {
            return None;
        }
        if cameras
            .insert(
                name.clone(),
                CamCfg {
                    min_sec: min_i as i64,
                    max_sec: max_i as i64,
                },
            )
            .is_some()
        {
            return None;
        }
    }
    if !cameras.contains_key("*") {
        return None;
    }
    Some(Policy { reserve, cameras })
}

fn parse_hold(body: &[u8]) -> Option<(String, String, i64, i64)> {
    let s = std::str::from_utf8(body).ok()?;
    let j = JP::new(s).parse().ok()?;
    let o = jobj(&j)?;
    let id = jstr(jget(o, "id")?)?.to_string();
    let camera = jstr(jget(o, "camera")?)?.to_string();
    let from_i = jint(jget(o, "from")?)?;
    let to_i = jint(jget(o, "to")?)?;
    if !valid_id(&id) || !valid_camera(&camera) {
        return None;
    }
    if from_i < 0 || to_i <= from_i || to_i > i64::MAX as i128 {
        return None;
    }
    Some((id, camera, from_i as i64, to_i as i64))
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// API handlers
// ---------------------------------------------------------------------------

fn api_policy(shared: &Shared, body: &[u8]) -> (u16, String) {
    let pol = match parse_policy(body) {
        Some(p) => p,
        None => return (400, "{}".to_string()),
    };
    let mut st = lock(&shared.state);
    if st.damaged {
        return (503, "{}".to_string());
    }
    let mut cand = (*st).clone();
    cand.policy = Some(pol);
    cand.damaged = false;
    if persist(&shared.cfg, &cand).is_err() {
        return (507, "{}".to_string());
    }
    *st = cand;
    shared.cv.notify_all();
    (200, "{}".to_string())
}

fn api_hold(shared: &Shared, body: &[u8]) -> (u16, String) {
    let (id, camera, from, to) = match parse_hold(body) {
        Some(v) => v,
        None => return (400, "{}".to_string()),
    };
    let mut st = lock(&shared.state);
    if st.damaged {
        return (503, "{}".to_string());
    }
    if let Some(existing) = st.holds.get(&id) {
        if existing.camera == camera && existing.from == from && existing.to == to {
            return (200, "{}".to_string());
        }
        return (409, "{}".to_string());
    }
    let mut cand = (*st).clone();
    cand.holds.insert(
        id.clone(),
        Hold {
            id,
            camera,
            from,
            to,
        },
    );
    if persist(&shared.cfg, &cand).is_err() {
        return (507, "{}".to_string());
    }
    *st = cand;
    shared.cv.notify_all();
    (200, "{}".to_string())
}

fn api_delete_hold(shared: &Shared, id: &str) -> (u16, String) {
    let mut st = lock(&shared.state);
    if st.damaged {
        return (503, "{}".to_string());
    }
    if !st.holds.contains_key(id) {
        return (404, "{}".to_string());
    }
    let mut cand = (*st).clone();
    cand.holds.remove(id);
    if persist(&shared.cfg, &cand).is_err() {
        return (507, "{}".to_string());
    }
    *st = cand;
    shared.cv.notify_all();
    (200, "{}".to_string())
}

fn api_get_holds(shared: &Shared) -> (u16, String) {
    let st = lock(&shared.state);
    // Reads keep working even when the records are damaged; changes are the
    // operations that must be refused with 503.
    let mut out = String::from("{\"holds\":[");
    let mut first = true;
    for h in st.holds.values() {
        if !first {
            out.push(',');
        }
        first = false;
        out.push_str("{\"id\":\"");
        out.push_str(&json_escape(&h.id));
        out.push_str("\",\"camera\":\"");
        out.push_str(&json_escape(&h.camera));
        out.push_str("\",\"from\":");
        out.push_str(&h.from.to_string());
        out.push_str(",\"to\":");
        out.push_str(&h.to.to_string());
        out.push('}');
    }
    out.push_str("]}");
    (200, out)
}

fn api_status(shared: &Shared) -> (u16, String) {
    let (policy, holds, damaged) = {
        let st = lock(&shared.state);
        (st.policy.clone(), st.holds.clone(), st.damaged)
    };
    // Share a recent scan between requests; a scan is a few hundred
    // milliseconds old at most, well inside the three-second allowance.
    let segs: Arc<Vec<Seg>> = {
        let mut c = guard(&shared.scan_cache);
        let fresh = match c.as_ref() {
            Some((t, v)) if t.elapsed() < Duration::from_millis(500) => Some(Arc::clone(v)),
            _ => None,
        };
        match fresh {
            Some(v) => v,
            None => {
                let v = Arc::new(scan(&shared.cfg.video_dir));
                *c = Some((Instant::now(), Arc::clone(&v)));
                v
            }
        }
    };
    let free = disk::free_bytes(&shared.cfg.video_dir).unwrap_or(0);
    let segments = segs.len();
    let bytes: u128 = segs.iter().map(|s| s.size as u128).sum();
    let held = if damaged {
        0
    } else {
        let hold_index = build_hold_index(&holds);
        segs.iter()
            .filter(|s| seg_held(*s, &hold_index))
            .count()
    };
    let state_str = match (&policy, damaged) {
        (_, true) => "stopped",
        (None, _) => "stopped",
        (Some(p), _) => {
            if free < p.reserve {
                "short"
            } else {
                "ok"
            }
        }
    };
    let body = format!(
        "{{\"state\":\"{}\",\"free\":{},\"segments\":{},\"bytes\":{},\"held\":{}}}",
        state_str, free, segments, bytes, held
    );
    (200, body)
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

fn read_line_limited<R: BufRead>(r: &mut R, max: usize) -> io::Result<Option<Vec<u8>>> {
    let mut out = Vec::new();
    loop {
        let mut to_consume = 0usize;
        let mut got_newline = false;
        let mut eof = false;
        {
            let buf = r.fill_buf()?;
            if buf.is_empty() {
                eof = true;
            } else if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                out.extend_from_slice(&buf[..=pos]);
                to_consume = pos + 1;
                got_newline = true;
            } else {
                out.extend_from_slice(buf);
                to_consume = buf.len();
            }
        }
        if to_consume > 0 {
            r.consume(to_consume);
        }
        if out.len() > max {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
        }
        if got_newline {
            return Ok(Some(out));
        }
        if eof {
            if out.is_empty() {
                return Ok(None);
            }
            return Ok(Some(out));
        }
    }
}

fn reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        503 => "Service Unavailable",
        507 => "Insufficient Storage",
        _ => "Error",
    }
}

fn send<W: Write>(w: &mut W, code: u16, body: &str, close: bool) {
    let conn = if close { "close" } else { "keep-alive" };
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n",
        code,
        reason(code),
        body.as_bytes().len(),
        conn
    );
    let _ = w.write_all(head.as_bytes());
    let _ = w.write_all(body.as_bytes());
    let _ = w.flush();
}

fn route(shared: &Arc<Shared>, method: &str, target: &str, body: &[u8]) -> (u16, String) {
    let path = target.split('?').next().unwrap_or(target);
    match path {
        "/policy" => {
            if method == "PUT" {
                api_policy(shared, body)
            } else {
                (405, "{}".to_string())
            }
        }
        "/hold" => {
            if method == "PUT" {
                api_hold(shared, body)
            } else {
                (405, "{}".to_string())
            }
        }
        "/holds" => {
            if method == "GET" {
                api_get_holds(shared)
            } else {
                (405, "{}".to_string())
            }
        }
        "/status" => {
            if method == "GET" {
                api_status(shared)
            } else {
                (405, "{}".to_string())
            }
        }
        _ => {
            if let Some(rest) = path.strip_prefix("/hold/") {
                if rest.is_empty() || rest.contains('/') {
                    return (404, "{}".to_string());
                }
                if method != "DELETE" {
                    return (405, "{}".to_string());
                }
                // An id that cannot be a hold is simply not found.
                if !valid_id(rest) {
                    return (404, "{}".to_string());
                }
                api_delete_hold(shared, rest)
            } else {
                (404, "{}".to_string())
            }
        }
    }
}

fn handle_conn(stream: TcpStream, shared: Arc<Shared>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));
    let mut r = BufReader::new(stream);

    loop {
        let line = match read_line_limited(&mut r, 8192) {
            Ok(Some(l)) => l,
            _ => break,
        };
        let mut line = line;
        while line.last() == Some(&b'\n') || line.last() == Some(&b'\r') {
            line.pop();
        }
        if line.is_empty() {
            continue;
        }

        let reqline = match std::str::from_utf8(&line) {
            Ok(s) => s.to_string(),
            Err(_) => {
                send(r.get_mut(), 400, "{}", true);
                break;
            }
        };
        let mut parts = reqline.split_whitespace();
        let method = match parts.next() {
            Some(v) => v.to_string(),
            None => {
                send(r.get_mut(), 400, "{}", true);
                break;
            }
        };
        let target = match parts.next() {
            Some(v) => v.to_string(),
            None => {
                send(r.get_mut(), 400, "{}", true);
                break;
            }
        };
        let version = match parts.next() {
            Some(v) => v.to_string(),
            None => {
                send(r.get_mut(), 400, "{}", true);
                break;
            }
        };
        if parts.next().is_some() {
            send(r.get_mut(), 400, "{}", true);
            break;
        }

        let mut content_length: Option<usize> = None;
        let mut close = version == "HTTP/1.0";
        let mut expect_continue = false;
        let mut bad = false;
        let mut hcount = 0usize;

        loop {
            let h = match read_line_limited(&mut r, 16384) {
                Ok(Some(h)) => h,
                _ => {
                    bad = true;
                    break;
                }
            };
            let mut h = h;
            while h.last() == Some(&b'\n') || h.last() == Some(&b'\r') {
                h.pop();
            }
            if h.is_empty() {
                break;
            }
            hcount += 1;
            if hcount > 200 {
                bad = true;
                break;
            }
            let hs = match std::str::from_utf8(&h) {
                Ok(s) => s,
                Err(_) => {
                    bad = true;
                    break;
                }
            };
            let (name, val) = match hs.split_once(':') {
                Some(v) => v,
                None => {
                    bad = true;
                    break;
                }
            };
            let name = name.trim().to_ascii_lowercase();
            let val = val.trim();
            if name == "content-length" {
                match val.parse::<usize>() {
                    Ok(n) => content_length = Some(n),
                    Err(_) => {
                        bad = true;
                        break;
                    }
                }
            } else if name == "connection" {
                let lv = val.to_ascii_lowercase();
                for tok in lv.split(',') {
                    let t = tok.trim();
                    if t == "close" {
                        close = true;
                    } else if t == "keep-alive" {
                        close = false;
                    }
                }
            } else if name == "expect" {
                if val.eq_ignore_ascii_case("100-continue") {
                    expect_continue = true;
                }
            } else if name == "transfer-encoding" {
                bad = true;
                break;
            }
        }

        if bad {
            send(r.get_mut(), 400, "{}", true);
            break;
        }

        let clen = content_length.unwrap_or(0);
        if clen > 8 * 1024 * 1024 {
            send(r.get_mut(), 400, "{}", true);
            break;
        }
        if expect_continue && clen > 0 {
            let _ = r.get_mut().write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
            let _ = r.get_mut().flush();
        }
        let mut body = vec![0u8; clen];
        if clen > 0 && r.read_exact(&mut body).is_err() {
            send(r.get_mut(), 400, "{}", true);
            break;
        }

        let (code, resp) = route(&shared, &method, &target, &body);
        send(r.get_mut(), code, &resp, close);
        if close {
            break;
        }
    }
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

fn main() {
    let port = env::var("PORT").unwrap_or_else(|_| {
        eprintln!("PORT is not set");
        std::process::exit(1);
    });
    let video_dir = PathBuf::from(env::var("VIDEO_DIR").unwrap_or_else(|_| {
        eprintln!("VIDEO_DIR is not set");
        std::process::exit(1);
    }));
    let state_dir = PathBuf::from(env::var("STATE_DIR").unwrap_or_else(|_| {
        eprintln!("STATE_DIR is not set");
        std::process::exit(1);
    }));
    let clock_file = PathBuf::from(env::var("CLOCK_FILE").unwrap_or_else(|_| {
        eprintln!("CLOCK_FILE is not set");
        std::process::exit(1);
    }));

    let addr = format!("127.0.0.1:{}", port);
    // A previous instance may still be releasing the port after a kill; keep
    // trying for a few seconds so a restart still serves within ten seconds.
    let listener = {
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            match TcpListener::bind(&addr) {
                Ok(l) => break l,
                Err(e) => {
                    if Instant::now() >= deadline {
                        eprintln!("cannot bind {}: {}", addr, e);
                        std::process::exit(1);
                    }
                    thread::sleep(Duration::from_millis(50));
                }
            }
        }
    };

    // If we have to create the state directory, flush its parent so that the
    // directory itself survives a power cut.
    let state_dir_existed = state_dir.exists();
    let _ = fs::create_dir_all(&state_dir);
    if !state_dir_existed {
        if let Some(parent) = state_dir.parent() {
            if !parent.as_os_str().is_empty() {
                fsync_dir(parent);
            }
        }
    }
    let cfg = Config {
        video_dir,
        state_dir,
        clock_file,
    };
    let initial = load(&cfg);
    let shared = Arc::new(Shared {
        cfg,
        state: Mutex::new(initial),
        cv: Condvar::new(),
        scan_cache: Mutex::new(None),
    });

    {
        let s = shared.clone();
        let _ = thread::spawn(move || worker(s));
    }

    for conn in listener.incoming() {
        if let Ok(stream) = conn {
            let s = shared.clone();
            let _ = thread::spawn(move || handle_conn(stream, s));
        }
    }
}
