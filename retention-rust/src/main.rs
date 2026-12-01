use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

const TICK_MS: u64 = 200;
const CLOCK_CAP_MS: u64 = 600_000;

// ---------------------------------------------------------------------------
// Policy / holds
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
struct Limits {
    min_ms: u64,
    max_ms: u64,
}

#[derive(Clone, PartialEq, Eq)]
struct Policy {
    reserve: u64,
    cameras: HashMap<String, Limits>,
}

impl Policy {
    fn limits(&self, camera: &str) -> Limits {
        if let Some(l) = self.cameras.get(camera) {
            return *l;
        }
        if let Some(l) = self.cameras.get("*") {
            return *l;
        }
        Limits {
            min_ms: 0,
            max_ms: 0,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
struct Hold {
    id: String,
    camera: String,
    from: u64,
    to: u64,
}

struct CamHolds {
    // sorted by `from`
    intervals: Vec<(u64, u64)>,
    // prefix maximum of `to`, aligned with `intervals`
    prefix_max: Vec<u64>,
}

#[derive(Default)]
struct HoldIndex {
    map: HashMap<String, CamHolds>,
}

impl HoldIndex {
    fn build(holds: &BTreeMap<String, Hold>) -> HoldIndex {
        let mut grouped: HashMap<String, Vec<(u64, u64)>> = HashMap::new();
        for h in holds.values() {
            grouped
                .entry(h.camera.clone())
                .or_insert_with(Vec::new)
                .push((h.from, h.to));
        }
        let mut map: HashMap<String, CamHolds> = HashMap::new();
        for (camera, mut intervals) in grouped {
            intervals.sort_by_key(|&(from, _)| from);
            let mut prefix_max: Vec<u64> = Vec::with_capacity(intervals.len());
            let mut m = 0u64;
            for &(_, to) in &intervals {
                if to > m {
                    m = to;
                }
                prefix_max.push(m);
            }
            map.insert(
                camera,
                CamHolds {
                    intervals,
                    prefix_max,
                },
            );
        }
        HoldIndex { map }
    }

    // Segment [start, end) overlaps some hold [from, to) on the same camera.
    fn overlaps(&self, camera: &str, start: u64, end: u64) -> bool {
        if let Some(ch) = self.map.get(camera) {
            let n = ch.intervals.partition_point(|&(from, _)| from < end);
            if n > 0 {
                return ch.prefix_max[n - 1] > start;
            }
        }
        false
    }
}

// ---------------------------------------------------------------------------
// Durable state
// ---------------------------------------------------------------------------

struct Status {
    state: String,
    free: u64,
    segments: u64,
    bytes: u64,
    held: u64,
}

struct State {
    policy: Option<Policy>,
    holds: BTreeMap<String, Hold>,
    hold_index: HoldIndex,
    damaged: bool,
    status: Status,
    state_dir: PathBuf,
}

enum ChangeError {
    Damaged,
    Conflict,
    Full,
}

impl State {
    fn refresh_state_word(&mut self) {
        let word = if self.damaged || self.policy.is_none() {
            "stopped"
        } else if self.status.free < self.policy.as_ref().unwrap().reserve {
            "short"
        } else {
            "ok"
        };
        self.status.state = word.to_string();
    }

    fn persist_policy(&mut self, policy: Policy) -> Result<(), ChangeError> {
        if self.damaged {
            return Err(ChangeError::Damaged);
        }
        if self.policy.as_ref() == Some(&policy) {
            return Ok(());
        }
        let data = serialize_state(&Some(policy.clone()), &self.holds);
        match write_state(&self.state_dir, &data) {
            Ok(()) => {
                self.policy = Some(policy);
                self.refresh_state_word();
                Ok(())
            }
            Err(_) => Err(ChangeError::Full),
        }
    }

    fn persist_hold(&mut self, hold: Hold) -> Result<(), ChangeError> {
        if self.damaged {
            return Err(ChangeError::Damaged);
        }
        if let Some(existing) = self.holds.get(&hold.id) {
            if *existing == hold {
                return Ok(());
            }
            return Err(ChangeError::Conflict);
        }
        let mut new_holds = self.holds.clone();
        new_holds.insert(hold.id.clone(), hold);
        let data = serialize_state(&self.policy, &new_holds);
        match write_state(&self.state_dir, &data) {
            Ok(()) => {
                self.holds = new_holds;
                let idx = HoldIndex::build(&self.holds);
                self.hold_index = idx;
                Ok(())
            }
            Err(_) => Err(ChangeError::Full),
        }
    }

    fn persist_delete_hold(&mut self, id: &str) -> Result<bool, ChangeError> {
        if self.damaged {
            return Err(ChangeError::Damaged);
        }
        if !self.holds.contains_key(id) {
            return Ok(false);
        }
        let mut new_holds = self.holds.clone();
        new_holds.remove(id);
        let data = serialize_state(&self.policy, &new_holds);
        match write_state(&self.state_dir, &data) {
            Ok(()) => {
                self.holds = new_holds;
                let idx = HoldIndex::build(&self.holds);
                self.hold_index = idx;
                Ok(true)
            }
            Err(_) => Err(ChangeError::Full),
        }
    }
}

fn lock_state(state: &Arc<Mutex<State>>) -> MutexGuard<'_, State> {
    match state.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    }
}

// A temp name unique to this process and this save. A fixed name is unsafe if
// a restarted instance overlaps a dying one: both would open the same inode
// and interleave writes, producing a torn snapshot.
fn temp_path(dir: &Path) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    dir.join(format!("state.tmp.{}.{}", std::process::id(), n))
}

// On Darwin a plain fsync() only reaches the drive's write cache; a real
// power cut needs F_FULLFSYNC (fcntl command 51). It is not available
// everywhere, so failure is ignored -- the fsync above still happened.
#[cfg(any(target_os = "macos", target_os = "ios"))]
fn full_fsync(f: &std::fs::File) {
    use std::os::unix::io::AsRawFd;
    const F_FULLFSYNC: libc::c_int = 51;
    unsafe {
        libc::fcntl(f.as_raw_fd(), F_FULLFSYNC, 0);
    }
}

#[cfg(not(any(target_os = "macos", target_os = "ios")))]
fn full_fsync(_f: &std::fs::File) {}

// `fsync` and `rename` can be interrupted by a signal; retry rather than
// reporting a storage failure for a change that is actually fine.
fn sync_all_retry(f: &std::fs::File) -> std::io::Result<()> {
    loop {
        match f.sync_all() {
            Ok(()) => break,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    full_fsync(f);
    Ok(())
}

// Make the rename durable by flushing the directory that holds it. A
// filesystem that cannot flush directories (EINVAL/ENOTSUP/ENOSYS) is not
// reporting a storage failure, so that is treated as success; a real I/O
// error is returned so the change is not answered 200 when it may be lost.
fn sync_dir(dir: &Path) -> std::io::Result<()> {
    let d = match std::fs::File::open(dir) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    loop {
        match d.sync_all() {
            Ok(()) => break,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(e.raw_os_error(), Some(c)
                    if c == libc::EINVAL
                        || c == libc::ENOTSUP
                        || c == libc::EOPNOTSUPP
                        || c == libc::ENOSYS) =>
            {
                return Ok(())
            }
            Err(e) => return Err(e),
        }
    }
    full_fsync(&d);
    Ok(())
}

fn rename_retry(from: &Path, to: &Path) -> std::io::Result<()> {
    loop {
        match std::fs::rename(from, to) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

fn write_state(dir: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = temp_path(dir);
    let final_path = dir.join("state");
    let result = (|| -> std::io::Result<()> {
        {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                // Never write through a symlink planted at the temp name.
                .custom_flags(libc::O_NOFOLLOW)
                .open(&tmp)?;
            f.write_all(data)?;
            sync_all_retry(&f)?;
        }
        rename_retry(&tmp, &final_path)?;
        // Force the directory entry (the rename) to disk. Only then is the
        // change durable, so a failure here must not be answered 200.
        sync_dir(dir)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

fn load_state(dir: &Path) -> (Option<Policy>, BTreeMap<String, Hold>, bool) {
    let _ = std::fs::create_dir_all(dir);
    // Remove scratch snapshots left by an interrupted save. They are not the
    // records: the committed snapshot is always the atomically renamed
    // `state`, so discarding these never loses an answered change.
    if let Ok(rd) = std::fs::read_dir(dir) {
        for ent in rd.flatten() {
            let name = ent.file_name();
            if let Some(n) = name.to_str() {
                if n.starts_with("state.tmp") {
                    let _ = std::fs::remove_file(ent.path());
                }
            }
        }
    }
    let path = dir.join("state");
    // lstat, so a symlink here is treated as foreign/damaged rather than
    // followed to a record file outside the state directory.
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (None, BTreeMap::new(), false),
        Err(_) => (None, BTreeMap::new(), true),
        Ok(md) => {
            if !md.file_type().is_file() || md.len() > 16 * 1024 * 1024 {
                return (None, BTreeMap::new(), true);
            }
            match std::fs::read(&path) {
                Ok(bytes) => match parse_state(&bytes) {
                    Some((policy, holds)) => (policy, holds, false),
                    None => (None, BTreeMap::new(), true),
                },
                Err(_) => (None, BTreeMap::new(), true),
            }
        }
    }
}

fn serialize_state(policy: &Option<Policy>, holds: &BTreeMap<String, Hold>) -> Vec<u8> {
    let mut p = String::new();
    p.push_str("NUHK1\n");
    match policy {
        None => p.push_str("P 0\n"),
        Some(pol) => {
            p.push_str(&format!("P 1 {} {}\n", pol.reserve, pol.cameras.len()));
            let mut keys: Vec<&String> = pol.cameras.keys().collect();
            keys.sort();
            for k in keys {
                let lim = match pol.cameras.get(k) {
                    Some(l) => l,
                    None => continue,
                };
                p.push_str(&format!("C {} {} {}\n", k, lim.min_ms, lim.max_ms));
            }
        }
    }
    p.push_str(&format!("H {}\n", holds.len()));
    for h in holds.values() {
        p.push_str(&format!("H {} {} {} {}\n", h.id, h.camera, h.from, h.to));
    }
    let payload = p.into_bytes();
    let plen = payload.len();
    let crc = crc32(&payload);
    let mut out = payload;
    out.extend_from_slice(format!("K {:08x} {}\n", crc, plen).as_bytes());
    out.extend_from_slice(b"E\n");
    out
}

fn parse_state(bytes: &[u8]) -> Option<(Option<Policy>, BTreeMap<String, Hold>)> {
    if bytes.is_empty() {
        return None;
    }
    let s = std::str::from_utf8(bytes).ok()?;
    if !s.ends_with("E\n") {
        return None;
    }
    let rest = &s[..s.len() - 2];
    if !rest.ends_with('\n') {
        return None;
    }
    let inner = &rest[..rest.len() - 1];
    let k_start = match inner.rfind('\n') {
        Some(i) => i + 1,
        None => return None,
    };
    let payload = &rest[..k_start];
    let k_line = &inner[k_start..];

    let mut kparts = k_line.split(' ');
    if kparts.next()? != "K" {
        return None;
    }
    let crc_s = kparts.next()?;
    let len_s = kparts.next()?;
    if kparts.next().is_some() {
        return None;
    }
    if crc_s.len() != 8 || !crc_s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let crc = u32::from_str_radix(crc_s, 16).ok()?;
    let plen: usize = len_s.parse().ok()?;
    if plen != payload.len() {
        return None;
    }
    if crc32(payload.as_bytes()) != crc {
        return None;
    }
    let (policy, holds) = parse_payload(payload)?;
    // We only ever write one canonical spelling. Anything else (even a
    // harmless-looking byte change outside the checksummed payload) means the
    // records are not the ones we stored, so treat them as damaged.
    let canonical = serialize_state(&policy, &holds);
    if canonical.as_slice() != bytes {
        return None;
    }
    Some((policy, holds))
}

fn parse_payload(payload: &str) -> Option<(Option<Policy>, BTreeMap<String, Hold>)> {
    let mut lines = payload.split('\n');
    if lines.next()? != "NUHK1" {
        return None;
    }
    let p_line = lines.next()?;
    let mut pp = p_line.split(' ');
    if pp.next()? != "P" {
        return None;
    }
    let has = pp.next()?;
    let policy = if has == "0" {
        if pp.next().is_some() {
            return None;
        }
        None
    } else if has == "1" {
        let reserve_s = pp.next()?;
        let ncam_s = pp.next()?;
        if pp.next().is_some() {
            return None;
        }
        let reserve: u64 = reserve_s.parse().ok()?;
        let ncam: usize = ncam_s.parse().ok()?;
        let mut cameras: HashMap<String, Limits> = HashMap::new();
        for _ in 0..ncam {
            let line = lines.next()?;
            let mut c = line.split(' ');
            if c.next()? != "C" {
                return None;
            }
            let name = c.next()?;
            let min_s = c.next()?;
            let max_s = c.next()?;
            if c.next().is_some() {
                return None;
            }
            if name != "*" && !valid_token(name) {
                return None;
            }
            let min_ms: u64 = min_s.parse().ok()?;
            let max_ms: u64 = max_s.parse().ok()?;
            if min_ms > max_ms {
                return None;
            }
            if cameras
                .insert(name.to_string(), Limits { min_ms, max_ms })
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

    let h_line = lines.next()?;
    let mut hp = h_line.split(' ');
    if hp.next()? != "H" {
        return None;
    }
    let n_s = hp.next()?;
    if hp.next().is_some() {
        return None;
    }
    let n: usize = n_s.parse().ok()?;
    let mut holds: BTreeMap<String, Hold> = BTreeMap::new();
    for _ in 0..n {
        let line = lines.next()?;
        let mut f = line.split(' ');
        if f.next()? != "H" {
            return None;
        }
        let id = f.next()?;
        let camera = f.next()?;
        let from_s = f.next()?;
        let to_s = f.next()?;
        if f.next().is_some() {
            return None;
        }
        if !valid_token(id) || !valid_token(camera) {
            return None;
        }
        let from: u64 = from_s.parse().ok()?;
        let to: u64 = to_s.parse().ok()?;
        if from >= to {
            return None;
        }
        let hold = Hold {
            id: id.to_string(),
            camera: camera.to_string(),
            from,
            to,
        };
        if holds.insert(id.to_string(), hold).is_some() {
            return None;
        }
    }
    match lines.next() {
        Some("") => {}
        _ => return None,
    }
    if lines.next().is_some() {
        return None;
    }
    Some((policy, holds))
}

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
    crc ^ 0xFFFF_FFFF
}

// ---------------------------------------------------------------------------
// Video scanning
// ---------------------------------------------------------------------------

struct Segment {
    camera: usize,
    start: u64,
    length: u32,
    size: u64,
}

struct Scan {
    cams: Vec<String>,
    segs: Vec<Segment>,
    newest_end: u64,
}

impl Segment {
    fn end(&self) -> u64 {
        self.start.saturating_add(self.length as u64)
    }
}

fn valid_token(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 40 {
        return false;
    }
    b.iter().all(|&c| {
        (c >= b'a' && c <= b'z') || (c >= b'0' && c <= b'9') || c == b'-'
    })
}

fn parse_segment_name(name: &str) -> Option<(u64, u32)> {
    let stem = name.strip_suffix(".mp4")?;
    let (start_s, len_s) = stem.rsplit_once('-')?;
    if start_s.len() != 13 || !start_s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if len_s.is_empty() || len_s.len() > 5 {
        return None;
    }
    let lb = len_s.as_bytes();
    if lb[0] == b'0' || !lb.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let start: u64 = start_s.parse().ok()?;
    let length: u32 = len_s.parse().ok()?;
    if !(1..=60_000).contains(&length) {
        return None;
    }
    Some((start, length))
}

fn scan_segments(video: &Path) -> Scan {
    let mut cams: Vec<String> = Vec::new();
    let mut segs: Vec<Segment> = Vec::new();
    let mut newest_end: u64 = 0;

    let rd = match std::fs::read_dir(video) {
        Ok(r) => r,
        Err(_) => {
            return Scan {
                cams,
                segs,
                newest_end,
            }
        }
    };

    for ent in rd.flatten() {
        let name = match ent.file_name().to_str() {
            Some(s) => s.to_string(),
            None => continue,
        };
        if !valid_token(&name) {
            continue;
        }
        let dir_path = ent.path();
        match std::fs::symlink_metadata(&dir_path) {
            Ok(md) if md.file_type().is_dir() => {}
            _ => continue,
        }
        let sub = match std::fs::read_dir(&dir_path) {
            Ok(r) => r,
            Err(_) => continue,
        };
        let cam_idx = cams.len();
        cams.push(name);
        for e in sub.flatten() {
            let fname_os = e.file_name();
            let fname = match fname_os.to_str() {
                Some(s) => s,
                None => continue,
            };
            let (start, length) = match parse_segment_name(fname) {
                Some(x) => x,
                None => continue,
            };
            let fpath = e.path();
            let fmd = match std::fs::symlink_metadata(&fpath) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if !fmd.file_type().is_file() {
                continue;
            }
            let end = start.saturating_add(length as u64);
            if end > newest_end {
                newest_end = end;
            }
            segs.push(Segment {
                camera: cam_idx,
                start,
                length,
                size: fmd.len(),
            });
        }
    }

    Scan {
        cams,
        segs,
        newest_end,
    }
}

fn seg_path(video: &Path, camera: &str, start: u64, length: u32) -> PathBuf {
    video
        .join(camera)
        .join(format!("{:013}-{}.mp4", start, length))
}

fn is_real_dir(path: &Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(md) => md.file_type().is_dir(),
        Err(_) => false,
    }
}

fn free_bytes(path: &Path) -> Option<u64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c = CString::new(path.as_os_str().as_bytes()).ok()?;
    unsafe {
        let mut st: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c.as_ptr(), &mut st) == 0 {
            let fr = if st.f_frsize != 0 {
                st.f_frsize
            } else {
                st.f_bsize
            };
            Some((st.f_bavail as u64).saturating_mul(fr as u64))
        } else {
            None
        }
    }
}

fn read_clock(path: &Path) -> Option<u64> {
    let data = std::fs::read(path).ok()?;
    let s = std::str::from_utf8(&data).ok()?.trim();
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // A whole number larger than u64 is still readable; clamp it so the
    // 10-minute cap can apply instead of disabling age deletion.
    s.parse::<u128>()
        .ok()
        .map(|v| v.min(u64::MAX as u128) as u64)
}

// ---------------------------------------------------------------------------
// Status + deletion
// ---------------------------------------------------------------------------

fn build_status(st: &State, scan: &Scan, free: u64) -> Status {
    let mut held: u64 = 0;
    let mut bytes: u64 = 0;
    for seg in &scan.segs {
        bytes = bytes.saturating_add(seg.size);
        let cam = &scan.cams[seg.camera];
        if st.hold_index.overlaps(cam, seg.start, seg.end()) {
            held += 1;
        }
    }
    let word = if st.damaged || st.policy.is_none() {
        "stopped"
    } else if free < st.policy.as_ref().unwrap().reserve {
        "short"
    } else {
        "ok"
    };
    Status {
        state: word.to_string(),
        free,
        segments: scan.segs.len() as u64,
        bytes,
        held,
    }
}

fn sort_by_start(scan: &Scan, idx: &mut Vec<usize>) {
    idx.sort_by(|&a, &b| {
        let sa = &scan.segs[a];
        let sb = &scan.segs[b];
        sa.start
            .cmp(&sb.start)
            .then_with(|| scan.cams[sa.camera].cmp(&scan.cams[sb.camera]))
            .then_with(|| sa.length.cmp(&sb.length))
    });
}

fn build_candidates(
    st: &State,
    scan: &Scan,
    pol: &Policy,
    now_eff: Option<u64>,
) -> (Vec<usize>, Vec<usize>) {
    let n = scan.segs.len();
    let mut is_age = vec![false; n];
    let mut is_held = vec![false; n];

    for i in 0..n {
        let seg = &scan.segs[i];
        let cam = &scan.cams[seg.camera];
        let end = seg.end();
        if st.hold_index.overlaps(cam, seg.start, end) {
            is_held[i] = true;
            continue;
        }
        if let Some(now) = now_eff {
            let lim = pol.limits(cam);
            if (now as u128) > (end as u128) + (lim.max_ms as u128) {
                is_age[i] = true;
            }
        }
    }

    let mut age: Vec<usize> = (0..n).filter(|&i| is_age[i]).collect();
    sort_by_start(scan, &mut age);

    // Space candidates are always built; the deletion loop re-reads statvfs
    // before each unlink and stops as soon as free >= reserve, so this is a
    // no-op when the disk is not short and still correct if it became short
    // while the scan was running.
    let mut eligible: Vec<usize> = Vec::new();
    let mut rest: Vec<usize> = Vec::new();
    for i in 0..n {
        if is_held[i] || is_age[i] {
            continue;
        }
        let seg = &scan.segs[i];
        let cam = &scan.cams[seg.camera];
        let end = seg.end();
        let old_enough = match now_eff {
            Some(now) => {
                let lim = pol.limits(cam);
                (now as u128) > (end as u128) + (lim.min_ms as u128)
            }
            None => false,
        };
        if old_enough {
            eligible.push(i);
        } else {
            rest.push(i);
        }
    }
    sort_by_start(scan, &mut eligible);
    sort_by_start(scan, &mut rest);
    eligible.extend(rest);
    (age, eligible)
}

fn run_deletions(
    state: &Arc<Mutex<State>>,
    video: &Path,
    scan: &Scan,
    age: &[usize],
    space: &[usize],
    now_eff: Option<u64>,
) {
    for &i in age {
        let seg = &scan.segs[i];
        let cam = &scan.cams[seg.camera];
        let end = seg.end();
        let cam_dir = video.join(cam);
        let path = seg_path(video, cam, seg.start, seg.length);

        let st = lock_state(state);
        if st.damaged {
            return;
        }
        let pol = match st.policy.as_ref() {
            Some(p) => p,
            None => return,
        };
        if st.hold_index.overlaps(cam, seg.start, end) {
            continue;
        }
        let now = match now_eff {
            Some(n) => n,
            None => continue,
        };
        let lim = pol.limits(cam);
        if (now as u128) <= (end as u128) + (lim.max_ms as u128) {
            continue;
        }
        if !is_real_dir(&cam_dir) {
            continue;
        }
        if let Ok(md) = std::fs::symlink_metadata(&path) {
            if md.file_type().is_file() {
                let _ = std::fs::remove_file(&path);
            }
        }
    }

    for &i in space {
        let seg = &scan.segs[i];
        let cam = &scan.cams[seg.camera];
        let end = seg.end();
        let cam_dir = video.join(cam);
        let path = seg_path(video, cam, seg.start, seg.length);

        let st = lock_state(state);
        if st.damaged {
            return;
        }
        let pol = match st.policy.as_ref() {
            Some(p) => p,
            None => return,
        };
        if st.hold_index.overlaps(cam, seg.start, end) {
            continue;
        }
        let free = match free_bytes(video) {
            Some(f) => f,
            // Unknown free space: never delete for space.
            None => break,
        };
        if free >= pol.reserve {
            break;
        }
        if !is_real_dir(&cam_dir) {
            continue;
        }
        if let Ok(md) = std::fs::symlink_metadata(&path) {
            if md.file_type().is_file() {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
}

fn worker(state: Arc<Mutex<State>>, video: PathBuf, clock_file: PathBuf) {
    loop {
        let free = free_bytes(&video).unwrap_or(0);
        let scan = scan_segments(&video);
        let clock = read_clock(&clock_file);
        let now_eff = match clock {
            Some(c) => {
                if scan.segs.is_empty() {
                    Some(c)
                } else {
                    Some(c.min(scan.newest_end.saturating_add(CLOCK_CAP_MS)))
                }
            }
            None => None,
        };

        let (age, space) = {
            let mut st = lock_state(&state);
            let status = build_status(&st, &scan, free);
            st.status = status;
            if st.damaged || st.policy.is_none() {
                (Vec::new(), Vec::new())
            } else {
                let pol = st.policy.as_ref().unwrap().clone();
                build_candidates(&st, &scan, &pol, now_eff)
            }
        };

        if !age.is_empty() || !space.is_empty() {
            run_deletions(&state, &video, &scan, &age, &space, now_eff);
        }

        std::thread::sleep(Duration::from_millis(TICK_MS));
    }
}

// ---------------------------------------------------------------------------
// Minimal JSON
// ---------------------------------------------------------------------------

#[allow(dead_code)]
enum Json {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        if let Json::Obj(m) = self {
            m.iter()
                .rev()
                .find(|kv| kv.0.as_str() == key)
                .map(|(_, v)| v)
        } else {
            None
        }
    }
}

struct JsonParser<'a> {
    b: &'a [u8],
    i: usize,
    depth: usize,
}

fn parse_json(bytes: &[u8]) -> Option<Json> {
    std::str::from_utf8(bytes).ok()?;
    let mut p = JsonParser {
        b: bytes,
        i: 0,
        depth: 0,
    };
    p.skip_ws();
    let v = p.parse_value()?;
    p.skip_ws();
    if p.i != bytes.len() {
        return None;
    }
    Some(v)
}

impl<'a> JsonParser<'a> {
    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(c) = self.peek() {
            if c == b' ' || c == b'\t' || c == b'\n' || c == b'\r' {
                self.i += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self) -> Option<Json> {
        self.skip_ws();
        if self.depth > 128 {
            return None;
        }
        match self.peek()? {
            b'n' => {
                self.expect_lit(b"null")?;
                Some(Json::Null)
            }
            b't' => {
                self.expect_lit(b"true")?;
                Some(Json::Bool(true))
            }
            b'f' => {
                self.expect_lit(b"false")?;
                Some(Json::Bool(false))
            }
            b'"' => Some(Json::Str(self.parse_string()?)),
            b'[' => {
                self.depth += 1;
                let r = self.parse_array();
                self.depth -= 1;
                r
            }
            b'{' => {
                self.depth += 1;
                let r = self.parse_object();
                self.depth -= 1;
                r
            }
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => None,
        }
    }

    fn expect_lit(&mut self, lit: &[u8]) -> Option<()> {
        if self.b.len() >= self.i + lit.len()
            && &self.b[self.i..self.i + lit.len()] == lit
        {
            self.i += lit.len();
            Some(())
        } else {
            None
        }
    }

    fn parse_number(&mut self) -> Option<Json> {
        let start = self.i;
        if self.peek()? == b'-' {
            self.i += 1;
        }
        match self.peek()? {
            b'0' => {
                self.i += 1;
            }
            b'1'..=b'9' => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.i += 1;
                }
            }
            _ => return None,
        }
        if self.peek() == Some(b'.') {
            self.i += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return None;
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.i += 1;
            }
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                self.i += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return None;
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.i += 1;
            }
        }
        let s = std::str::from_utf8(&self.b[start..self.i]).ok()?;
        Some(Json::Num(s.to_string()))
    }

    fn parse_string(&mut self) -> Option<String> {
        if self.peek()? != b'"' {
            return None;
        }
        self.i += 1;
        let mut out = String::new();
        loop {
            let c = self.peek()?;
            if c == b'"' {
                self.i += 1;
                break;
            }
            if c == b'\\' {
                self.i += 1;
                let e = self.peek()?;
                self.i += 1;
                match e {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{8}'),
                    b'f' => out.push('\u{c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hi = self.parse_hex4()?;
                        let cp: u32 = if (0xD800..=0xDBFF).contains(&hi) {
                            if self.peek()? != b'\\' {
                                return None;
                            }
                            self.i += 1;
                            if self.peek()? != b'u' {
                                return None;
                            }
                            self.i += 1;
                            let lo = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&lo) {
                                return None;
                            }
                            0x10000 + (((hi - 0xD800) as u32) << 10) + (lo - 0xDC00) as u32
                        } else if (0xDC00..=0xDFFF).contains(&hi) {
                            return None;
                        } else {
                            hi as u32
                        };
                        out.push(char::from_u32(cp)?);
                    }
                    _ => return None,
                }
            } else if c < 0x20 {
                return None;
            } else {
                // The whole body was validated as UTF-8 once in parse_json,
                // so the leading byte gives this character's length.
                let len = match c {
                    0x00..=0x7F => 1,
                    0xC2..=0xDF => 2,
                    0xE0..=0xEF => 3,
                    0xF0..=0xF4 => 4,
                    _ => return None,
                };
                let end = self.i + len;
                if end > self.b.len() {
                    return None;
                }
                let ch = std::str::from_utf8(&self.b[self.i..end])
                    .ok()?
                    .chars()
                    .next()?;
                out.push(ch);
                self.i = end;
            }
        }
        Some(out)
    }

    fn parse_hex4(&mut self) -> Option<u32> {
        let mut v: u32 = 0;
        for _ in 0..4 {
            let c = self.peek()?;
            let d = match c {
                b'0'..=b'9' => (c - b'0') as u32,
                b'a'..=b'f' => (c - b'a' + 10) as u32,
                b'A'..=b'F' => (c - b'A' + 10) as u32,
                _ => return None,
            };
            v = v * 16 + d;
            self.i += 1;
        }
        Some(v)
    }

    fn parse_array(&mut self) -> Option<Json> {
        self.i += 1; // '['
        self.skip_ws();
        let mut out = Vec::new();
        if self.peek()? == b']' {
            self.i += 1;
            return Some(Json::Arr(out));
        }
        loop {
            let item = self.parse_value()?;
            out.push(item);
            self.skip_ws();
            match self.peek()? {
                b',' => {
                    self.i += 1;
                }
                b']' => {
                    self.i += 1;
                    break;
                }
                _ => return None,
            }
        }
        Some(Json::Arr(out))
    }

    fn parse_object(&mut self) -> Option<Json> {
        self.i += 1; // '{'
        self.skip_ws();
        let mut out: Vec<(String, Json)> = Vec::new();
        if self.peek()? == b'}' {
            self.i += 1;
            return Some(Json::Obj(out));
        }
        loop {
            self.skip_ws();
            if self.peek()? != b'"' {
                return None;
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek()? != b':' {
                return None;
            }
            self.i += 1;
            let value = self.parse_value()?;
            out.push((key, value));
            self.skip_ws();
            match self.peek()? {
                b',' => {
                    self.i += 1;
                }
                b'}' => {
                    self.i += 1;
                    break;
                }
                _ => return None,
            }
        }
        Some(Json::Obj(out))
    }
}

fn as_u64(v: &Json) -> Option<u64> {
    match v {
        Json::Num(s) => {
            if s.contains('.') || s.contains('e') || s.contains('E') {
                return None;
            }
            let x: i128 = s.parse().ok()?;
            if x < 0 || x > u64::MAX as i128 {
                return None;
            }
            Some(x as u64)
        }
        _ => None,
    }
}

fn parse_policy(v: &Json) -> Option<Policy> {
    let reserve = as_u64(v.get("reserve")?)?;
    let cameras_obj = match v.get("cameras")? {
        Json::Obj(m) => m,
        _ => return None,
    };
    let mut cameras: HashMap<String, Limits> = HashMap::new();
    for (name, val) in cameras_obj {
        if name.as_str() != "*" && !valid_token(name) {
            return None;
        }
        let min_s = as_u64(val.get("min")?)?;
        let max_s = as_u64(val.get("max")?)?;
        if min_s > max_s {
            return None;
        }
        cameras.insert(
            name.clone(),
            Limits {
                min_ms: min_s.saturating_mul(1000),
                max_ms: max_s.saturating_mul(1000),
            },
        );
    }
    if !cameras.contains_key("*") {
        return None;
    }
    Some(Policy { reserve, cameras })
}

fn parse_hold(v: &Json) -> Option<Hold> {
    let id = match v.get("id")? {
        Json::Str(s) => s.clone(),
        _ => return None,
    };
    let camera = match v.get("camera")? {
        Json::Str(s) => s.clone(),
        _ => return None,
    };
    if !valid_token(&id) || !valid_token(&camera) {
        return None;
    }
    let from = as_u64(v.get("from")?)?;
    let to = as_u64(v.get("to")?)?;
    if from >= to {
        return None;
    }
    Some(Hold {
        id,
        camera,
        from,
        to,
    })
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

fn find_bytes(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

fn json_escape(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn holds_json(holds: &BTreeMap<String, Hold>) -> String {
    let mut s = String::from("{\"holds\":[");
    let mut first = true;
    for h in holds.values() {
        if !first {
            s.push(',');
        }
        first = false;
        s.push_str(&format!(
            "{{\"id\":\"{}\",\"camera\":\"{}\",\"from\":{},\"to\":{}}}",
            json_escape(&h.id),
            json_escape(&h.camera),
            h.from,
            h.to
        ));
    }
    s.push_str("]}");
    s
}

fn status_json(st: &Status) -> String {
    format!(
        "{{\"state\":\"{}\",\"free\":{},\"segments\":{},\"bytes\":{},\"held\":{}}}",
        st.state.as_str(),
        st.free,
        st.segments,
        st.bytes,
        st.held
    )
}

fn respond(stream: &mut TcpStream, code: u16, body: &str) {
    let reason = match code {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        503 => "Service Unavailable",
        507 => "Insufficient Storage",
        _ => "OK",
    };
    let resp = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        code,
        reason,
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn handle_conn(mut stream: TcpStream, state: Arc<Mutex<State>>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 8192];
    let header_end = loop {
        if let Some(pos) = find_bytes(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 64 * 1024 {
            respond(&mut stream, 400, "{}");
            return;
        }
        match stream.read(&mut tmp) {
            Ok(0) => return,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(_) => return,
        }
    };

    let head = match std::str::from_utf8(&buf[..header_end - 4]) {
        Ok(s) => s,
        Err(_) => {
            respond(&mut stream, 400, "{}");
            return;
        }
    };
    let mut lines = head.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split(' ');
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    if method.is_empty()
        || target.is_empty()
        || version.is_empty()
        || parts.next().is_some()
    {
        respond(&mut stream, 400, "{}");
        return;
    }

    let mut content_length: usize = 0;
    let mut expect_continue = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = match line.split_once(':') {
            Some(x) => x,
            None => {
                respond(&mut stream, 400, "{}");
                return;
            }
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        if name == "content-length" {
            content_length = match value.parse::<usize>() {
                Ok(n) => n,
                Err(_) => {
                    respond(&mut stream, 400, "{}");
                    return;
                }
            };
        } else if name == "expect" && value.eq_ignore_ascii_case("100-continue") {
            expect_continue = true;
        } else if name == "transfer-encoding" && !value.eq_ignore_ascii_case("identity") {
            respond(&mut stream, 400, "{}");
            return;
        }
    }

    if content_length > 1024 * 1024 {
        respond(&mut stream, 400, "{}");
        return;
    }
    if expect_continue {
        let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
    }

    let mut body: Vec<u8> = buf[header_end..].to_vec();
    while body.len() < content_length {
        let need = content_length - body.len();
        let chunk = need.min(tmp.len());
        match stream.read(&mut tmp[..chunk]) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&tmp[..n]),
            Err(_) => break,
        }
    }
    if body.len() < content_length {
        respond(&mut stream, 400, "{}");
        return;
    }
    body.truncate(content_length);

    let path = target.split('?').next().unwrap_or("");
    route(&mut stream, method, path, &body, &state);
}

fn route(
    stream: &mut TcpStream,
    method: &str,
    path: &str,
    body: &[u8],
    state: &Arc<Mutex<State>>,
) {
    match path {
        "/policy" => {
            if method != "PUT" {
                respond(stream, 405, "{}");
                return;
            }
            {
                let st = lock_state(state);
                if st.damaged {
                    drop(st);
                    respond(stream, 503, "{}");
                    return;
                }
            }
            let json = match parse_json(body) {
                Some(j) => j,
                None => {
                    respond(stream, 400, "{}");
                    return;
                }
            };
            let policy = match parse_policy(&json) {
                Some(p) => p,
                None => {
                    respond(stream, 400, "{}");
                    return;
                }
            };
            let result = {
                let mut st = lock_state(state);
                st.persist_policy(policy)
            };
            match result {
                Ok(()) => respond(stream, 200, "{}"),
                Err(ChangeError::Damaged) => respond(stream, 503, "{}"),
                Err(_) => respond(stream, 507, "{}"),
            }
        }
        "/hold" => {
            if method != "PUT" {
                respond(stream, 405, "{}");
                return;
            }
            {
                let st = lock_state(state);
                if st.damaged {
                    drop(st);
                    respond(stream, 503, "{}");
                    return;
                }
            }
            let json = match parse_json(body) {
                Some(j) => j,
                None => {
                    respond(stream, 400, "{}");
                    return;
                }
            };
            let hold = match parse_hold(&json) {
                Some(h) => h,
                None => {
                    respond(stream, 400, "{}");
                    return;
                }
            };
            let result = {
                let mut st = lock_state(state);
                st.persist_hold(hold)
            };
            match result {
                Ok(()) => respond(stream, 200, "{}"),
                Err(ChangeError::Conflict) => respond(stream, 409, "{}"),
                Err(ChangeError::Damaged) => respond(stream, 503, "{}"),
                Err(ChangeError::Full) => respond(stream, 507, "{}"),
            }
        }
        "/holds" => {
            if method != "GET" {
                respond(stream, 405, "{}");
                return;
            }
            let body = {
                let st = lock_state(state);
                holds_json(&st.holds)
            };
            respond(stream, 200, &body);
        }
        "/status" => {
            if method != "GET" {
                respond(stream, 405, "{}");
                return;
            }
            let body = {
                let st = lock_state(state);
                status_json(&st.status)
            };
            respond(stream, 200, &body);
        }
        _ => {
            if let Some(id) = path.strip_prefix("/hold/") {
                if id.is_empty() || id.contains('/') {
                    respond(stream, 404, "{}");
                    return;
                }
                if method != "DELETE" {
                    respond(stream, 405, "{}");
                    return;
                }
                if !valid_token(id) {
                    respond(stream, 404, "{}");
                    return;
                }
                {
                    let st = lock_state(state);
                    if st.damaged {
                        drop(st);
                        respond(stream, 503, "{}");
                        return;
                    }
                }
                let result = {
                    let mut st = lock_state(state);
                    st.persist_delete_hold(id)
                };
                match result {
                    Ok(true) => respond(stream, 200, "{}"),
                    Ok(false) => respond(stream, 404, "{}"),
                    Err(ChangeError::Damaged) => respond(stream, 503, "{}"),
                    Err(_) => respond(stream, 507, "{}"),
                }
            } else {
                respond(stream, 404, "{}");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

// Bind 127.0.0.1:port with SO_REUSEADDR. After an abrupt death the accepted
// connections from the old instance can linger in TIME_WAIT; without this the
// bind fails for a minute, far beyond the 10 s restart budget.
fn bind_listener(port: u16) -> std::io::Result<TcpListener> {
    use std::os::unix::io::FromRawFd;
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let one: libc::c_int = 1;
        let rc = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            &one as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        if rc != 0 {
            let e = std::io::Error::last_os_error();
            libc::close(fd);
            return Err(e);
        }
        let mut sa: libc::sockaddr_in = std::mem::zeroed();
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        {
            sa.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
        }
        sa.sin_family = libc::AF_INET as libc::sa_family_t;
        sa.sin_port = port.to_be();
        sa.sin_addr.s_addr = u32::from_ne_bytes([127, 0, 0, 1]);
        let rc = libc::bind(
            fd,
            &sa as *const libc::sockaddr_in as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        );
        if rc != 0 {
            let e = std::io::Error::last_os_error();
            libc::close(fd);
            return Err(e);
        }
        if libc::listen(fd, 1024) != 0 {
            let e = std::io::Error::last_os_error();
            libc::close(fd);
            return Err(e);
        }
        Ok(TcpListener::from_raw_fd(fd))
    }
}

fn main() {
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(8080);
    let video_dir = PathBuf::from(
        std::env::var("VIDEO_DIR").unwrap_or_else(|_| ".".to_string()),
    );
    let state_dir = PathBuf::from(
        std::env::var("STATE_DIR").unwrap_or_else(|_| ".".to_string()),
    );
    let clock_file = PathBuf::from(
        std::env::var("CLOCK_FILE").unwrap_or_else(|_| "clock".to_string()),
    );

    // Bind before touching the state disk. The kernel queues connections as
    // soon as we listen, so a restart is reachable even while a large state
    // file is being read. If a previous instance is still releasing the port,
    // keep trying for up to ~10s (the restart budget) instead of exiting.
    let mut bind_attempts: u32 = 0;
    let listener = loop {
        if let Ok(l) = bind_listener(port) {
            break l;
        }
        // Fall back to the standard binder in case a raw-socket step is not
        // supported here; both set up a blocking 127.0.0.1 listener.
        match TcpListener::bind(("127.0.0.1", port)) {
            Ok(l) => break l,
            Err(_) if bind_attempts < 200 => {
                bind_attempts += 1;
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(_) => return,
        }
    };

    let (policy, holds, damaged) = load_state(&state_dir);
    let hold_index = HoldIndex::build(&holds);

    // Build a first status before serving so early requests see real numbers.
    let free = free_bytes(&video_dir).unwrap_or(0);
    let scan = scan_segments(&video_dir);
    let mut initial = State {
        policy,
        holds,
        hold_index,
        damaged,
        status: Status {
            state: "stopped".to_string(),
            free: 0,
            segments: 0,
            bytes: 0,
            held: 0,
        },
        state_dir: state_dir.clone(),
    };
    let first_status = build_status(&initial, &scan, free);
    initial.status = first_status;
    drop(scan);

    let shared = Arc::new(Mutex::new(initial));
    {
        let ws = Arc::clone(&shared);
        let wv = video_dir.clone();
        let wc = clock_file.clone();
        // A small bounded stack keeps per-thread memory low; the worker is
        // iterative and never needs the default multi-megabyte stack.
        let _ = std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(move || worker(ws, wv, wc));
    }

    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let st = Arc::clone(&shared);
                // A failed spawn drops the stream instead of taking the
                // whole server down. The JSON depth is capped, so a small
                // stack is enough and many concurrent clients stay cheap.
                let _ = std::thread::Builder::new()
                    .stack_size(512 * 1024)
                    .spawn(move || handle_conn(stream, st));
            }
            Err(_) => continue,
        }
    }
}
