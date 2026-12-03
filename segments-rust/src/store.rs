// Shared file-system helpers: active temp-file set, directory sync, commit.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn active() -> &'static Mutex<HashSet<PathBuf>> {
    static A: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
    A.get_or_init(|| Mutex::new(HashSet::new()))
}

/// Claim a temp path for exclusive use. False if someone already owns it.
pub fn claim(p: &Path) -> bool {
    lock(active()).insert(p.to_path_buf())
}

pub fn release(p: &Path) {
    lock(active()).remove(p);
}

pub fn sync_dir(d: &Path) {
    if let Ok(f) = File::open(d) {
        let _ = f.sync_all();
    }
}

pub fn tmp_name(start: u64) -> String {
    static C: AtomicU64 = AtomicU64::new(0);
    let c = C.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    format!(".{:013}.{:x}x{:x}x{:x}.part", start, std::process::id(), nanos, c)
}

pub fn parse_tmp_start(name: &str) -> Option<u64> {
    let rest = name.strip_prefix('.')?;
    let mut it = rest.split('.');
    let s = it.next()?;
    let u = it.next()?;
    let ext = it.next()?;
    if ext != "part" || it.next().is_some() || u.is_empty() {
        return None;
    }
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

pub fn segment_name(start: u64, end_rel: u64) -> String {
    format!("{:013}-{}.mp4", start, end_rel / 90)
}

/// Give a fully written and synced temp file its segment name.
/// The name is never replaced if it already exists.
pub fn commit(tmp: &Path, dir: &Path, start: u64, end_rel: u64) -> io::Result<()> {
    let fin = dir.join(segment_name(start, end_rel));
    match fs::hard_link(tmp, &fin) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => {
            if fs::symlink_metadata(&fin).is_err() {
                fs::rename(tmp, &fin).map_err(|_| e)?;
                sync_dir(dir);
                return Ok(());
            }
        }
    }
    let r = fs::remove_file(tmp);
    sync_dir(dir);
    r
}
