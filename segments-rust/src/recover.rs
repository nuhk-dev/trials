//! Startup salvage: every temporary file left by a kill or power cut is cut
//! back to its last complete, valid fragment and given its segment name;
//! anything that cannot be salvaged is removed.

use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::FileExt;
use std::path::Path;

use crate::conn::{publish, sync_dir, MAX_BODY};
use crate::mp4::{KEY_FLAGS, NONKEY_FLAGS, TFHD_FLAGS, TRUN_FLAGS};

pub fn recover_all(video: &Path) {
    let rd = match fs::read_dir(video) {
        Ok(r) => r,
        Err(_) => return,
    };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        let path = e.path();
        let ft = match e.file_type() {
            Ok(t) => t,
            Err(_) => continue,
        };
        if name.starts_with('.') {
            remove_any(&path, ft.is_dir());
            continue;
        }
        if name == "lost+found" || !ft.is_dir() {
            continue;
        }
        recover_dir(&path);
    }
    let _ = sync_dir(video);
}

fn remove_any(path: &Path, is_dir: bool) {
    if is_dir {
        let _ = fs::remove_dir_all(path);
    } else {
        let _ = fs::remove_file(path);
    }
}

fn recover_dir(dir: &Path) {
    let rd = match fs::read_dir(dir) {
        Ok(r) => r,
        Err(_) => return,
    };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if !name.starts_with('.') {
            continue;
        }
        let path = e.path();
        let is_dir = e.file_type().map(|t| t.is_dir()).unwrap_or(false);
        if is_dir {
            remove_any(&path, true);
            continue;
        }
        recover_file(dir, &path, &name);
    }
    let _ = sync_dir(dir);
}

/// `.<start>.<n>.part` -> start
fn parse_tmp_name(name: &str) -> Option<u64> {
    let s = name.strip_prefix('.')?.strip_suffix(".part")?;
    let (a, b) = s.split_once('.')?;
    if a.is_empty() || b.is_empty() || !a.bytes().all(|c| c.is_ascii_digit()) || !b.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    a.parse().ok()
}

fn recover_file(dir: &Path, path: &Path, name: &str) {
    let start = match parse_tmp_name(name) {
        Some(s) => s,
        None => {
            let _ = fs::remove_file(path);
            return;
        }
    };
    let file = match OpenOptions::new().read(true).write(true).open(path) {
        Ok(f) => f,
        Err(_) => {
            let _ = fs::remove_file(path);
            return;
        }
    };
    let size = match file.metadata() {
        Ok(m) => m.len(),
        Err(_) => {
            drop(file);
            let _ = fs::remove_file(path);
            return;
        }
    };
    match scan(&file, size) {
        Some((end, rel)) => {
            if end < size && file.set_len(end).is_err() {
                drop(file);
                let _ = fs::remove_file(path);
                return;
            }
            if file.sync_all().is_err() {
                drop(file);
                let _ = fs::remove_file(path);
                return;
            }
            drop(file);
            let fin = dir.join(format!("{:013}-{}.mp4", start, rel / 90));
            publish(path.to_path_buf(), fin, dir.to_path_buf());
        }
        None => {
            drop(file);
            let _ = fs::remove_file(path);
        }
    }
}

fn rd(f: &File, off: u64, buf: &mut [u8]) -> bool {
    f.read_exact_at(buf, off).is_ok()
}

fn be32(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn be64(b: &[u8], o: usize) -> u64 {
    let mut x = [0u8; 8];
    x.copy_from_slice(&b[o..o + 8]);
    u64::from_be_bytes(x)
}

/// Returns (end of the last valid fragment, total duration) or None if the
/// file holds no valid fragment.
fn scan(f: &File, size: u64) -> Option<(u64, u64)> {
    let mut h = [0u8; 8];
    if size < 16 || !rd(f, 0, &mut h) || &h[4..8] != b"ftyp" {
        return None;
    }
    let s = be32(&h, 0) as u64;
    if s < 8 || s > size {
        return None;
    }
    let mut pos = s;
    if pos + 8 > size || !rd(f, pos, &mut h) || &h[4..8] != b"moov" {
        return None;
    }
    let s = be32(&h, 0) as u64;
    if s < 8 || pos + s > size {
        return None;
    }
    pos += s;

    let mut seq: u32 = 1;
    let mut rel: u64 = 0;
    loop {
        if pos + 8 > size || !rd(f, pos, &mut h) || &h[4..8] != b"moof" {
            break;
        }
        let ms = be32(&h, 0) as u64;
        if ms < 100 || ms > 65536 || pos + ms + 8 > size {
            break;
        }
        let mut m = vec![0u8; ms as usize];
        if !rd(f, pos, &mut m) {
            break;
        }
        let samples = match parse_moof(&m, seq, rel) {
            Some(s) => s,
            None => break,
        };
        let total: u64 = samples.iter().map(|s| s.1 as u64).sum();
        let mpos = pos + ms;
        if !rd(f, mpos, &mut h) || &h[4..8] != b"mdat" || be32(&h, 0) as u64 != 8 + total {
            break;
        }
        let end = mpos + 8 + total;
        if end > size {
            break;
        }
        let mut off = mpos + 8;
        let mut ok = true;
        for &(_, sz) in &samples {
            if !check_nals(f, off, sz as u64) {
                ok = false;
                break;
            }
            off += sz as u64;
        }
        if !ok {
            break;
        }
        rel += samples.iter().map(|s| s.0 as u64).sum::<u64>();
        seq += 1;
        pos = end;
    }
    if seq == 1 {
        None
    } else {
        Some((pos, rel))
    }
}

/// Checks a `moof` exactly as `mp4::fragment_header` lays it out.
/// Returns (duration, size) per sample.
fn parse_moof(m: &[u8], seq: u32, rel: u64) -> Option<Vec<(u32, u32)>> {
    let ms = m.len();
    if ms < 100 {
        return None;
    }
    if be32(m, 8) != 16 || &m[12..16] != b"mfhd" || be32(m, 16) != 0 || be32(m, 20) != seq {
        return None;
    }
    if be32(m, 24) as usize != ms - 24 || &m[28..32] != b"traf" {
        return None;
    }
    if be32(m, 32) != 16 || &m[36..40] != b"tfhd" || be32(m, 40) != TFHD_FLAGS || be32(m, 44) != 1 {
        return None;
    }
    if be32(m, 48) != 20 || &m[52..56] != b"tfdt" || be32(m, 56) != 0x0100_0000 || be64(m, 60) != rel {
        return None;
    }
    if be32(m, 68) as usize != ms - 68 || &m[72..76] != b"trun" || be32(m, 76) != TRUN_FLAGS {
        return None;
    }
    let n = be32(m, 80) as usize;
    if n == 0 || n > ms || ms - 68 != 20 + 12 * n {
        return None;
    }
    if be32(m, 84) as usize != ms + 8 {
        return None;
    }
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let o = 88 + 12 * i;
        let dur = be32(m, o);
        let sz = be32(m, o + 4);
        let fl = be32(m, o + 8);
        if dur == 0 || sz == 0 || sz as usize > MAX_BODY {
            return None;
        }
        if fl != KEY_FLAGS && fl != NONKEY_FLAGS {
            return None;
        }
        if seq == 1 && i == 0 && fl != KEY_FLAGS {
            return None;
        }
        out.push((dur, sz));
    }
    Some(out)
}

/// The sample must be a chain of non-empty, length-prefixed NAL units
/// that ends exactly at the sample's end (catches zero-filled tails).
fn check_nals(f: &File, off: u64, sz: u64) -> bool {
    let end = off + sz;
    let mut o = off;
    let mut b = [0u8; 4];
    while o < end {
        if end - o < 4 || !rd(f, o, &mut b) {
            return false;
        }
        let n = u32::from_be_bytes(b) as u64;
        if n == 0 || n > end - o - 4 {
            return false;
        }
        o += 4 + n;
    }
    true
}
