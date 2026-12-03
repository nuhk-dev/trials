//! Startup recovery: every hidden file left by a kill or power cut is cut back
//! to its last complete, valid fragment and given its segment name, or removed.

use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

use crate::mp4;
use crate::segment::{final_name, publish, sync_dir};
use crate::syncer::Syncer;

pub struct Pending {
    dir: PathBuf,
    path: PathBuf,
    name: String,
}

/// Lists the hidden files in every camera directory (taken before listening,
/// so files created afterwards are never touched).
pub fn list_pending(video_dir: &Path) -> Vec<Pending> {
    let mut out = Vec::new();
    let rd = match fs::read_dir(video_dir) {
        Ok(r) => r,
        Err(_) => return out,
    };
    for e in rd.flatten() {
        let is_dir = e.file_type().map(|t| t.is_dir()).unwrap_or(false);
        if !is_dir {
            continue;
        }
        let dir = e.path();
        let rd2 = match fs::read_dir(&dir) {
            Ok(r) => r,
            Err(_) => continue,
        };
        for f in rd2.flatten() {
            let name = f.file_name().to_string_lossy().into_owned();
            if !name.starts_with('.') {
                continue;
            }
            let is_file = f.file_type().map(|t| t.is_file()).unwrap_or(false);
            if !is_file {
                continue;
            }
            out.push(Pending {
                dir: dir.clone(),
                path: f.path(),
                name,
            });
        }
    }
    out
}

pub fn recover_all(list: Vec<Pending>, syncer: &Syncer) {
    for p in &list {
        recover_one(p, syncer);
    }
}

fn parse_start(name: &str) -> Option<u64> {
    let rest = name.strip_prefix('.')?.strip_suffix(".part")?;
    let (a, b) = rest.split_once('-')?;
    if a.is_empty() || !a.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if b.is_empty() || !b.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    a.parse().ok()
}

fn remove(p: &Pending) {
    let _ = fs::remove_file(&p.path);
    sync_dir(&p.dir);
}

fn recover_one(p: &Pending, syncer: &Syncer) {
    let start = match parse_start(&p.name) {
        Some(s) => s,
        None => return remove(p),
    };
    let f = match OpenOptions::new().read(true).write(true).open(&p.path) {
        Ok(f) => f,
        Err(_) => return remove(p),
    };
    match scan(&f) {
        Some((good, end)) => {
            let _ = f.set_len(good);
            let _ = f.sync_all();
            drop(f);
            let fin = p.dir.join(final_name(start, end / 90));
            if !publish(&p.path, &fin, &p.dir) {
                syncer.retry(p.path.clone(), fin, p.dir.clone());
            }
        }
        None => {
            drop(f);
            remove(p);
        }
    }
}

fn be32(b: &[u8]) -> u64 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as u64
}

/// Returns (length of the valid prefix, end time relative to the first PTS)
/// if at least one complete fragment is present.
fn scan(f: &File) -> Option<(u64, u64)> {
    let len = f.metadata().ok()?.len();
    if len < 16 {
        return None;
    }
    let mut h = [0u8; 8];
    f.read_exact_at(&mut h, 0).ok()?;
    let s1 = be32(&h[0..4]);
    if &h[4..8] != b"ftyp" || s1 < 8 || s1 + 8 > len {
        return None;
    }
    f.read_exact_at(&mut h, s1).ok()?;
    let s2 = be32(&h[0..4]);
    if &h[4..8] != b"moov" || s2 < 8 || s1 + s2 > len {
        return None;
    }
    let mut off = s1 + s2;
    let mut seq: u32 = 1;
    let mut prev_tfdt = 0u64;
    let mut end = 0u64;
    let mut good = 0u64;
    let mut fh = [0u8; 108];
    let mut data: Vec<u8> = Vec::new();
    while off + mp4::FRAG_HDR <= len {
        if f.read_exact_at(&mut fh, off).is_err() {
            break;
        }
        let info = match mp4::parse_fragment_header(&fh, seq) {
            Some(i) => i,
            None => break,
        };
        if seq == 1 {
            if info.tfdt != 0 || !info.key {
                break;
            }
        } else if info.tfdt <= prev_tfdt {
            break;
        }
        let size = info.size as u64;
        if off + mp4::FRAG_HDR + size > len {
            break;
        }
        data.resize(info.size as usize, 0);
        if f.read_exact_at(&mut data, off + mp4::FRAG_HDR).is_err() {
            break;
        }
        if !mp4::nal_units_ok(&data) {
            break;
        }
        off += mp4::FRAG_HDR + size;
        good = off;
        end = info.tfdt + info.dur as u64;
        prev_tfdt = info.tfdt;
        seq += 1;
    }
    if seq == 1 {
        None
    } else {
        Some((good, end))
    }
}
