// Janitor: turns leftover temp files (after kill, power cut or a failed commit)
// into valid segments, cutting off any incomplete or damaged tail.

use crate::mp4;
use crate::store;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Number of trailing fragments whose sample data is checked (the unsynced tail).
const CHECK_LAST: usize = 12;

pub fn janitor(root: PathBuf) {
    loop {
        scan(&root);
        std::thread::sleep(Duration::from_millis(1000));
    }
}

fn scan(root: &Path) {
    let rd = match fs::read_dir(root) {
        Ok(r) => r,
        Err(_) => return,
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
        let mut names = Vec::new();
        for e2 in rd2.flatten() {
            let name = e2.file_name();
            let n = match name.to_str() {
                Some(n) => n.to_string(),
                None => continue,
            };
            if !n.starts_with('.') {
                continue;
            }
            let is_file = e2.file_type().map(|t| t.is_file()).unwrap_or(false);
            if is_file {
                names.push(n);
            }
        }
        for n in names {
            let path = dir.join(&n);
            if !store::claim(&path) {
                continue;
            }
            recover_file(&dir, &path, &n);
            store::release(&path);
        }
    }
}

fn recover_file(dir: &Path, path: &Path, name: &str) {
    let start = match store::parse_tmp_start(name) {
        Some(s) => s,
        None => {
            let _ = fs::remove_file(path);
            store::sync_dir(dir);
            return;
        }
    };
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return,
    };
    if !meta.is_file() {
        return;
    }
    if meta.nlink() > 1 {
        // Already linked under its segment name; only the temp name remains to go.
        let _ = fs::remove_file(path);
        store::sync_dir(dir);
        return;
    }
    let f = match OpenOptions::new().read(true).write(true).open(path) {
        Ok(f) => f,
        Err(_) => return,
    };
    match analyze(&f, meta.len()) {
        Ok(Some((len, end_rel))) => {
            if len != meta.len() && f.set_len(len).is_err() {
                return;
            }
            if f.sync_all().is_err() {
                return;
            }
            drop(f);
            let _ = store::commit(path, dir, start, end_rel);
        }
        Ok(None) => {
            drop(f);
            let _ = fs::remove_file(path);
            store::sync_dir(dir);
        }
        Err(_) => {}
    }
}

struct Frag {
    data_off: u64,
    sizes: Vec<u32>,
    end: u64,
    end_rel: u64,
}

fn read_at(f: &File, off: u64, n: usize) -> io::Result<Vec<u8>> {
    let mut v = vec![0u8; n];
    f.read_exact_at(&mut v, off)?;
    Ok(v)
}

fn be32(b: &[u8], i: usize) -> u32 {
    u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

fn be64(b: &[u8], i: usize) -> u64 {
    ((be32(b, i) as u64) << 32) | be32(b, i + 4) as u64
}

/// Returns (valid length, end of media relative to first PTS) or None if no
/// complete fragment exists.
fn analyze(f: &File, len: u64) -> io::Result<Option<(u64, u64)>> {
    let mut off = 0u64;
    let heads: [&[u8; 4]; 2] = [b"ftyp", b"moov"];
    for want in heads {
        if off + 8 > len {
            return Ok(None);
        }
        let h = read_at(f, off, 8)?;
        let size = be32(&h, 0) as u64;
        if &h[4..8] != &want[..] || size < 8 || off + size > len {
            return Ok(None);
        }
        off += size;
    }

    let mut frags: Vec<Frag> = Vec::new();
    let mut expect_rel = 0u64;
    loop {
        if off + 8 > len {
            break;
        }
        let h = read_at(f, off, 8)?;
        let s = be32(&h, 0) as u64;
        if &h[4..8] != b"moof" || s < 100 || (s - 88) % 12 != 0 || s > 88 + 12 * 200_000 {
            break;
        }
        if off + s + 8 > len {
            break;
        }
        let m = read_at(f, off, s as usize)?;
        let n = ((s - 88) / 12) as usize;
        let n64 = n as u64;
        let seq = frags.len() as u32 + 1;
        let ok = be32(&m, 8) == 16
            && &m[12..16] == b"mfhd"
            && be32(&m, 16) == 0
            && be32(&m, 20) == seq
            && be32(&m, 24) as u64 == 64 + 12 * n64
            && &m[28..32] == b"traf"
            && be32(&m, 32) == 16
            && &m[36..40] == b"tfhd"
            && be32(&m, 40) == mp4::TFHD_FLAGS
            && be32(&m, 44) == 1
            && be32(&m, 48) == 20
            && &m[52..56] == b"tfdt"
            && be32(&m, 56) == 0x0100_0000
            && be32(&m, 68) as u64 == 20 + 12 * n64
            && &m[72..76] == b"trun"
            && be32(&m, 76) == mp4::TRUN_FLAGS
            && be32(&m, 80) as u64 == n64
            && be32(&m, 84) as u64 == s + 8;
        if !ok {
            break;
        }
        let tfdt = be64(&m, 60);
        if tfdt != expect_rel {
            break;
        }
        let mut sizes = Vec::with_capacity(n);
        let mut sum = 0u64;
        let mut dur = 0u64;
        let mut good = true;
        for i in 0..n {
            let b = 88 + 12 * i;
            let d = be32(&m, b);
            let sz = be32(&m, b + 4);
            let fl = be32(&m, b + 8);
            if d == 0 || sz < 5 || (fl != mp4::FLAGS_KEY && fl != mp4::FLAGS_NONKEY) {
                good = false;
                break;
            }
            if frags.is_empty() && i == 0 && fl != mp4::FLAGS_KEY {
                good = false;
                break;
            }
            sizes.push(sz);
            sum += sz as u64;
            dur += d as u64;
        }
        if !good {
            break;
        }
        let mo = off + s;
        let mh = read_at(f, mo, 8)?;
        if &mh[4..8] != b"mdat" || be32(&mh, 0) as u64 != 8 + sum {
            break;
        }
        let end = mo + 8 + sum;
        if end > len {
            break;
        }
        expect_rel = tfdt + dur;
        frags.push(Frag {
            data_off: mo + 8,
            sizes,
            end,
            end_rel: expect_rel,
        });
        off = end;
    }

    let from = frags.len().saturating_sub(CHECK_LAST);
    for i in from..frags.len() {
        if !valid_samples(f, &frags[i])? {
            frags.truncate(i);
            break;
        }
    }
    Ok(frags.last().map(|fr| (fr.end, fr.end_rel)))
}

fn valid_samples(f: &File, fr: &Frag) -> io::Result<bool> {
    let total: u64 = fr.sizes.iter().map(|&s| s as u64).sum();
    if total > (256 << 20) {
        return Ok(false);
    }
    let data = read_at(f, fr.data_off, total as usize)?;
    let mut p = 0usize;
    for &s in &fr.sizes {
        let e = p + s as usize;
        if !mp4::valid_au(&data[p..e]) {
            return Ok(false);
        }
        p = e;
    }
    Ok(true)
}
