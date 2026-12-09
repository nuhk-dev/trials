// Listing of segments. A segment is a regular file
// $VIDEO_DIR/<camera>/<start>-<length>.mp4 with camera a real directory
// ([a-z0-9-]{1,40}), start 13 digits, length 1..=60000 with no leading zero.
// Symlinks are never followed and never deleted; anything else in the tree is
// simply not a segment.

use crate::state::valid_ident;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct Seg {
    pub camera: String,
    pub start: u64,
    pub len: u64,
    pub size: u64,
    pub path: PathBuf,
}

impl Seg {
    pub fn end(&self) -> u64 {
        self.start.saturating_add(self.len)
    }
}

pub fn parse_seg_name(name: &str) -> Option<(u64, u64)> {
    let base = name.strip_suffix(".mp4")?;
    let dash = base.find('-')?;
    let (s, l) = (&base[..dash], &base[dash + 1..]);
    if s.len() != 13 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if l.is_empty() || l.len() > 5 || !l.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if l.len() > 1 && l.starts_with('0') {
        return None;
    }
    let sv: u64 = s.parse().ok()?;
    let lv: u64 = l.parse().ok()?;
    if lv < 1 || lv > 60000 {
        return None;
    }
    Some((sv, lv))
}

pub fn scan(video: &Path) -> Vec<Seg> {
    let mut out = Vec::new();
    let rd = match std::fs::read_dir(video) {
        Ok(r) => r,
        Err(_) => return out,
    };
    for de in rd.flatten() {
        let cname = match de.file_name().into_string() {
            Ok(c) => c,
            Err(_) => continue,
        };
        if !valid_ident(&cname) {
            continue;
        }
        let cpath = de.path();
        let md = match std::fs::symlink_metadata(&cpath) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if md.is_symlink() || !md.is_dir() {
            continue;
        }
        let rd2 = match std::fs::read_dir(&cpath) {
            Ok(r) => r,
            Err(_) => continue,
        };
        for fe in rd2.flatten() {
            let fname = match fe.file_name().into_string() {
                Ok(f) => f,
                Err(_) => continue,
            };
            let (start, len) = match parse_seg_name(&fname) {
                Some(x) => x,
                None => continue,
            };
            let fpath = fe.path();
            let fmd = match std::fs::symlink_metadata(&fpath) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if fmd.is_symlink() || !fmd.is_file() {
                continue;
            }
            out.push(Seg { camera: cname.clone(), start, len, size: fmd.len(), path: fpath });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(parse_seg_name("1700000000123-5000.mp4"), Some((1700000000123, 5000)));
        assert_eq!(parse_seg_name("1700000000123-1.mp4"), Some((1700000000123, 1)));
        assert_eq!(parse_seg_name("1700000000123-60000.mp4"), Some((1700000000123, 60000)));
        assert_eq!(parse_seg_name("1700000000123-60001.mp4"), None);
        assert_eq!(parse_seg_name("1700000000123-0.mp4"), None);
        assert_eq!(parse_seg_name("1700000000123-00005.mp4"), None);
        assert_eq!(parse_seg_name("170000000012-5.mp4"), None); // 12 digits
        assert_eq!(parse_seg_name("17000000001234-5.mp4"), None); // 14 digits
        assert_eq!(parse_seg_name("170000000012x-5.mp4"), None);
        assert_eq!(parse_seg_name("1700000000123-5.mp44"), None);
        assert_eq!(parse_seg_name("1700000000123-5.mp4.tmp"), None);
        assert_eq!(parse_seg_name("1700000000123-5.mp4x"), None);
        assert_eq!(parse_seg_name("abc.mp4"), None);
        assert_eq!(parse_seg_name("1700000000123-.mp4"), None);
        assert_eq!(parse_seg_name("-5.mp4"), None);
        assert_eq!(parse_seg_name("1700000000123-5-6.mp4"), None);
        assert_eq!(parse_seg_name("1700000000123-65535.mp4"), None);
    }
}
