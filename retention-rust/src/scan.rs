use std::collections::HashMap;
use std::ffi::CString;
use std::fs;
use std::os::raw::{c_char, c_int};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use crate::state::{valid_name, Hold};

pub struct Segment {
    pub camera: String,
    pub name: String,
    pub start: u128,
    pub end: u128,
    pub size: u64,
}

pub fn scan(video_dir: &Path, want_sizes: bool) -> Vec<Segment> {
    let mut out = Vec::new();
    let rd = match fs::read_dir(video_dir) {
        Ok(rd) => rd,
        Err(_) => return out,
    };
    for ent in rd.flatten() {
        let ft = match ent.file_type() {
            Ok(ft) => ft,
            Err(_) => continue,
        };
        // is_dir() is false for a symlink, so a link is never traversed.
        if !ft.is_dir() {
            continue;
        }
        let camera = match ent.file_name().into_string() {
            Ok(s) => s,
            Err(_) => continue,
        };
        if !valid_name(&camera) {
            continue;
        }
        let camera_path = ent.path();
        let rd2 = match fs::read_dir(&camera_path) {
            Ok(rd) => rd,
            Err(_) => continue,
        };
        for fent in rd2.flatten() {
            let fft = match fent.file_type() {
                Ok(ft) => ft,
                Err(_) => continue,
            };
            // is_file() is false for symlinks, directories, sockets, etc.
            if !fft.is_file() {
                continue;
            }
            let name = match fent.file_name().into_string() {
                Ok(s) => s,
                Err(_) => continue,
            };
            let (start, end) = match parse_segment_name(&name) {
                Some(x) => x,
                None => continue,
            };
            let size = if want_sizes {
                match fent.metadata() {
                    Ok(m) => m.len(),
                    Err(_) => continue,
                }
            } else {
                0
            };
            out.push(Segment {
                camera: camera.clone(),
                name,
                start,
                end,
                size,
            });
        }
    }
    out
}

fn parse_segment_name(name: &str) -> Option<(u128, u128)> {
    let base = name.strip_suffix(".mp4")?;
    let dash = base.find('-')?;
    let (s, rest) = base.split_at(dash);
    let l = &rest[1..];
    if l.contains('-') {
        return None;
    }
    if s.len() != 13 || !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if l.is_empty() || l.starts_with('0') || !l.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let start: u64 = s.parse().ok()?;
    let len: u64 = l.parse().ok()?;
    if !(1u64..=60000u64).contains(&len) {
        return None;
    }
    Some((start as u128, start as u128 + len as u128))
}

// Oversized on purpose: we only need the first five 64-bit words, but a
// larger buffer is safe whatever the platform's struct statvfs size is.
#[repr(C)]
struct Statvfs {
    words: [u64; 32],
}

extern "C" {
    fn statvfs(path: *const c_char, buf: *mut Statvfs) -> c_int;
}

pub fn free_bytes(video_dir: &Path) -> Option<u64> {
    let c = CString::new(video_dir.as_os_str().as_bytes()).ok()?;
    let mut buf = Statvfs { words: [0u64; 32] };
    let rc = unsafe { statvfs(c.as_ptr(), &mut buf) };
    if rc != 0 {
        return None;
    }
    // f_bsize, f_frsize, f_blocks, f_bfree, f_bavail, ...
    let frsize = if buf.words[1] != 0 {
        buf.words[1]
    } else {
        buf.words[0]
    };
    Some(frsize.saturating_mul(buf.words[4]))
}

pub fn read_clock(clock_file: &Path) -> Option<u128> {
    // Only read a regular file: reading a FIFO or device could block the
    // worker. A missing or unusual clock file means "unreadable".
    let md = fs::metadata(clock_file).ok()?;
    if !md.file_type().is_file() {
        return None;
    }
    let s = fs::read_to_string(clock_file).ok()?;
    let t = s.trim();
    if t.is_empty() || !t.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    t.parse::<u64>().ok().map(|v| v as u128)
}

pub struct HoldIndex {
    map: HashMap<String, HoldList>,
}

struct HoldList {
    froms: Vec<u128>,
    prefix_max_to: Vec<u128>,
}

impl HoldIndex {
    pub fn build(holds: &[Hold]) -> Self {
        let mut tmp: HashMap<String, Vec<(u128, u128)>> = HashMap::new();
        for h in holds {
            tmp.entry(h.camera.clone())
                .or_default()
                .push((h.from as u128, h.to as u128));
        }
        let mut map = HashMap::new();
        for (camera, mut v) in tmp {
            v.sort_by_key(|x| x.0);
            let mut froms = Vec::with_capacity(v.len());
            let mut prefix_max_to = Vec::with_capacity(v.len());
            let mut max_to = 0u128;
            for (from, to) in v {
                froms.push(from);
                if to > max_to {
                    max_to = to;
                }
                prefix_max_to.push(max_to);
            }
            map.insert(
                camera,
                HoldList {
                    froms,
                    prefix_max_to,
                },
            );
        }
        Self { map }
    }

    pub fn is_held(&self, seg: &Segment) -> bool {
        let list = match self.map.get(&seg.camera) {
            Some(l) => l,
            None => return false,
        };
        // Number of holds whose from is strictly before the segment end.
        let idx = lower_bound(&list.froms, seg.end);
        idx > 0 && list.prefix_max_to[idx - 1] > seg.start
    }
}

fn lower_bound(v: &[u128], x: u128) -> usize {
    let mut lo = 0usize;
    let mut hi = v.len();
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if v[mid] < x {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    lo
}
