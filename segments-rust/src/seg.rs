use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::mp4;
use crate::protocol::{Cfg, Hello};

static SEQ: AtomicU64 = AtomicU64::new(1);

fn fsync_path(p: &Path) {
    if let Ok(f) = File::open(p) {
        let _ = f.sync_all();
    }
}

pub struct Segment {
    pub file: File,
    pub dir: PathBuf,
    pub dot: PathBuf,
    pub start: u64,
    pub first: u64,
    pub seq: u32,
    /// tfdt (PTS offset) of the last sample written to the file
    pub last_off: u64,
    pub last_written_dur: u32,
    pub samples: u64,
    last_good: u64,
    pub dirty: bool,
    patches: [usize; 3],
}

impl Segment {
    pub fn create(vdir: &Path, hello: &Hello, cfg: &Cfg, first: u64) -> std::io::Result<Segment> {
        let dir = vdir.join(&hello.camera);
        let existed = dir.is_dir();
        fs::create_dir_all(&dir)?;
        if !existed {
            fsync_path(vdir);
        }
        let start = hello.epoch + first / 90;
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dot = dir.join(format!(".{:013}-{}-{}", start, std::process::id(), n));
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&dot)?;
        let h = mp4::header(hello.width as u16, hello.height as u16, &cfg.sps, &cfg.pps);
        file.write_all(&h.bytes)?;
        // make the directory entry durable before any data matters
        fsync_path(&dir);
        Ok(Segment {
            file,
            dir,
            dot,
            start,
            first,
            seq: 1,
            last_off: 0,
            last_written_dur: 0,
            samples: 0,
            dirty: true,
            last_good: h.bytes.len() as u64,
            patches: [h.mvhd_dur, h.tkhd_dur, h.mdhd_dur],
        })
    }

    /// Movie duration per the brief: end PTS minus first PTS, where the end
    /// is the last sample's PTS offset plus its duration (NOT the sum of the
    /// sample durations — lost frames leave PTS gaps that still count).
    pub fn total_pts(&self) -> u64 {
        if self.samples == 0 {
            0
        } else {
            self.last_off + self.last_written_dur as u64
        }
    }

    pub fn fsync(&mut self) {
        let _ = self.file.sync_all();
        self.dirty = false;
    }

    /// Append one fragment; on write failure (e.g. disk full) the file is
    /// rolled back to the last complete fragment and false is returned.
    pub fn write_fragment(&mut self, pts_delta: u64, dur: u32, key: bool, au: &[u8]) -> bool {
        let mut buf = mp4::fragment(self.seq, pts_delta, dur, au.len() as u32, key);
        buf.extend_from_slice(au);
        // after a rolled-back failed write the offset may sit past last_good
        if self.file.seek(SeekFrom::End(0)).is_err() {
            self.dirty = true;
            return false;
        }
        if self.file.write_all(&buf).is_err() {
            let _ = self.file.set_len(self.last_good);
            self.dirty = true;
            return false;
        }
        self.last_good += buf.len() as u64;
        self.seq += 1;
        self.samples += 1;
        self.last_off = pts_delta;
        self.last_written_dur = dur;
        self.dirty = true;
        true
    }

    /// Patch durations, fsync, and move the file to its final segment name.
    /// A segment whose every write failed is discarded (never named).
    pub fn finalize(&mut self) -> std::io::Result<()> {
        if self.samples == 0 {
            self.dirty = false;
            return fs::remove_file(&self.dot);
        }
        let total = self.total_pts();
        let t = total.min(u32::MAX as u64) as u32;
        for off in self.patches {
            self.file.seek(SeekFrom::Start(off as u64))?;
            self.file.write_all(&t.to_be_bytes())?;
        }
        self.file.sync_all()?;
        self.dirty = false;
        let name = format!("{:013}-{}.mp4", self.start, total / 90);
        let target = self.dir.join(&name);
        if target.exists() {
            // never overwrite an existing named segment
            return Ok(());
        }
        fs::rename(&self.dot, &target)?;
        fsync_path(&self.dir);
        Ok(())
    }
}

// ---------- startup recovery ----------

pub fn recover(vdir: &Path) {
    let rd = match fs::read_dir(vdir) {
        Ok(rd) => rd,
        Err(_) => return,
    };
    for de in rd.flatten() {
        if !de.file_type().map(|f| f.is_dir()).unwrap_or(false) {
            continue;
        }
        let rd2 = match fs::read_dir(de.path()) {
            Ok(r) => r,
            Err(_) => continue,
        };
        for de2 in rd2.flatten() {
            if de2.file_name().to_string_lossy().starts_with('.') {
                let _ = finalize_dot(&de2.path());
            }
        }
    }
}

fn read_hdr(f: &File, pos: u64) -> Option<([u8; 4], u64)> {
    let mut b = [0u8; 8];
    f.read_at(&mut b, pos).ok()?;
    let sz = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as u64;
    if sz < 8 {
        return None;
    }
    Some(([b[4], b[5], b[6], b[7]], pos + sz))
}

fn rm(p: &Path) -> std::io::Result<()> {
    fs::remove_file(p)
}

/// Validate a partially written dot file, cut any torn trailing fragment,
/// patch durations and give it its segment name.
fn finalize_dot(path: &Path) -> std::io::Result<()> {
    let mut f = OpenOptions::new().read(true).write(true).open(path)?;
    let size = f.metadata()?.len();
    if size == 0 {
        return rm(path);
    }
    let (_, end) = match read_hdr(&f, 0) {
        Some(x) if &x.0 == b"ftyp" => x,
        _ => return rm(path),
    };
    let mut pos = end;
    let (_, end) = match read_hdr(&f, pos) {
        Some(x) if &x.0 == b"moov" => x,
        _ => return rm(path),
    };
    if end - pos - 8 > 4 << 20 {
        return rm(path);
    }
    let mut moov = vec![0u8; (end - pos - 8) as usize];
    f.read_at(&mut moov, pos + 8)?;
    let patches = match mp4::moov_dur_offsets(&moov) {
        Some(p) => p,
        None => return rm(path),
    };
    let base = (pos + 8) as usize; // moov body base in file
    pos = end;
    let mut last_good: u64 = 0;
    let mut total: u64 = 0;
    loop {
        let (_, mend) = match read_hdr(&f, pos) {
            Some(x) if &x.0 == b"moof" => x,
            _ => break,
        };
        if mend - pos - 8 > 1 << 20 {
            break;
        }
        let mut mb = vec![0u8; (mend - pos - 8) as usize];
        if f.read_at(&mut mb, pos + 8).is_err() {
            break;
        }
        let (b0, dur) = match mp4::moof_base_dur(&mb) {
            Some(x) => x,
            None => break,
        };
        // its mdat must be fully present
        let (_, end2) = match read_hdr(&f, mend) {
            Some(x) if &x.0 == b"mdat" => x,
            _ => break,
        };
        if end2 > size {
            break;
        }
        last_good = end2;
        total = b0 + dur as u64; // end = last sample's PTS + duration
        pos = end2;
    }
    if last_good == 0 {
        return rm(path);
    }
    if last_good < size {
        f.set_len(last_good)?;
    }
    let t = total.min(u32::MAX as u64) as u32;
    for off in patches {
        f.seek(SeekFrom::Start((base + off) as u64))?;
        f.write_all(&t.to_be_bytes())?;
    }
    f.sync_all()?;
    let ns = match path.file_name() {
        Some(s) => s.to_string_lossy().to_string(),
        None => return Ok(()),
    };
    let start: u64 = match ns.strip_prefix('.').and_then(|r| r.split('-').next()).and_then(|d| d.parse().ok()) {
        Some(s) => s,
        None => return Ok(()),
    };
    let name = format!("{:013}-{}.mp4", start, total / 90);
    let target = path.with_file_name(&name);
    if target.exists() {
        return Ok(()); // never overwrite a named segment
    }
    fs::rename(path, &target)?;
    if let Some(dir) = path.parent() {
        fsync_path(dir);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello(name: &str) -> Hello {
        Hello {
            camera: name.into(),
            epoch: 1_780_000_000_000,
            width: 320,
            height: 240,
        }
    }

    fn cfg() -> Cfg {
        Cfg {
            sps: vec![0x67, 0x42, 0x00, 0x1e],
            pps: vec![0x68, 0xce, 0x3c, 0x80],
        }
    }

    fn tmp(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "segtest-seg-{}-{}",
            tag,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&p).unwrap();
        p
    }

    /// Name duration = last sample's PTS offset + its duration ("end minus
    /// first PTS"), not the sum of durations: a frame lost to a full disk
    /// still counts toward the timeline.
    #[test]
    fn name_uses_last_pts_plus_duration() {
        let vdir = tmp("telo");
        let mut s = Segment::create(&vdir, &hello("c1"), &cfg(), 180_000).unwrap();
        // samples at PTS offsets 0, 3600, 7200 and then a hole: next written
        // sample is at 176400 (frames lost in between), last duration 3600
        for (off, dur) in [(0u64, 3600u32), (3600, 3600), (7200, 3600), (176400, 3600)] {
            assert!(s.write_fragment(off, dur, off == 0, &[0u8; 16]));
        }
        assert_eq!(s.total_pts(), 176400 + 3600);
        s.finalize().unwrap();
        let names: Vec<String> = fs::read_dir(vdir.join("c1"))
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        // 180000/90 = 2000 start offset; total 180000/90 = 2000
        assert_eq!(names, vec!["1780000002000-2000.mp4"]);
    }

    #[test]
    fn empty_segment_is_never_named() {
        let vdir = tmp("temp");
        let mut s = Segment::create(&vdir, &hello("c2"), &cfg(), 0).unwrap();
        s.finalize().unwrap();
        assert_eq!(fs::read_dir(vdir.join("c2")).unwrap().count(), 0);
    }
}
