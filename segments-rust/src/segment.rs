//! One segment being written: a hidden temporary file that is always a valid
//! fragmented MP4 prefix (ftyp, moov, then one fragment per frame), renamed to
//! its final name only once complete and forced to the disk.

use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use crate::mp4;
use crate::syncer::{Syncer, Tracked};

static NEXT_TMP: AtomicU64 = AtomicU64::new(0);

pub fn sync_dir(dir: &Path) {
    if let Ok(f) = File::open(dir) {
        let _ = f.sync_all();
    }
}

pub fn final_name(start_ms: u64, length_ms: u64) -> String {
    format!("{:013}-{}.mp4", start_ms, length_ms)
}

/// Gives a finished temporary file its segment name without ever replacing an
/// existing segment. Returns false if it should be retried later.
pub fn publish(tmp: &Path, fin: &Path, dir: &Path) -> bool {
    if !tmp.exists() {
        return true;
    }
    if fin.exists() {
        // A segment with this exact name already exists; it is never changed.
        let _ = fs::remove_file(tmp);
        sync_dir(dir);
        return true;
    }
    match fs::rename(tmp, fin) {
        Ok(()) => {
            sync_dir(dir);
            true
        }
        Err(e) => e.kind() == ErrorKind::NotFound,
    }
}

#[derive(Clone, Copy)]
struct Last {
    pts: u64,
    dur: u32,
    dur_off: u64,
}

pub struct Segment {
    t: Arc<Tracked>,
    dir: PathBuf,
    tmp: PathBuf,
    start_ms: u64,
    pub first_pts: u64,
    seq: u32,
    end_off: u64,
    last: Option<Last>,
}

impl Segment {
    pub fn create(
        dir: &Path,
        video_dir: &Path,
        start_ms: u64,
        first_pts: u64,
        init: &[u8],
        syncer: &Syncer,
    ) -> Option<Segment> {
        let mut made_dir = false;
        for _ in 0..1000 {
            let n = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
            let tmp = dir.join(format!(".{:013}-{}.part", start_ms, n));
            match OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&tmp)
            {
                Ok(f) => {
                    if f.write_all_at(init, 0).is_err() {
                        drop(f);
                        let _ = fs::remove_file(&tmp);
                        return None;
                    }
                    sync_dir(dir);
                    let t = Arc::new(Tracked::new(f));
                    syncer.add(t.clone());
                    return Some(Segment {
                        t,
                        dir: dir.to_path_buf(),
                        tmp,
                        start_ms,
                        first_pts,
                        seq: 1,
                        end_off: init.len() as u64,
                        last: None,
                    });
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) if e.kind() == ErrorKind::NotFound && !made_dir => {
                    made_dir = true;
                    if fs::create_dir_all(dir).is_err() {
                        return None;
                    }
                    sync_dir(video_dir);
                }
                Err(_) => return None,
            }
        }
        None
    }

    pub fn has_frames(&self) -> bool {
        self.last.is_some()
    }

    /// The next frame of the same timeline arrived at `pts`: the last written
    /// frame lasts until then.
    pub fn extend_last(&mut self, pts: u64) {
        if let Some(l) = self.last.as_mut() {
            if pts <= l.pts {
                return;
            }
            let d = pts - l.pts;
            if d > u32::MAX as u64 {
                return;
            }
            let d = d as u32;
            if d == l.dur {
                return;
            }
            if self.t.file.write_all_at(&d.to_be_bytes(), l.dur_off).is_ok() {
                l.dur = d;
                self.t.dirty.store(true, Ordering::SeqCst);
            }
        }
    }

    /// Appends one frame as its own fragment. False if it could not be written
    /// (the file is cut back to its last complete fragment).
    pub fn write_frame(&mut self, pts: u64, dur: u32, key: bool, data: &[u8]) -> bool {
        let hdr = mp4::fragment_header(self.seq, pts - self.first_pts, dur, data.len() as u32, key);
        let off = self.end_off;
        let res = self
            .t
            .file
            .write_all_at(&hdr, off)
            .and_then(|_| self.t.file.write_all_at(data, off + mp4::FRAG_HDR));
        self.t.dirty.store(true, Ordering::SeqCst);
        match res {
            Ok(()) => {
                self.end_off = off + mp4::FRAG_HDR + data.len() as u64;
                self.seq += 1;
                self.last = Some(Last {
                    pts,
                    dur,
                    dur_off: off + mp4::DUR_OFFSET,
                });
                true
            }
            Err(_) => {
                let _ = self.t.file.set_len(off);
                false
            }
        }
    }

    /// Ends the segment: forces it to the disk and gives it its name, or
    /// removes it if it holds no frame.
    pub fn finish(self, syncer: &Syncer) {
        self.t.closed.store(true, Ordering::SeqCst);
        match self.last {
            None => {
                let _ = fs::remove_file(&self.tmp);
                sync_dir(&self.dir);
            }
            Some(l) => {
                let _ = self.t.file.set_len(self.end_off);
                let _ = self.t.file.sync_all();
                let end = l.pts.saturating_add(l.dur as u64);
                let len_ms = (end - self.first_pts) / 90;
                let fin = self.dir.join(final_name(self.start_ms, len_ms));
                if !publish(&self.tmp, &fin, &self.dir) {
                    syncer.retry(self.tmp.clone(), fin, self.dir.clone());
                }
            }
        }
    }
}
