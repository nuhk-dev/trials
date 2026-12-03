// Per-camera recording state: timeline rules, segment files, flushing and syncing.

use crate::mp4;
use crate::store;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Write buffered frames once the oldest was received this long ago.
const FLUSH_AGE: Duration = Duration::from_millis(250);
/// fsync once the oldest unsynced written frame was received this long ago.
const SYNC_AGE: Duration = Duration::from_millis(700);
/// Retry interval for writing after a disk error.
const RETRY: Duration = Duration::from_millis(200);
const MAX_FRAG_FRAMES: usize = 64;
const MAX_FRAG_BYTES: usize = 2 << 20;
/// Memory kept per camera while the disk refuses writes.
const MEM_CAP: usize = 3 << 20;

const MAX_STEP: u64 = 450_000; // 5 s
const SPLIT_KEY: u64 = 180_000; // 2 s
const SPLIT_ANY: u64 = 5_400_000; // 60 s
const DEFAULT_DUR: u32 = 3600;

pub struct Config {
    pub sps: Vec<u8>,
    pub pps: Vec<u8>,
}

pub struct Done {
    pub pts: u64,
    pub dur: u32,
    pub key: bool,
    pub data: Vec<u8>,
    pub recv: Instant,
}

struct Pending {
    pts: u64,
    key: bool,
    data: Vec<u8>,
    recv: Instant,
}

struct SegFile {
    f: File,
    tmp: PathBuf,
    seq: u32,
    header_len: u64,
    written: u64,
    end_rel: u64,
    synced: u64,
    synced_end_rel: u64,
    unsynced_since: Option<Instant>,
    dir_synced: bool,
}

impl Drop for SegFile {
    fn drop(&mut self) {
        // Whatever is left on disk under this name now belongs to the janitor.
        store::release(&self.tmp);
    }
}

struct Seg {
    start: u64,
    first_pts: u64,
    config: Arc<Config>,
    pending: Option<Pending>,
    buf: Vec<Done>,
    buf_bytes: usize,
    file: Option<SegFile>,
}

impl Seg {
    fn new(epoch: u64, config: Arc<Config>, p: Pending) -> Seg {
        Seg {
            start: epoch.saturating_add(p.pts / 90),
            first_pts: p.pts,
            config,
            pending: Some(p),
            buf: Vec::new(),
            buf_bytes: 0,
            file: None,
        }
    }

    fn complete(&mut self, dur: u32) {
        if let Some(p) = self.pending.take() {
            self.buf_bytes += p.data.len();
            self.buf.push(Done {
                pts: p.pts,
                dur,
                key: p.key,
                data: p.data,
                recv: p.recv,
            });
        }
    }

    fn mem_bytes(&self) -> usize {
        self.buf_bytes + self.pending.as_ref().map_or(0, |p| p.data.len())
    }
}

/// After the file of a segment had to be closed early: continue in memory from
/// the first keyframe not yet written, if any.
fn rebase(seg: Seg, epoch: u64) -> Option<Seg> {
    let Seg {
        config,
        pending,
        mut buf,
        ..
    } = seg;
    if let Some(i) = buf.iter().position(|d| d.key) {
        buf.drain(..i);
        let first = buf[0].pts;
        let bytes = buf.iter().map(|d| d.data.len()).sum();
        return Some(Seg {
            start: epoch.saturating_add(first / 90),
            first_pts: first,
            config,
            pending,
            buf,
            buf_bytes: bytes,
            file: None,
        });
    }
    match pending {
        Some(p) if p.key => Some(Seg::new(epoch, config, p)),
        _ => None,
    }
}

fn sync_file(f: &mut SegFile, dir: &Path) -> bool {
    if f.f.sync_data().is_err() {
        return false;
    }
    if !f.dir_synced {
        store::sync_dir(dir);
        f.dir_synced = true;
    }
    f.synced = f.written;
    f.synced_end_rel = f.end_rel;
    f.unsynced_since = None;
    true
}

fn discard(f: SegFile) {
    let _ = fs::remove_file(&f.tmp);
    drop(f);
}

enum Wr {
    Ok,
    NoFile,
    Salvaged,
}

pub struct Cam {
    root: PathBuf,
    dir: PathBuf,
    epoch: u64,
    width: u16,
    height: u16,
    config: Option<Arc<Config>>,
    tl_last: Option<u64>,
    tl_prev_dur: Option<u32>,
    seg: Option<Seg>,
    retry_at: Option<Instant>,
}

impl Cam {
    pub fn new(root: &Path, camera: &str, epoch: u64, width: u16, height: u16) -> Cam {
        Cam {
            root: root.to_path_buf(),
            dir: root.join(camera),
            epoch,
            width,
            height,
            config: None,
            tl_last: None,
            tl_prev_dur: None,
            seg: None,
            retry_at: None,
        }
    }

    pub fn has_config(&self) -> bool {
        self.config.is_some()
    }

    pub fn set_config(&mut self, sps: &[u8], pps: &[u8], now: Instant) {
        if let Some(c) = &self.config {
            if c.sps == sps && c.pps == pps {
                return;
            }
        }
        self.end_segment(now);
        self.tl_last = None;
        self.tl_prev_dur = None;
        self.config = Some(Arc::new(Config {
            sps: sps.to_vec(),
            pps: pps.to_vec(),
        }));
    }

    pub fn frame(&mut self, pts: u64, key: bool, data: Vec<u8>, now: Instant) {
        let cont = match self.tl_last {
            Some(l) => pts > l && pts - l <= MAX_STEP,
            None => false,
        };
        if cont {
            let d = (pts - self.tl_last.unwrap_or(0)) as u32;
            if let Some(seg) = self.seg.as_mut() {
                seg.complete(d);
            }
            self.tl_prev_dur = Some(d);
        } else {
            self.end_segment(now);
            self.tl_prev_dur = None;
        }
        self.tl_last = Some(pts);

        let split = match &self.seg {
            Some(s) => {
                let since = pts - s.first_pts;
                since >= SPLIT_ANY || (key && since >= SPLIT_KEY)
            }
            None => false,
        };
        if split {
            self.end_segment(now);
        }

        let p = Pending {
            pts,
            key,
            data,
            recv: now,
        };
        if let Some(seg) = self.seg.as_mut() {
            seg.pending = Some(p);
        } else if key {
            if let Some(config) = self.config.clone() {
                self.seg = Some(Seg::new(self.epoch, config, p));
            }
        }
        self.enforce_cap();
    }

    pub fn close(&mut self) {
        self.end_segment(Instant::now());
    }

    fn enforce_cap(&mut self) {
        if self.retry_at.is_none() {
            return;
        }
        let over = match &self.seg {
            Some(s) => s.file.is_none() && s.mem_bytes() > MEM_CAP,
            None => false,
        };
        if over {
            self.seg = None;
        }
    }

    /// Periodic work: write due fragments, fsync due data.
    pub fn tick(&mut self, now: Instant) {
        let mut seg = match self.seg.take() {
            Some(s) => s,
            None => return,
        };
        if !seg.buf.is_empty() {
            let due = now >= seg.buf[0].recv + FLUSH_AGE
                || seg.buf.len() >= MAX_FRAG_FRAMES
                || seg.buf_bytes >= MAX_FRAG_BYTES;
            let allowed = seg.file.is_some() || self.retry_at.map_or(true, |t| now >= t);
            if due && allowed {
                match self.write_out(&mut seg) {
                    Wr::Ok => self.retry_at = None,
                    Wr::NoFile => self.retry_at = Some(now + RETRY),
                    Wr::Salvaged => {
                        self.retry_at = Some(now + RETRY);
                        self.seg = rebase(seg, self.epoch);
                        self.enforce_cap();
                        return;
                    }
                }
            }
        }
        let need_sync = match &seg.file {
            Some(f) => {
                f.written > f.synced && f.unsynced_since.map_or(false, |t| now >= t + SYNC_AGE)
            }
            None => false,
        };
        if need_sync {
            let ok = match seg.file.as_mut() {
                Some(f) => sync_file(f, &self.dir),
                None => true,
            };
            if !ok {
                if let Some(f) = seg.file.take() {
                    self.salvage(f, seg.start, false);
                }
                self.retry_at = Some(now + RETRY);
                self.seg = rebase(seg, self.epoch);
                self.enforce_cap();
                return;
            }
        }
        self.seg = Some(seg);
        self.enforce_cap();
    }

    /// End the current segment with what arrived and give it its name.
    fn end_segment(&mut self, now: Instant) {
        let mut seg = match self.seg.take() {
            Some(s) => s,
            None => return,
        };
        let fallback = self.tl_prev_dur.unwrap_or(DEFAULT_DUR);
        seg.complete(fallback);
        if !seg.buf.is_empty() {
            match self.write_out(&mut seg) {
                Wr::Ok => self.retry_at = None,
                Wr::NoFile | Wr::Salvaged => {
                    self.retry_at = Some(now + RETRY);
                    return;
                }
            }
        }
        if let Some(mut f) = seg.file.take() {
            if f.written > f.synced && !sync_file(&mut f, &self.dir) {
                self.salvage(f, seg.start, false);
                self.retry_at = Some(now + RETRY);
                return;
            }
            if f.seq > 1 {
                let _ = store::commit(&f.tmp, &self.dir, seg.start, f.end_rel);
            } else {
                let _ = fs::remove_file(&f.tmp);
            }
            drop(f);
        }
    }

    /// Write all buffered frames of the segment as one fragment.
    fn write_out(&self, seg: &mut Seg) -> Wr {
        if seg.buf.is_empty() {
            return Wr::Ok;
        }
        if seg.file.is_none() {
            match self.open_file(seg) {
                Ok(f) => seg.file = Some(f),
                Err(_) => return Wr::NoFile,
            }
        }
        let tfdt = seg.buf[0].pts - seg.first_pts;
        let total: u64 = seg.buf.iter().map(|d| d.dur as u64).sum();
        let oldest = seg.buf[0].recv;
        let res = match seg.file.as_mut() {
            Some(f) => {
                let bytes = mp4::fragment(f.seq, tfdt, &seg.buf);
                f.f.write_all(&bytes).map(|_| bytes.len() as u64)
            }
            None => return Wr::NoFile,
        };
        match res {
            Ok(n) => {
                if let Some(f) = seg.file.as_mut() {
                    f.written += n;
                    f.seq += 1;
                    f.end_rel = tfdt + total;
                    if f.unsynced_since.is_none() {
                        f.unsynced_since = Some(oldest);
                    }
                }
                seg.buf.clear();
                seg.buf_bytes = 0;
                Wr::Ok
            }
            Err(_) => {
                let f = match seg.file.take() {
                    Some(f) => f,
                    None => return Wr::NoFile,
                };
                if f.seq == 1 {
                    // Nothing of this segment is on disk yet: keep it in memory.
                    discard(f);
                    Wr::NoFile
                } else {
                    self.salvage(f, seg.start, true);
                    Wr::Salvaged
                }
            }
        }
    }

    fn ensure_dir(&self) -> io::Result<()> {
        if self.dir.is_dir() {
            return Ok(());
        }
        fs::create_dir_all(&self.dir)?;
        store::sync_dir(&self.root);
        Ok(())
    }

    fn open_file(&self, seg: &Seg) -> io::Result<SegFile> {
        self.ensure_dir()?;
        let header = mp4::init_segment(self.width, self.height, &seg.config.sps, &seg.config.pps);
        for _ in 0..8 {
            let tmp = self.dir.join(store::tmp_name(seg.start));
            if !store::claim(&tmp) {
                continue;
            }
            match OpenOptions::new().write(true).create_new(true).open(&tmp) {
                Ok(mut file) => {
                    if let Err(e) = file.write_all(&header) {
                        drop(file);
                        let _ = fs::remove_file(&tmp);
                        store::release(&tmp);
                        return Err(e);
                    }
                    let hl = header.len() as u64;
                    return Ok(SegFile {
                        f: file,
                        tmp,
                        seq: 1,
                        header_len: hl,
                        written: hl,
                        end_rel: 0,
                        synced: 0,
                        synced_end_rel: 0,
                        unsynced_since: None,
                        dir_synced: false,
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    store::release(&tmp);
                    continue;
                }
                Err(e) => {
                    store::release(&tmp);
                    return Err(e);
                }
            }
        }
        Err(io::Error::new(io::ErrorKind::Other, "no free temp name"))
    }

    /// Close a segment file early after an error, keeping only data known to be good.
    fn salvage(&self, f: SegFile, start: u64, trust_written: bool) {
        let mut result: Option<(u64, u64)> = None;
        if trust_written && f.f.set_len(f.written).is_ok() && f.f.sync_data().is_ok() {
            result = Some((f.written, f.end_rel));
        }
        if result.is_none() && f.f.set_len(f.synced).is_ok() && f.f.sync_data().is_ok() {
            result = Some((f.synced, f.synced_end_rel));
        }
        match result {
            Some((len, end_rel)) if len > f.header_len && end_rel > 0 => {
                let _ = store::commit(&f.tmp, &self.dir, start, end_rel);
            }
            Some(_) => {
                let _ = fs::remove_file(&f.tmp);
            }
            None => {} // left for the janitor
        }
        drop(f);
    }
}
