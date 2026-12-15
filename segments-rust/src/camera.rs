//! Per-camera live recording: every frame is appended to a journal file
//! (fsynced at least every 1.5 s) before it is acknowledged; segments are
//! built from the journal, fsynced, then renamed to their final name, and
//! only then the journal is shrunk. Replay of the journal after a crash uses
//! the same core state machine, so recovery produces the same segment files.

use crate::core::{Config, Core, Seg};
use crate::journal::{self, REC_C, REC_F, REC_H};
use crate::mp4;
use crate::protocol;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub fn h_payload(epoch: u64, w: u32, h: u32) -> Vec<u8> {
    let mut v = Vec::with_capacity(16);
    v.extend_from_slice(&epoch.to_be_bytes());
    v.extend_from_slice(&w.to_be_bytes());
    v.extend_from_slice(&h.to_be_bytes());
    v
}

pub struct Live {
    dir: PathBuf,
    jpath: PathBuf,
    jfile: File,
    jlen: u64,
    core: Core,
    pending: Option<Seg>, // closed segment not yet durable (disk full)
    fsync_at: Instant,
    seq: u32,
    h_logged: bool,
}

impl Live {
    pub fn start(dir: &Path, epoch: u64, width: u32, height: u32) -> std::io::Result<Live> {
        fs::create_dir_all(dir)?;
        let jpath = dir.join(".journal");
        let jfile = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&jpath)?;
        let mut live = Live {
            dir: dir.to_path_buf(),
            jpath,
            jfile,
            jlen: 0,
            core: Core::new(epoch, width, height),
            pending: None,
            fsync_at: Instant::now(),
            seq: 0,
            h_logged: false,
        };
        // Journal start is best effort: a full disk must not drop the
        // connection (frames are what get lost, nothing else).
        live.h_logged = live.append(REC_H, &h_payload(epoch, width, height)).is_ok();
        let _ = live.jfile.sync_all();
        eprintln!("live start: journal {:?}", live.jpath);
        Ok(live)
    }

    fn append(&mut self, typ: u8, payload: &[u8]) -> std::io::Result<u64> {
        if typ != REC_H && !self.h_logged {
            // the header record failed once (disk full): retry it first so
            // the journal stays replayable
            self.h_logged = true;
            let _ = self.append(REC_H, &h_payload(self.core.epoch, self.core.width, self.core.height));
        }
        let mut rec = Vec::with_capacity(journal::record_size(payload.len()));
        journal::put_record(&mut rec, typ, payload);
        let off = self.jlen + 5;
        self.jfile.seek(SeekFrom::Start(self.jlen))?;
        if let Err(e) = self.jfile.write_all(&rec) {
            let _ = self.jfile.set_len(self.jlen);
            return Err(e);
        }
        self.jlen += rec.len() as u64;
        if self.fsync_at.elapsed() >= Duration::from_millis(1500) {
            self.jfile.sync_all()?;
            self.fsync_at = Instant::now();
        }
        Ok(off)
    }

    fn finalize_seg(&mut self, seg: &Seg) -> std::io::Result<()> {
        mp4::write_segment(&self.dir, &self.core, seg, &mut self.jfile, self.seq)
    }

    /// Rewrite the journal so it contains only the open segment's data.
    /// Atomic: write a temp file, fsync, rename over the journal.
    fn rewrite_journal(&mut self) -> std::io::Result<()> {
        let mut out = Vec::new();
        journal::put_record(&mut out, REC_H, &h_payload(self.core.epoch, self.core.width, self.core.height));
        let cfg = self.core.cfg.clone().unwrap();
        journal::put_record(&mut out, REC_C, &protocol::cfg_payload(&cfg));
        if let Some(seg) = self.core.seg.as_ref() {
            for m in &seg.metas {
                let mut au = vec![0u8; m.au_len as usize];
                self.jfile.seek(SeekFrom::Start(m.au_off))?;
                self.jfile.read_exact(&mut au)?;
                let mut pay = Vec::with_capacity(9 + au.len());
                pay.push(if m.key { 1 } else { 0 });
                pay.extend_from_slice(&m.pts.to_be_bytes());
                pay.extend_from_slice(&au);
                journal::put_record(&mut out, REC_F, &pay);
            }
        }
        let tmp = self.dir.join(format!(".j{}-{}", std::process::id(), self.seq));
        self.seq += 1;
        if let Err(e) = (|| -> std::io::Result<()> {
            fs::write(&tmp, &out)?;
            let f = File::open(&tmp)?;
            f.sync_all()?;
            drop(f);
            fs::rename(&tmp, &self.jpath)?;
            self.jfile = OpenOptions::new().read(true).write(true).open(&self.jpath)?;
            self.jlen = out.len() as u64;
            mp4::fsync_dir(&self.dir)?;
            Ok(())
        })() {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        // fix offsets of the open segment's metas
        let hsz = journal::record_size(16) as u64;
        let csz = journal::record_size(4 + cfg.sps.len() + cfg.pps.len()) as u64;
        let mut pos = hsz + csz;
        if let Some(seg) = self.core.seg.as_mut() {
            for m in seg.metas.iter_mut() {
                m.au_off = pos + 5 + 9;
                pos += journal::record_size(9 + m.au_len as usize) as u64;
            }
        }
        self.fsync_at = Instant::now();
        Ok(())
    }

    fn handle_closed(&mut self, closed: Option<Seg>) -> std::io::Result<()> {
        let mut flushed = false;
        if let Some(p) = self.pending.take() {
            if self.finalize_seg(&p).is_ok() {
                flushed = true;
            } else {
                self.pending = Some(p);
                return Ok(());
            }
        }
        if let Some(s) = closed {
            if self.finalize_seg(&s).is_ok() {
                flushed = true;
            } else {
                self.pending = Some(s);
                return Ok(());
            }
        }
        if flushed {
            self.rewrite_journal()?;
        }
        Ok(())
    }

    pub fn has_cfg(&self) -> bool {
        self.core.cfg.is_some()
    }

    pub fn on_config(&mut self, cfg: Config) -> std::io::Result<()> {
        if let Some(cur) = &self.core.cfg {
            if cur.sps == cfg.sps && cur.pps == cfg.pps {
                return Ok(());
            }
        }
        let closed = self.core.cfg_change(cfg.clone());
        let _ = self.append(REC_C, &protocol::cfg_payload(&cfg));
        self.handle_closed(closed)
    }

    pub fn on_frame(&mut self, key: bool, pts: u64, au: &[u8]) -> std::io::Result<()> {
        let mut payload = Vec::with_capacity(9 + au.len());
        payload.push(if key { 1 } else { 0 });
        payload.extend_from_slice(&pts.to_be_bytes());
        payload.extend_from_slice(au);
        let rec_off = match self.append(REC_F, &payload) {
            Ok(off) => Some(off),
            Err(_) => None, // disk full: frame is lost, nothing else happens
        };
        let (au_off, au_len) = match rec_off {
            Some(o) => (o + 9, au.len() as u64),
            None => (0, 0),
        };
        let closed = self.core.frame(pts, key, au_off, au_len, rec_off.is_some());
        self.handle_closed(closed)
    }

    /// End of connection: close the open segment and remove the journal.
    /// Retries the final write for ~0.9 s (disk-full recovery); if that
    /// fails the journal is kept for a later recovery.
    pub fn finish(&mut self) {
        let deadline = Instant::now() + Duration::from_millis(900);
        loop {
            let mut items: Vec<Seg> = Vec::new();
            if let Some(p) = self.pending.take() {
                items.push(p);
            }
            if let Some(s) = self.core.take_seg() {
                items.push(s);
            }
            let mut failed = None;
            for s in items {
                if self.finalize_seg(&s).is_err() && failed.is_none() {
                    failed = Some(s);
                    break;
                }
            }
            if let Some(f) = failed {
                self.pending = Some(f);
            } else {
                break;
            }
            if Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        if self.pending.is_none() && self.core.seg.is_none() {
            eprintln!("live finish: remove journal {:?}", self.jpath);
            if let Err(e) = fs::remove_file(&self.jpath) {
                eprintln!("journal remove failed: {e}");
            }
            drop(mp4::fsync_dir(&self.dir));
        } else {
            eprintln!("live finish: keep journal pending={} seg={}", self.pending.is_some(), self.core.seg.is_some());
        }
    }
}

/// Recover one camera directory after a restart: rebuild segments from the
/// journal, then delete the journal and any temp files.
pub fn recover_camera(dir: &Path) -> std::io::Result<()> {
    for e in fs::read_dir(dir)? {
        let p = e?.path();
        let is_journal = p.file_name().map(|n| n == ".journal").unwrap_or(false);
        if !is_journal && p.file_name().map(|n| n.to_string_lossy().starts_with('.')).unwrap_or(false) {
            let _ = fs::remove_file(&p);
        }
    }
    let jpath = dir.join(".journal");
    let data = match fs::read(&jpath) {
        Ok(d) => d,
        Err(_) => return Ok(()),
    };
    let recs = journal::parse(&data);
    eprintln!("recover {}: {} journal records", dir.display(), recs.len());
    let mut core: Option<Core> = None;
    let mut jfile = File::open(&jpath)?;
    let mut seq = 0u32;
    for rec in &recs {
        match rec.typ {
            REC_H => {
                if rec.payload.len() == 16 {
                    let epoch = u64::from_be_bytes(rec.payload[0..8].try_into().unwrap());
                    let w = u32::from_be_bytes(rec.payload[8..12].try_into().unwrap());
                    let h = u32::from_be_bytes(rec.payload[12..16].try_into().unwrap());
                    core = Some(Core::new(epoch, w, h));
                }
            }
            REC_C => {
                if let Some(c) = core.as_mut() {
                    if let Some(cfg) = protocol::parse_cfg(&rec.payload) {
                        let closed = c.cfg_change(cfg);
                        if let Some(s) = closed {
                            mp4::write_segment(dir, c, &s, &mut jfile, seq)?;
                            seq += 1;
                        }
                    }
                }
            }
            REC_F => {
                if let Some(c) = core.as_mut() {
                    if c.cfg.is_some()
                        && rec.payload.len() >= 14
                        && rec.payload[0] & !1 == 0
                    {
                        let key = rec.payload[0] & 1 == 1;
                        let pts = u64::from_be_bytes(rec.payload[1..9].try_into().unwrap());
                        let au_len = (rec.payload.len() - 9) as u64;
                        let closed = c.frame(pts, key, rec.payload_off + 9, au_len, true);
                        if let Some(s) = closed {
                            mp4::write_segment(dir, c, &s, &mut jfile, seq)?;
                            seq += 1;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    if let Some(c) = core.as_mut() {
        if let Some(s) = c.take_seg() {
            mp4::write_segment(dir, c, &s, &mut jfile, seq)?;
        }
    }
    drop(jfile);
    fs::remove_file(&jpath)?;
    mp4::fsync_dir(dir)?;
    eprintln!("recover done {}: journal removed", dir.display());
    Ok(())
}
