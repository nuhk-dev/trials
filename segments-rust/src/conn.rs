//! One camera connection: message parsing, segmenting, and durable writing.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, ErrorKind, Read};
use std::net::{Shutdown, TcpStream};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::mp4;

pub const MAX_BODY: usize = 4 * 1024 * 1024;
const KEY_SPLIT: u64 = 2 * 90_000;
const MAX_SPLIT: u64 = 60 * 90_000;
const MAX_JUMP: u64 = 5 * 90_000;
const SYNC_EVERY: Duration = Duration::from_millis(400);
const READ_TICK: Duration = Duration::from_millis(100);

pub struct Shared {
    pub video: PathBuf,
    pub cams: Mutex<HashMap<String, (u64, TcpStream)>>,
    pub counter: AtomicU64,
}

pub fn sync_dir(p: &Path) -> io::Result<()> {
    File::open(p)?.sync_all()
}

fn ensure_dir(root: &Path, dir: &Path) -> bool {
    if let Ok(m) = fs::metadata(dir) {
        if m.is_dir() {
            return true;
        }
    }
    if fs::create_dir_all(dir).is_err() {
        return false;
    }
    let _ = sync_dir(root);
    true
}

/// Give a finished temporary file its segment name. Retries in the
/// background if the rename cannot be done right now.
pub fn publish(tmp: PathBuf, fin: PathBuf, dir: PathBuf) {
    if try_publish(&tmp, &fin, &dir) {
        return;
    }
    let _ = thread::Builder::new()
        .stack_size(128 * 1024)
        .spawn(move || loop {
            thread::sleep(Duration::from_millis(200));
            if try_publish(&tmp, &fin, &dir) {
                return;
            }
        });
}

fn try_publish(tmp: &Path, fin: &Path, dir: &Path) -> bool {
    if fs::symlink_metadata(fin).is_ok() {
        // Never replace a named segment.
        let _ = fs::remove_file(tmp);
        return true;
    }
    match fs::rename(tmp, fin) {
        Ok(()) => {
            let _ = sync_dir(dir);
            true
        }
        Err(e) if e.kind() == ErrorKind::NotFound => true,
        Err(_) => false,
    }
}

struct Frame {
    pts: u64,
    key: bool,
    /// The whole `F` body; the access unit is `body[9..]`.
    body: Vec<u8>,
}

struct Hello {
    camera: String,
    epoch: u64,
    width: u16,
    height: u16,
}

struct Segment {
    file: File,
    dir: PathBuf,
    tmp: PathBuf,
    start: u64,
    first_pts: u64,
    seq: u32,
    end: u64,
    rel: u64,
    samples: u64,
    last_dur: Option<u32>,
    s_end: u64,
    s_rel: u64,
    s_samples: u64,
    dirty: bool,
    last_sync: Instant,
    /// Last frame received; waits for the next frame to know its duration.
    pending: Option<Frame>,
}

impl Segment {
    fn write(&mut self, f: &Frame, dur: u32) -> io::Result<()> {
        let data = &f.body[9..];
        let hdr = mp4::fragment_header(
            self.seq,
            f.pts - self.first_pts,
            dur,
            data.len() as u32,
            f.key,
        );
        let r = self
            .file
            .write_all_at(&hdr, self.end)
            .and_then(|_| self.file.write_all_at(data, self.end + hdr.len() as u64));
        if let Err(e) = r {
            let _ = self.file.set_len(self.end);
            return Err(e);
        }
        self.end += (hdr.len() + data.len()) as u64;
        self.seq += 1;
        self.rel += dur as u64;
        self.samples += 1;
        self.last_dur = Some(dur);
        self.dirty = true;
        Ok(())
    }

    fn sync(&mut self) -> io::Result<()> {
        self.file.sync_data()?;
        self.s_end = self.end;
        self.s_rel = self.rel;
        self.s_samples = self.samples;
        self.dirty = false;
        self.last_sync = Instant::now();
        Ok(())
    }

    /// End the segment with what arrived: the pending frame gets the
    /// duration of the frame before it (3600 if it is the only one).
    fn finish(mut self) {
        if let Some(p) = self.pending.take() {
            let d = self.last_dur.unwrap_or(3600);
            let _ = self.write(&p, d);
        }
        self.finalize();
    }

    /// Make the written fragments durable and give the file its name.
    fn finalize(mut self) {
        self.pending = None;
        if self.samples == 0 {
            drop(self.file);
            let _ = fs::remove_file(&self.tmp);
            return;
        }
        if self.file.sync_all().is_err() {
            if self.s_samples == 0 {
                drop(self.file);
                let _ = fs::remove_file(&self.tmp);
                return;
            }
            let _ = self.file.set_len(self.s_end);
            self.end = self.s_end;
            self.rel = self.s_rel;
            self.samples = self.s_samples;
            let _ = self.file.sync_all();
        }
        let fin = self
            .dir
            .join(format!("{:013}-{}.mp4", self.start, self.rel / 90));
        drop(self.file);
        publish(self.tmp, fin, self.dir);
    }
}

fn be16(b: &[u8], o: usize) -> usize {
    u16::from_be_bytes([b[o], b[o + 1]]) as usize
}

fn be32(b: &[u8], o: usize) -> usize {
    u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) as usize
}

fn parse_hello(b: &[u8]) -> Option<Hello> {
    let v: serde_json::Value = serde_json::from_slice(b).ok()?;
    let o = v.as_object()?;
    let camera = o.get("camera")?.as_str()?;
    if camera.is_empty()
        || camera.len() > 40
        || !camera
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
    {
        return None;
    }
    let epoch = o.get("epoch")?.as_u64()?;
    let width = o.get("width")?.as_u64()?;
    let height = o.get("height")?.as_u64()?;
    if !(16..=8192).contains(&width) || !(16..=8192).contains(&height) {
        return None;
    }
    Some(Hello {
        camera: camera.to_string(),
        epoch,
        width: width as u16,
        height: height as u16,
    })
}

fn parse_config(b: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    if b.len() < 2 {
        return None;
    }
    let a = be16(b, 0);
    if b.len() < 2 + a + 2 {
        return None;
    }
    let sps = b[2..2 + a].to_vec();
    let p = be16(b, 2 + a);
    if b.len() != 4 + a + p {
        return None;
    }
    let pps = b[4 + a..].to_vec();
    Some((sps, pps))
}

fn parse_frame(body: Vec<u8>) -> Option<Frame> {
    if body.len() < 9 + 5 {
        return None;
    }
    let flags = body[0];
    if flags & !1 != 0 {
        return None;
    }
    let mut pb = [0u8; 8];
    pb.copy_from_slice(&body[1..9]);
    let pts = u64::from_be_bytes(pb);
    let mut i = 9;
    while i < body.len() {
        if body.len() - i < 4 {
            return None;
        }
        let n = be32(&body, i);
        i += 4;
        if n == 0 || n > body.len() - i {
            return None;
        }
        i += n;
    }
    Some(Frame {
        pts,
        key: flags & 1 == 1,
        body,
    })
}

/// Incremental message reader that survives read timeouts.
struct MsgReader {
    hdr: [u8; 5],
    hgot: usize,
    body: Vec<u8>,
    bgot: usize,
}

impl MsgReader {
    fn new() -> MsgReader {
        MsgReader {
            hdr: [0; 5],
            hgot: 0,
            body: Vec::new(),
            bgot: 0,
        }
    }

    /// Ok(Some) a whole message, Ok(None) nothing yet (timeout),
    /// Err on end of stream, read error or a bad header.
    fn poll<R: Read>(&mut self, r: &mut R) -> Result<Option<(u8, Vec<u8>)>, ()> {
        loop {
            if self.hgot == 5 && self.bgot == self.body.len() {
                let body = std::mem::take(&mut self.body);
                self.hgot = 0;
                self.bgot = 0;
                return Ok(Some((self.hdr[0], body)));
            }
            let res = if self.hgot < 5 {
                r.read(&mut self.hdr[self.hgot..])
            } else {
                r.read(&mut self.body[self.bgot..])
            };
            match res {
                Ok(0) => return Err(()),
                Ok(n) => {
                    if self.hgot < 5 {
                        self.hgot += n;
                        if self.hgot == 5 {
                            let t = self.hdr[0];
                            if t != b'H' && t != b'C' && t != b'F' {
                                return Err(());
                            }
                            let len = be32(&self.hdr, 1);
                            if len > MAX_BODY {
                                return Err(());
                            }
                            self.body = vec![0u8; len];
                            self.bgot = 0;
                        }
                    } else {
                        self.bgot += n;
                    }
                }
                Err(e) => match e.kind() {
                    ErrorKind::WouldBlock | ErrorKind::TimedOut => return Ok(None),
                    ErrorKind::Interrupted => continue,
                    _ => return Err(()),
                },
            }
        }
    }
}

struct Conn {
    shared: Arc<Shared>,
    id: u64,
    ctrl: Option<TcpStream>,
    hello: Option<Hello>,
    dir: PathBuf,
    dir_ok: bool,
    config: Option<(Vec<u8>, Vec<u8>)>,
    last_pts: Option<u64>,
    seg: Option<Segment>,
}

impl Conn {
    fn on_message(&mut self, typ: u8, body: Vec<u8>) -> Result<(), ()> {
        match typ {
            b'H' => {
                if self.hello.is_some() {
                    return Err(());
                }
                let h = parse_hello(&body).ok_or(())?;
                self.dir = self.shared.video.join(&h.camera);
                if let Some(c) = self.ctrl.take() {
                    let mut m = self.shared.cams.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some((_, old)) = m.insert(h.camera.clone(), (self.id, c)) {
                        let _ = old.shutdown(Shutdown::Both);
                    }
                }
                self.dir_ok = ensure_dir(&self.shared.video, &self.dir);
                self.hello = Some(h);
                Ok(())
            }
            _ if self.hello.is_none() => Err(()),
            b'C' => {
                let cfg = parse_config(&body).ok_or(())?;
                if self.config.as_ref() != Some(&cfg) {
                    if let Some(seg) = self.seg.take() {
                        seg.finish();
                    }
                    self.config = Some(cfg);
                }
                Ok(())
            }
            b'F' => {
                if self.config.is_none() {
                    return Err(());
                }
                let f = parse_frame(body).ok_or(())?;
                self.on_frame(f);
                Ok(())
            }
            _ => Err(()),
        }
    }

    fn on_frame(&mut self, f: Frame) {
        let pts = f.pts;
        let brk = match self.last_pts {
            Some(l) => pts <= l || pts - l > MAX_JUMP,
            None => false,
        };
        self.last_pts = Some(pts);

        if let Some(mut seg) = self.seg.take() {
            if brk {
                seg.finish();
            } else {
                match seg.pending.take() {
                    None => {
                        // Not expected: a live segment always holds its last frame.
                        seg.finalize();
                    }
                    Some(prev) => {
                        let dur = (pts - prev.pts) as u32;
                        let since = pts - seg.first_pts;
                        match seg.write(&prev, dur) {
                            Err(_) => {
                                // Disk trouble: keep what was written, lose this frame.
                                seg.finalize();
                            }
                            Ok(()) => {
                                if (f.key && since >= KEY_SPLIT) || since >= MAX_SPLIT {
                                    seg.finalize();
                                } else {
                                    seg.pending = Some(f);
                                    self.seg = Some(seg);
                                    return;
                                }
                            }
                        }
                    }
                }
            }
        }

        if f.key {
            self.start_segment(f);
        }
    }

    fn start_segment(&mut self, f: Frame) {
        if !self.dir_ok {
            self.dir_ok = ensure_dir(&self.shared.video, &self.dir);
            if !self.dir_ok {
                return;
            }
        }
        let (header, start) = match (&self.hello, &self.config) {
            (Some(h), Some((sps, pps))) => (
                mp4::init_segment(h.width, h.height, sps, pps),
                h.epoch.saturating_add(f.pts / 90),
            ),
            _ => return,
        };
        let n = self.shared.counter.fetch_add(1, Ordering::Relaxed);
        let tmp = self.dir.join(format!(".{:013}.{}.part", start, n));
        match create_tmp(&tmp, &header, &self.dir) {
            Ok(file) => {
                let end = header.len() as u64;
                self.seg = Some(Segment {
                    file,
                    dir: self.dir.clone(),
                    tmp,
                    start,
                    first_pts: f.pts,
                    seq: 1,
                    end,
                    rel: 0,
                    samples: 0,
                    last_dur: None,
                    s_end: end,
                    s_rel: 0,
                    s_samples: 0,
                    dirty: false,
                    last_sync: Instant::now(),
                    pending: Some(f),
                });
            }
            Err(_) => {
                let _ = fs::remove_file(&tmp);
                self.dir_ok = false;
            }
        }
    }

    fn tick(&mut self) {
        let failed = match self.seg.as_mut() {
            Some(s) if s.dirty && s.last_sync.elapsed() >= SYNC_EVERY => s.sync().is_err(),
            _ => false,
        };
        if failed {
            if let Some(s) = self.seg.take() {
                s.finish();
            }
        }
    }

    fn close(&mut self) {
        if let Some(s) = self.seg.take() {
            s.finish();
        }
        if let Some(h) = &self.hello {
            let mut m = self.shared.cams.lock().unwrap_or_else(|e| e.into_inner());
            if m.get(&h.camera).map(|e| e.0) == Some(self.id) {
                m.remove(&h.camera);
            }
        }
    }
}

fn create_tmp(tmp: &Path, header: &[u8], dir: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(tmp)?;
    file.write_all_at(header, 0)?;
    file.sync_all()?;
    sync_dir(dir)?;
    Ok(file)
}

pub fn handle(stream: TcpStream, shared: Arc<Shared>, id: u64) {
    let _ = stream.set_read_timeout(Some(READ_TICK));
    let ctrl = stream.try_clone().ok();
    let mut rd = BufReader::with_capacity(64 * 1024, stream);
    let mut msgs = MsgReader::new();
    let mut c = Conn {
        shared,
        id,
        ctrl,
        hello: None,
        dir: PathBuf::new(),
        dir_ok: false,
        config: None,
        last_pts: None,
        seg: None,
    };
    loop {
        match msgs.poll(&mut rd) {
            Ok(Some((typ, body))) => {
                if c.on_message(typ, body).is_err() {
                    break;
                }
            }
            Ok(None) => {}
            Err(()) => break,
        }
        c.tick();
    }
    c.close();
    let _ = rd.get_ref().shutdown(Shutdown::Both);
}
