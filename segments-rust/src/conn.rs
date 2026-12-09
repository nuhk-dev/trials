use std::collections::HashMap;
use std::io::{ErrorKind, Read};
use std::net::{Shutdown, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::protocol::{self, Cfg, Frame, Hello, MAX_BODY};
use crate::seg::Segment;

pub type Reg = Arc<Mutex<HashMap<String, (u64, Arc<TcpStream>)>>>;

static CONN_ID: AtomicU64 = AtomicU64::new(1);

const FSYNC_PERIOD: Duration = Duration::from_millis(500);
const READ_TIMEOUT: Duration = Duration::from_millis(500);
const PTS_GAP_MAX: u64 = 5 * 90_000; // more than 5 s ahead ends the segment
const SEG_END_KEY: u64 = 2 * 90_000; // keyframe at/after this age ends the segment
const SEG_END_ANY: u64 = 60 * 90_000; // any frame at/after this age ends it

pub fn handle(stream: TcpStream, reg: Reg, vdir: PathBuf) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(READ_TIMEOUT));
    let id = CONN_ID.fetch_add(1, Ordering::Relaxed);
    let mut c = Conn {
        stream,
        reg,
        vdir,
        id,
        hello: None,
        cfg: None,
        seg: None,
        pending: None,
        last_pts: None,
        dirty: false,
        last_fsync: Instant::now(),
        retry: Vec::new(),
    };
    c.run();
    // Connection ended (clean or error): what was recorded gets its name.
    c.close_segment();
    c.retry_finalizes();
    if let Some(key) = c.hello.as_ref().map(|h| h.camera.clone()) {
        if let Ok(mut m) = c.reg.lock() {
            let mine = m.get(&key).map(|e| e.0 == c.id).unwrap_or(false);
            if mine {
                m.remove(&key);
            }
        }
    }
}

struct Conn {
    stream: TcpStream,
    reg: Reg,
    vdir: PathBuf,
    id: u64,
    hello: Option<Hello>,
    cfg: Option<Cfg>,
    seg: Option<Segment>,
    pending: Option<Frame>,
    last_pts: Option<u64>,
    dirty: bool,
    last_fsync: Instant,
    retry: Vec<Segment>,
}

enum Act {
    None,
    Break,
    Continue(u32, bool), // duration of the pending frame; end the segment after writing it
}

impl Conn {
    fn run(&mut self) {
        loop {
            let mut b = [0u8; 1];
            if !self.read_fill(&mut b) {
                break;
            }
            let t = b[0];
            let mut lb = [0u8; 4];
            if !self.read_fill(&mut lb) {
                break;
            }
            let len = protocol::u32be(&lb) as usize;
            if len > MAX_BODY {
                break;
            }
            let mut body = vec![0u8; len];
            if !self.read_fill(&mut body) {
                break;
            }
            if !self.message(t, &body) {
                break;
            }
            self.tick();
        }
    }

    fn read_fill(&mut self, buf: &mut [u8]) -> bool {
        let mut p = 0usize;
        while p < buf.len() {
            match self.stream.read(&mut buf[p..]) {
                Ok(0) => return false,
                Ok(n) => p += n,
                Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                    self.tick();
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(_) => return false,
            }
        }
        true
    }

    /// Periodic durability + retries; called while idle and between frames.
    fn tick(&mut self) {
        self.retry_finalizes();
        if self.dirty && self.last_fsync.elapsed() >= FSYNC_PERIOD {
            if let Some(s) = self.seg.as_mut() {
                s.fsync();
            }
            self.dirty = false;
            self.last_fsync = Instant::now();
        }
    }

    fn retry_finalizes(&mut self) {
        if self.retry.is_empty() {
            return;
        }
        let mut still = Vec::new();
        for mut s in self.retry.drain(..) {
            if s.finalize().is_err() {
                still.push(s);
            }
        }
        self.retry = still;
    }

    fn message(&mut self, t: u8, body: &[u8]) -> bool {
        match t {
            b'H' => {
                if self.hello.is_some() {
                    return false;
                }
                let h = match protocol::parse_hello(body) {
                    Some(h) => h,
                    None => return false,
                };
                let key = h.camera.clone();
                if let (Ok(mut m), Ok(s)) = (self.reg.lock(), self.stream.try_clone()) {
                    let old = m.insert(key, (self.id, Arc::new(s)));
                    if let Some((_, old)) = old {
                        // a new connection for this camera ends the old one
                        let _ = old.shutdown(Shutdown::Both);
                    }
                }
                self.hello = Some(h);
                true
            }
            b'C' => {
                if self.hello.is_none() {
                    return false;
                }
                let c = match protocol::parse_cfg(body) {
                    Some(c) => c,
                    None => return false,
                };
                if let Some(cur) = &self.cfg {
                    if *cur == c {
                        return true; // same bytes: changes nothing
                    }
                }
                self.close_segment(); // a change of configuration ends the segment
                self.cfg = Some(c);
                true
            }
            b'F' => {
                if self.hello.is_none() || self.cfg.is_none() {
                    return false;
                }
                let f = match protocol::parse_frame(body) {
                    Some(f) => f,
                    None => return false,
                };
                self.process_frame(f);
                true
            }
            _ => false,
        }
    }

    fn process_frame(&mut self, f: Frame) {
        let act = if self.seg.is_some() {
            let first = self.seg.as_ref().unwrap().first;
            let cont = match self.last_pts {
                Some(lp) => f.pts > lp && f.pts - lp <= PTS_GAP_MAX,
                None => false,
            };
            if !cont {
                Act::Break
            } else {
                let dur = match &self.pending {
                    Some(p) => (f.pts - p.pts) as u32,
                    None => 3600,
                };
                let boundary =
                    (f.key && f.pts - first >= SEG_END_KEY) || f.pts - first >= SEG_END_ANY;
                Act::Continue(dur, boundary)
            }
        } else {
            Act::None
        };
        match act {
            Act::None => {}
            Act::Break => self.close_segment(),
            Act::Continue(dur, boundary) => {
                if let Some(p) = self.pending.take() {
                    if let Some(s) = self.seg.as_mut() {
                        s.write_fragment(p.pts - s.first, dur, p.key, &p.au);
                    }
                }
                if boundary {
                    self.finalize_segment();
                }
            }
        }
        self.last_pts = Some(f.pts);
        if self.seg.is_none() && f.key {
            if let (Some(h), Some(c)) = (&self.hello, &self.cfg) {
                match Segment::create(&self.vdir, h, c, f.pts) {
                    Ok(s) => self.seg = Some(s),
                    Err(_) => return, // disk problem: this frame is lost, retry at a later keyframe
                }
            }
        }
        if self.seg.is_some() {
            self.pending = Some(f);
        }
    }

    /// End the current segment: the pending frame has no next frame in the
    /// same timeline, so it takes the previous frame's duration (or 3600).
    fn close_segment(&mut self) {
        if self.seg.is_some() {
            let dur = self.seg.as_ref().unwrap().last_written_dur.unwrap_or(3600);
            if let Some(p) = self.pending.take() {
                if let Some(s) = self.seg.as_mut() {
                    s.write_fragment(p.pts - s.first, dur, p.key, &p.au);
                }
            }
            self.finalize_segment();
        } else {
            self.pending = None;
        }
    }

    fn finalize_segment(&mut self) {
        if let Some(mut s) = self.seg.take() {
            if s.finalize().is_err() {
                self.retry.push(s); // e.g. disk full: retry on ticks
            }
        }
        self.pending = None;
        self.dirty = false;
    }
}
