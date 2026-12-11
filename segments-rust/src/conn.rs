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

const FSYNC_PERIOD: Duration = Duration::from_millis(300);
const READ_TIMEOUT: Duration = Duration::from_millis(300);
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
        held: None,
        hold_cfg: false,
        last_pts: None,
        dirty: false,
        last_fsync: Instant::now(),
        retry: Vec::new(),
    };
    c.run();
    // Connection ended (clean or error): what was recorded gets its name.
    c.finish_close();
    if let Some(key) = c.hello.as_ref().map(|h| h.camera.clone()) {
        if let Ok(mut m) = c.reg.lock() {
            let mine = m.get(&key).map(|e| e.0 == c.id).unwrap_or(false);
            if mine {
                m.remove(&key);
            }
        }
    }
}

/// The last received frame, not yet written (its duration is known once its
/// successor has arrived).
struct Pend {
    key: bool,
    pts: u64,
    au: Vec<u8>,
    dur: Option<u32>,
}

impl Pend {
    fn new(f: &Frame) -> Pend {
        Pend {
            key: f.key,
            pts: f.pts,
            au: f.au.clone(),
            dur: None,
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
    pending: Option<Pend>,
    /// A segment-ending keyframe that arrived while its predecessor could not
    /// be written (disk full): the segment stays open, frames are dropped, and
    /// it is applied as soon as the pending write succeeds.
    held: Option<Pend>,
    /// Same, for a configuration change: after the pending frame lands, the
    /// segment is named and the new configuration takes over.
    hold_cfg: bool,
    last_pts: Option<u64>,
    dirty: bool,
    last_fsync: Instant,
    retry: Vec<Segment>,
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
        self.retry_pending();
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

    /// While a boundary is held the pending frame's duration is already known
    /// (it is the gap to the held frame), so its failed write can be retried
    /// on ticks until space returns; the segment then ends and the held
    /// keyframe starts the next one. An ordinary failed pending write is not
    /// retried here: its duration would be guessed, and losing it is allowed.
    fn retry_pending(&mut self) {
        if (self.held.is_none() && !self.hold_cfg) || self.seg.is_none() {
            return;
        }
        let dur = self
            .pending
            .as_ref()
            .and_then(|p| p.dur)
            .unwrap_or_else(|| self.fallback_dur());
        if self.try_flush_pending(dur) {
            let h = self.held.take();
            let cfg_hold = std::mem::replace(&mut self.hold_cfg, false);
            self.finalize_segment(None); // pending landed: end the segment now
            if let Some(h) = h {
                self.last_pts = Some(h.pts);
                self.start_segment_or_drop(Pend { key: h.key, pts: h.pts, au: h.au, dur: None });
            } else if cfg_hold {
                // configuration change already applied: the next keyframe (a
                // later arriving frame) starts the new segment
            }
        }
    }

    /// Duration for a pending frame that has no next frame in the same
    /// timeline: the previous frame's duration, or 3600 if it is the only one.
    fn fallback_dur(&self) -> u32 {
        self.seg
            .as_ref()
            .map(|s| if s.samples > 0 { s.last_written_dur } else { 3600 })
            .unwrap_or(3600)
    }

    /// Attempt to write the pending frame with the given duration.
    /// Returns true when it landed (pending cleared) or there was none.
    fn try_flush_pending(&mut self, dur: u32) -> bool {
        let seg = match self.seg.as_mut() {
            Some(s) => s,
            None => {
                self.pending = None;
                return true;
            }
        };
        let p = match self.pending.as_ref() {
            Some(p) => p,
            None => return true,
        };
        let d = p.dur.unwrap_or(dur);
        let ok = seg.write_fragment(p.pts - seg.first, d, p.key, &p.au);
        if ok {
            self.pending = None;
        }
        ok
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
                self.cfg = Some(c);
                self.close_segment(None); // a change of configuration ends the segment
                if self.seg.is_some() {
                    // pending frame still un-writable: name the segment as
                    // soon as that write lands; gate frames meanwhile
                    let fb = self.fallback_dur();
                    if let Some(p) = self.pending.as_mut() {
                        if p.dur.is_none() {
                            p.dur = Some(fb);
                        }
                    }
                    self.hold_cfg = true;
                }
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
        // While a segment boundary (held keyframe or pending configuration
        // change) waits for an un-writable frame to land (disk full),
        // incoming frames are lost; the boundary is applied on the next tick.
        if self.held.is_some() || (self.hold_cfg && self.seg.is_some()) {
            self.last_pts = Some(f.pts);
            return;
        }
        let ending; // boundary flag
        if self.seg.is_some() {
            let first = self.seg.as_ref().unwrap().first;
            let cont = match self.last_pts {
                Some(lp) => f.pts > lp && f.pts - lp <= PTS_GAP_MAX,
                None => false,
            };
            if !cont {
                self.close_segment(None);
                if self.seg.is_some() {
                    // pending un-writable: the PTS jump becomes a held
                    // boundary; this frame starts the next segment later
                    let fb = self.fallback_dur();
                    if let Some(p) = self.pending.as_mut() {
                        if p.dur.is_none() {
                            p.dur = Some(fb);
                        }
                    }
                    self.held = Some(Pend::new(&f));
                    self.last_pts = Some(f.pts);
                    return;
                }
                self.last_pts = Some(f.pts);
                self.start_segment_or_drop(Pend::new(&f));
                return;
            }
            let dur = match &self.pending {
                Some(p) => (f.pts - p.pts) as u32,
                None => 3600,
            };
            let boundary = (f.key && f.pts - first >= SEG_END_KEY) || f.pts - first >= SEG_END_ANY;
            if !self.try_flush_pending(dur) && boundary {
                // could not save the last frame but must end the segment here:
                // keep the unsaved frame (its duration is this frame's gap),
                // hold the boundary frame, drop the rest until space returns
                if let Some(p) = self.pending.as_mut() {
                    p.dur = Some(dur);
                }
                self.held = Some(Pend::new(&f));
                self.last_pts = Some(f.pts);
                return;
            }
            ending = boundary;
        } else {
            ending = false;
        }
        if ending {
            self.finalize_segment(None);
            self.last_pts = Some(f.pts);
            self.start_segment_or_drop(Pend::new(&f));
            return;
        }
        self.last_pts = Some(f.pts);
        if self.seg.is_none() {
            if f.key {
                self.start_segment_or_drop(Pend::new(&f));
            }
            return;
        }
        self.pending = Some(Pend::new(&f));
    }

    /// Start a segment with this frame (it must be a keyframe); on a disk
    /// problem the frame is lost and a later keyframe retries.
    fn start_segment_or_drop(&mut self, p: Pend) {
        self.pending = None;
        self.held = None;
        self.hold_cfg = false;
        if !p.key {
            return;
        }
        let pts = p.pts;
        if let (Some(h), Some(c)) = (&self.hello, &self.cfg) {
            match Segment::create(&self.vdir, h, c, pts) {
                Ok(s) => {
                    self.seg = Some(s);
                    self.pending = Some(p);
                }
                Err(_) => {} // lost; next keyframe retries
            }
        }
    }

    /// End the current segment: the pending frame has no next frame in the
    /// same timeline, so it takes the previous frame's duration (or 3600).
    /// With no deadline, a failed pending write or finalize is retried on
    /// ticks; with a deadline (connection ending) it is retried in-place
    /// until the deadline, then dropped (the dot file is fixed on restart).
    fn close_segment(&mut self, deadline: Option<Instant>) {
        loop {
            if self.seg.is_some() {
                loop {
                    let dur = self.fallback_dur();
                    if self.try_flush_pending(dur) {
                        break;
                    }
                    match deadline {
                        Some(d) if Instant::now() < d => std::thread::sleep(Duration::from_millis(100)),
                        Some(_) => {
                            self.pending = None; // lost; name what was saved
                            break;
                        }
                        None => return, // retried by retry_pending; finalize waits
                    }
                }
                if !self.finalize_segment(deadline) {
                    return; // still in retry list; dot file is fixed on restart
                }
            } else {
                self.pending = None;
                self.held = None;
                return;
            }
            match self.held.take() {
                Some(h) => {
                    self.hold_cfg = false;
                    self.start_segment_or_drop(Pend { key: h.key, pts: h.pts, au: h.au, dur: None });
                    if self.seg.is_none() {
                        return;
                    }
                }
                None => {
                    self.hold_cfg = false;
                    return;
                }
            }
        }
    }

    /// Connection ended: flush and name everything that can be saved, then
    /// retry naming briefly (the brief wants a name within 1 s of ending).
    fn finish_close(&mut self) {
        let deadline = Instant::now() + Duration::from_millis(900);
        self.close_segment(Some(deadline));
        while Instant::now() < deadline {
            if self.retry.is_empty() {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
            self.retry_finalizes();
        }
    }

    /// Name the current segment. With a deadline, retry the naming in place
    /// until it lands or the deadline passes. Returns false while the
    /// segment is still un-named (kept in the retry list).
    fn finalize_segment(&mut self, deadline: Option<Instant>) -> bool {
        if let Some(mut s) = self.seg.take() {
            loop {
                match s.finalize() {
                    Ok(()) => break,
                    Err(_) => match deadline {
                        Some(d) if Instant::now() < d => {
                            std::thread::sleep(Duration::from_millis(100));
                        }
                        _ => {
                            self.retry.push(s); // e.g. disk full: retry on ticks
                            self.pending = None;
                            self.held = None;
                            self.dirty = false;
                            return false;
                        }
                    },
                }
            }
        }
        self.pending = None;
        self.held = None;
        self.dirty = false;
        true
    }
}
