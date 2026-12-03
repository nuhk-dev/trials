//! One recorder connection per camera session, written by its own thread so a slow
//! or absent recorder never holds up the camera.

use crate::h264::{Config, OutFrame};
use std::collections::VecDeque;
use std::io::{ErrorKind, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

/// More than this waiting to be sent: drop frames until a keyframe that fits.
const LIMIT: usize = 8_000_000;
/// After the session ends, the connection is closed within this.
const CLOSE_GRACE: Duration = Duration::from_millis(900);
const RETRY: Duration = Duration::from_secs(1);

struct State {
    q: VecDeque<OutFrame>,
    /// Bytes queued plus the frame being written.
    bytes: usize,
    dropping: bool,
    deadline: Option<Instant>,
}

struct Shared {
    st: Mutex<State>,
    cv: Condvar,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.st.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn deadline_passed(&self) -> bool {
        match self.lock().deadline {
            Some(d) => Instant::now() >= d,
            None => false,
        }
    }
}

fn wire_size(f: &OutFrame) -> usize {
    14 + f.data.len()
}

pub struct SinkHandle {
    sh: Arc<Shared>,
}

impl SinkHandle {
    pub fn new(camera: String, addr: String, epoch: i64) -> SinkHandle {
        let sh = Arc::new(Shared {
            st: Mutex::new(State {
                q: VecDeque::new(),
                bytes: 0,
                dropping: false,
                deadline: None,
            }),
            cv: Condvar::new(),
        });
        let mut w = Writer {
            camera: camera.clone(),
            addr,
            epoch,
            sh: sh.clone(),
            conn: None,
            next_try: Instant::now(),
        };
        let spawned = thread::Builder::new()
            .name(format!("sink-{}", camera))
            .spawn(move || w.run());
        if let Err(e) = spawned {
            eprintln!("[{}] cannot start recorder thread: {}", camera, e);
        }
        SinkHandle { sh }
    }

    /// Queues a frame. Returns false if it was dropped because too much is waiting.
    pub fn push(&self, f: OutFrame) -> bool {
        let size = wire_size(&f);
        let mut st = self.sh.lock();
        if st.dropping {
            if !f.key || st.bytes + size > LIMIT {
                return false;
            }
            st.dropping = false;
        } else if st.bytes + size > LIMIT {
            st.dropping = true;
            return false;
        }
        st.bytes += size;
        st.q.push_back(f);
        drop(st);
        self.sh.cv.notify_one();
        true
    }
}

impl Drop for SinkHandle {
    fn drop(&mut self) {
        let mut st = self.sh.lock();
        if st.deadline.is_none() {
            st.deadline = Some(Instant::now() + CLOSE_GRACE);
        }
        drop(st);
        self.sh.cv.notify_all();
    }
}

struct Conn {
    s: TcpStream,
    width: u32,
    height: u32,
    started: bool,
    cfg: Option<Arc<Config>>,
}

struct Writer {
    camera: String,
    addr: String,
    epoch: i64,
    sh: Arc<Shared>,
    conn: Option<Conn>,
    next_try: Instant,
}

enum Step {
    Done,
    Wait,
}

fn connect(addr: &str) -> Option<TcpStream> {
    let addrs = addr.to_socket_addrs().ok()?;
    for a in addrs {
        if let Ok(s) = TcpStream::connect_timeout(&a, Duration::from_secs(1)) {
            let _ = s.set_nodelay(true);
            let _ = s.set_write_timeout(Some(Duration::from_millis(100)));
            return Some(s);
        }
    }
    None
}

/// Writes everything, unless the connection fails or the close deadline passes.
fn write_all(s: &mut TcpStream, buf: &[u8], sh: &Shared) -> bool {
    let mut off = 0;
    while off < buf.len() {
        match s.write(&buf[off..]) {
            Ok(0) => return false,
            Ok(n) => off += n,
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) =>
            {
                if sh.deadline_passed() {
                    return false;
                }
            }
            Err(_) => return false,
        }
    }
    true
}

fn put_msg(buf: &mut Vec<u8>, typ: u8, body: &[u8]) {
    buf.push(typ);
    buf.extend_from_slice(&(body.len() as u32).to_be_bytes());
    buf.extend_from_slice(body);
}

impl Writer {
    fn run(&mut self) {
        let mut pending: Option<OutFrame> = None;
        loop {
            if pending.is_none() {
                let mut st = self.sh.lock();
                loop {
                    if let Some(d) = st.deadline {
                        if st.q.is_empty() || Instant::now() >= d {
                            return;
                        }
                    }
                    if let Some(f) = st.q.pop_front() {
                        pending = Some(f);
                        break;
                    }
                    st = self
                        .sh
                        .cv
                        .wait_timeout(st, Duration::from_millis(200))
                        .unwrap_or_else(|e| e.into_inner())
                        .0;
                }
            }
            if self.sh.deadline_passed() {
                return;
            }
            let f = match pending.as_ref() {
                Some(f) => f,
                None => continue,
            };
            match self.try_send(f) {
                Step::Done => {
                    let size = wire_size(f);
                    pending = None;
                    let mut st = self.sh.lock();
                    st.bytes = st.bytes.saturating_sub(size);
                }
                Step::Wait => thread::sleep(Duration::from_millis(50)),
            }
        }
    }

    fn try_send(&mut self, f: &OutFrame) -> Step {
        let cfg = &f.cfg;
        let resized = matches!(&self.conn, Some(c) if c.width != cfg.width || c.height != cfg.height);
        if resized {
            // Frame size changed: a new connection, starting again with H.
            self.conn = None;
            self.next_try = Instant::now();
        }
        if self.conn.is_none() {
            if !f.key {
                // A connection starts with a keyframe.
                return Step::Done;
            }
            if Instant::now() < self.next_try {
                return Step::Wait;
            }
            match connect(&self.addr) {
                Some(s) => {
                    self.conn = Some(Conn {
                        s,
                        width: cfg.width,
                        height: cfg.height,
                        started: false,
                        cfg: None,
                    })
                }
                None => {
                    self.next_try = Instant::now() + RETRY;
                    return Step::Wait;
                }
            }
        }
        let conn = match self.conn.as_mut() {
            Some(c) => c,
            None => return Step::Wait,
        };
        let mut buf = Vec::with_capacity(f.data.len() + 256);
        if !conn.started {
            let h = serde_json::json!({
                "camera": self.camera,
                "epoch": self.epoch,
                "width": conn.width,
                "height": conn.height,
            })
            .to_string();
            put_msg(&mut buf, b'H', h.as_bytes());
        }
        let need_cfg = match &conn.cfg {
            None => true,
            Some(c) => c.sps != cfg.sps || c.pps != cfg.pps,
        };
        if need_cfg {
            let mut body = Vec::with_capacity(cfg.sps.len() + cfg.pps.len() + 4);
            body.extend_from_slice(&(cfg.sps.len() as u16).to_be_bytes());
            body.extend_from_slice(&cfg.sps);
            body.extend_from_slice(&(cfg.pps.len() as u16).to_be_bytes());
            body.extend_from_slice(&cfg.pps);
            put_msg(&mut buf, b'C', &body);
        }
        buf.push(b'F');
        buf.extend_from_slice(&((1 + 8 + f.data.len()) as u32).to_be_bytes());
        buf.push(if f.key { 1 } else { 0 });
        buf.extend_from_slice(&f.pts.to_be_bytes());
        buf.extend_from_slice(&f.data);

        if write_all(&mut conn.s, &buf, &self.sh) {
            conn.started = true;
            if need_cfg {
                conn.cfg = Some(cfg.clone());
            }
        } else {
            // This frame is lost; the next connection starts with H, C and a keyframe.
            self.conn = None;
            self.next_try = Instant::now() + RETRY;
        }
        Step::Done
    }
}
