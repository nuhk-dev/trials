//! One recorder connection per camera session, fed through a bounded queue
//! by a writer thread so the camera is never held up by the recorder.

use std::collections::VecDeque;
use std::io::{ErrorKind, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::h264::Config;

/// Most bytes waiting to be sent before frames are dropped.
const LIMIT: usize = 8 * 1024 * 1024;
/// After the session ends, give up on frames that make no progress for this long.
const GIVE_UP: Duration = Duration::from_secs(3);

pub struct Frame {
    pub key: bool,
    pub pts: u64,
    pub nals: Vec<Vec<u8>>,
    pub config: Arc<Config>,
    /// Size of the F message on the wire.
    pub size: usize,
}

struct State {
    queue: VecDeque<Frame>,
    bytes: usize,
    dropping: bool,
    closed_at: Option<Instant>,
}

struct Shared {
    state: Mutex<State>,
    cv: Condvar,
}

fn lock(s: &Shared) -> MutexGuard<'_, State> {
    match s.state.lock() {
        Ok(g) => g,
        Err(e) => e.into_inner(),
    }
}

pub struct Sink {
    shared: Arc<Shared>,
}

impl Sink {
    pub fn start(camera: String, addr: String, epoch: i64) -> Sink {
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                queue: VecDeque::new(),
                bytes: 0,
                dropping: false,
                closed_at: None,
            }),
            cv: Condvar::new(),
        });
        let s2 = shared.clone();
        let name = format!("sink-{}", camera);
        let res = std::thread::Builder::new().name(name).spawn(move || {
            let mut w = Writer {
                shared: s2,
                camera,
                addr,
                epoch,
                conn: None,
                next_try: Instant::now(),
                progress: Instant::now(),
                failed_once: false,
            };
            w.run();
        });
        if let Err(e) = res {
            eprintln!("cannot start recorder thread: {}", e);
        }
        Sink { shared }
    }

    pub fn push(&self, f: Frame) {
        let mut st = lock(&self.shared);
        if st.closed_at.is_some() {
            return;
        }
        if st.dropping {
            if !(f.key && st.bytes + f.size <= LIMIT) {
                return;
            }
            st.dropping = false;
        } else if st.bytes + f.size > LIMIT {
            st.dropping = true;
            return;
        }
        st.bytes += f.size;
        st.queue.push_back(f);
        drop(st);
        self.shared.cv.notify_all();
    }

    pub fn close(&self) {
        let mut st = lock(&self.shared);
        if st.closed_at.is_none() {
            st.closed_at = Some(Instant::now());
        }
        drop(st);
        self.shared.cv.notify_all();
    }
}

impl Drop for Sink {
    fn drop(&mut self) {
        self.close();
    }
}

struct Conn {
    stream: TcpStream,
    width: u32,
    height: u32,
    config: Arc<Config>,
}

struct Writer {
    shared: Arc<Shared>,
    camera: String,
    addr: String,
    epoch: i64,
    conn: Option<Conn>,
    next_try: Instant,
    progress: Instant,
    failed_once: bool,
}

fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(5 + body.len());
    v.push(kind);
    v.extend_from_slice(&(body.len() as u32).to_be_bytes());
    v.extend_from_slice(body);
    v
}

fn h_msg(camera: &str, epoch: i64, width: u32, height: u32) -> Vec<u8> {
    let body = serde_json::json!({
        "camera": camera,
        "epoch": epoch,
        "width": width,
        "height": height
    })
    .to_string();
    message(b'H', body.as_bytes())
}

fn c_msg(cfg: &Config) -> Vec<u8> {
    let mut body = Vec::with_capacity(4 + cfg.sps.len() + cfg.pps.len());
    body.extend_from_slice(&(cfg.sps.len() as u16).to_be_bytes());
    body.extend_from_slice(&cfg.sps);
    body.extend_from_slice(&(cfg.pps.len() as u16).to_be_bytes());
    body.extend_from_slice(&cfg.pps);
    message(b'C', &body)
}

fn f_msg(f: &Frame) -> Vec<u8> {
    let body_len: usize = 9 + f.nals.iter().map(|n| 4 + n.len()).sum::<usize>();
    let mut v = Vec::with_capacity(5 + body_len);
    v.push(b'F');
    v.extend_from_slice(&(body_len as u32).to_be_bytes());
    v.push(if f.key { 1 } else { 0 });
    v.extend_from_slice(&f.pts.to_be_bytes());
    for n in &f.nals {
        v.extend_from_slice(&(n.len() as u32).to_be_bytes());
        v.extend_from_slice(n);
    }
    v
}

impl Writer {
    fn run(&mut self) {
        loop {
            let next = {
                let mut st = lock(&self.shared);
                loop {
                    if let Some(f) = st.queue.pop_front() {
                        break Some(f);
                    }
                    if st.closed_at.is_some() {
                        break None;
                    }
                    st = match self.shared.cv.wait_timeout(st, Duration::from_millis(500)) {
                        Ok((g, _)) => g,
                        Err(e) => e.into_inner().0,
                    };
                }
            };
            let f = match next {
                Some(f) => f,
                None => break,
            };
            self.deliver(&f);
            let size = f.size;
            drop(f);
            {
                let mut st = lock(&self.shared);
                st.bytes = st.bytes.saturating_sub(size);
            }
            if self.give_up() {
                eprintln!("[{}] recorder: giving up on unsent frames", self.camera);
                break;
            }
        }
        self.close_conn();
    }

    /// True once the session is over and nothing has been sent for a while.
    fn give_up(&self) -> bool {
        let closed = lock(&self.shared).closed_at;
        match closed {
            Some(t) => {
                let since = if self.progress > t { self.progress } else { t };
                since.elapsed() > GIVE_UP
            }
            None => false,
        }
    }

    fn close_conn(&mut self) {
        if let Some(c) = self.conn.take() {
            let _ = c.stream.shutdown(Shutdown::Both);
        }
    }

    fn fail(&mut self) {
        self.close_conn();
        self.next_try = Instant::now() + Duration::from_secs(1);
    }

    fn deliver(&mut self, f: &Frame) {
        let size_changed = match &self.conn {
            Some(c) => c.width != f.config.width || c.height != f.config.height,
            None => false,
        };
        if size_changed {
            // A new frame size starts a new connection, beginning with H.
            self.close_conn();
        }
        if self.conn.is_none() {
            if !f.key {
                return;
            }
            if !self.open(f) {
                return;
            }
        } else {
            let same = match &self.conn {
                Some(c) => c.config.sps == f.config.sps && c.config.pps == f.config.pps,
                None => true,
            };
            if !same {
                let msg = c_msg(&f.config);
                if !self.send(&msg) {
                    return;
                }
                if let Some(c) = self.conn.as_mut() {
                    c.config = f.config.clone();
                }
            }
        }
        let msg = f_msg(f);
        self.send(&msg);
    }

    /// Open a connection and send H and C for this keyframe's configuration.
    fn open(&mut self, f: &Frame) -> bool {
        loop {
            if self.give_up() {
                return false;
            }
            let now = Instant::now();
            if now < self.next_try {
                let wait = (self.next_try - now).min(Duration::from_millis(100));
                std::thread::sleep(wait);
                continue;
            }
            match crate::connect_any(self.addr.as_str(), Duration::from_secs(1)) {
                Ok(stream) => {
                    let _ = stream.set_nodelay(true);
                    let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
                    if self.failed_once {
                        eprintln!("[{}] recorder connected", self.camera);
                        self.failed_once = false;
                    }
                    self.conn = Some(Conn {
                        stream,
                        width: f.config.width,
                        height: f.config.height,
                        config: f.config.clone(),
                    });
                    let mut msg = h_msg(&self.camera, self.epoch, f.config.width, f.config.height);
                    msg.extend_from_slice(&c_msg(&f.config));
                    if self.send(&msg) {
                        return true;
                    }
                }
                Err(e) => {
                    if !self.failed_once {
                        eprintln!("[{}] recorder: {}", self.camera, e);
                        self.failed_once = true;
                    }
                    self.next_try = Instant::now() + Duration::from_secs(1);
                }
            }
        }
    }

    /// Write all of `data`, waiting out a slow recorder. On failure the
    /// connection is closed and false is returned.
    fn send(&mut self, data: &[u8]) -> bool {
        let mut off = 0;
        while off < data.len() {
            let r = match self.conn.as_mut() {
                Some(c) => c.stream.write(&data[off..]),
                None => return false,
            };
            match r {
                Ok(0) => {
                    self.failed_once = true;
                    self.fail();
                    return false;
                }
                Ok(n) => {
                    off += n;
                    self.progress = Instant::now();
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                    ) =>
                {
                    if self.give_up() {
                        self.fail();
                        return false;
                    }
                }
                Err(e) => {
                    eprintln!("[{}] recorder write: {}", self.camera, e);
                    self.failed_once = true;
                    self.fail();
                    return false;
                }
            }
        }
        true
    }
}
