//! One recorder connection per camera session, fed through a byte-bounded queue so the
//! camera is always read at its own pace.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::{watch, Notify};
use tokio::time::{sleep_until, timeout, Duration, Instant};

const LIMIT: usize = 8 * 1024 * 1024;

#[derive(Debug)]
pub struct Config {
    pub sps: Vec<u8>,
    pub pps: Vec<u8>,
    pub width: u32,
    pub height: u32,
}

pub struct Item {
    pub key: bool,
    pub epoch: i64,
    pub cfg: Arc<Config>,
    /// The complete `F` message (type, length, body).
    pub msg: Vec<u8>,
}

struct State {
    items: VecDeque<Item>,
    bytes: usize,
    dropping: bool,
    closed: bool,
}

struct Shared {
    st: Mutex<State>,
    notify: Notify,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.st.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn release(&self, size: usize) {
        let mut st = self.lock();
        st.bytes = st.bytes.saturating_sub(size);
    }
}

pub struct SinkHandle {
    sh: Arc<Shared>,
    close_tx: watch::Sender<Option<Instant>>,
}

impl SinkHandle {
    pub fn new(camera: String, addr: String) -> SinkHandle {
        let sh = Arc::new(Shared {
            st: Mutex::new(State {
                items: VecDeque::new(),
                bytes: 0,
                dropping: false,
                closed: false,
            }),
            notify: Notify::new(),
        });
        let (tx, rx) = watch::channel(None);
        tokio::spawn(writer_task(sh.clone(), rx, camera, addr));
        SinkHandle { sh, close_tx: tx }
    }

    /// Queues a frame. Returns false when it was dropped because too much is waiting.
    pub fn push(&self, item: Item) -> bool {
        let size = item.msg.len();
        {
            let mut st = self.sh.lock();
            if st.dropping {
                if !item.key || st.bytes + size > LIMIT {
                    return false;
                }
                st.dropping = false;
            } else if st.bytes + size > LIMIT {
                st.dropping = true;
                return false;
            }
            st.bytes += size;
            st.items.push_back(item);
        }
        self.sh.notify.notify_one();
        true
    }
}

impl Drop for SinkHandle {
    fn drop(&mut self) {
        {
            let mut st = self.sh.lock();
            st.closed = true;
        }
        self.sh.notify.notify_one();
        let _ = self
            .close_tx
            .send(Some(Instant::now() + Duration::from_secs(1)));
    }
}

async fn deadline_reached(rx: &mut watch::Receiver<Option<Instant>>) {
    loop {
        let d = *rx.borrow_and_update();
        if let Some(d) = d {
            sleep_until(d).await;
            return;
        }
        if rx.changed().await.is_err() {
            let d = *rx.borrow();
            if let Some(d) = d {
                sleep_until(d).await;
            }
            return;
        }
    }
}

async fn writer_task(
    sh: Arc<Shared>,
    mut rx: watch::Receiver<Option<Instant>>,
    camera: String,
    addr: String,
) {
    tokio::select! {
        _ = writer_body(&sh, &camera, &addr) => {}
        _ = deadline_reached(&mut rx) => {}
    }
    let mut st = sh.lock();
    st.items.clear();
    st.bytes = 0;
}

async fn next_item(sh: &Shared) -> Option<Item> {
    loop {
        {
            let mut st = sh.lock();
            if let Some(it) = st.items.pop_front() {
                return Some(it);
            }
            if st.closed {
                return None;
            }
        }
        sh.notify.notified().await;
    }
}

fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(5 + body.len());
    m.push(kind);
    m.extend_from_slice(&(body.len() as u32).to_be_bytes());
    m.extend_from_slice(body);
    m
}

fn header_msg(camera: &str, epoch: i64, width: u32, height: u32) -> Vec<u8> {
    let body = serde_json::json!({
        "camera": camera,
        "epoch": epoch,
        "width": width,
        "height": height,
    })
    .to_string();
    message(b'H', body.as_bytes())
}

fn config_msg(cfg: &Config) -> Vec<u8> {
    let mut body = Vec::with_capacity(4 + cfg.sps.len() + cfg.pps.len());
    body.extend_from_slice(&(cfg.sps.len() as u16).to_be_bytes());
    body.extend_from_slice(&cfg.sps);
    body.extend_from_slice(&(cfg.pps.len() as u16).to_be_bytes());
    body.extend_from_slice(&cfg.pps);
    message(b'C', &body)
}

async fn writer_body(sh: &Shared, camera: &str, addr: &str) {
    let mut conn: Option<TcpStream> = None;
    let mut conn_dims: (u32, u32) = (0, 0);
    let mut last_cfg: Option<Arc<Config>> = None;
    let mut next_try = Instant::now();
    while let Some(item) = next_item(sh).await {
        let size = item.msg.len();
        let dims = (item.cfg.width, item.cfg.height);
        loop {
            // Rule 2: a new frame size needs a new connection starting with H.
            if conn.is_some() && conn_dims != dims {
                conn = None;
            }
            if conn.is_none() {
                // A new connection must start with a keyframe.
                if !item.key {
                    break;
                }
                sleep_until(next_try).await;
                next_try = Instant::now() + Duration::from_secs(1);
                let mut s = match timeout(Duration::from_secs(3), TcpStream::connect(addr)).await {
                    Ok(Ok(s)) => s,
                    _ => continue,
                };
                let _ = s.set_nodelay(true);
                let h = header_msg(camera, item.epoch, dims.0, dims.1);
                if s.write_all(&h).await.is_err() {
                    continue;
                }
                conn = Some(s);
                conn_dims = dims;
                last_cfg = None;
            }
            let s = match conn.as_mut() {
                Some(s) => s,
                None => continue,
            };
            let need_c = match &last_cfg {
                Some(c) => c.sps != item.cfg.sps || c.pps != item.cfg.pps,
                None => true,
            };
            let mut ok = true;
            if need_c {
                let c = config_msg(&item.cfg);
                if s.write_all(&c).await.is_err() {
                    ok = false;
                }
            }
            if ok && s.write_all(&item.msg).await.is_err() {
                ok = false;
            }
            if ok {
                if need_c {
                    last_cfg = Some(item.cfg.clone());
                }
                break;
            }
            conn = None;
            next_try = Instant::now() + Duration::from_secs(1);
        }
        sh.release(size);
    }
    if let Some(mut s) = conn.take() {
        let _ = s.shutdown().await;
    }
}
