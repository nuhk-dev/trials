use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

pub enum SinkMsg {
    /// one whole message (type, body length, body) to write
    Bytes(Vec<u8>),
    /// close the connection and open a new one
    Reset,
}

/// Producer end: kept by the camera session.
pub struct Sink {
    tx: mpsc::UnboundedSender<SinkMsg>,
    pub pending: Arc<AtomicU64>,
    /// set by the writer after the connection (re)opened: the producer
    /// must send H, C again and start from a keyframe
    pub resync: Arc<AtomicBool>,
    pub delivered: Arc<AtomicBool>,
}

impl Sink {
    pub fn send(&self, b: Vec<u8>) {
        self.pending.fetch_add(b.len() as u64, Ordering::Relaxed);
        let _ = self.tx.send(SinkMsg::Bytes(b));
    }
    pub fn reset(&self) {
        let _ = self.tx.send(SinkMsg::Reset);
    }
}

/// Connect to the recorder and spawn the writer task for one camera session.
/// The connection is closed when the returned Sink is dropped (after the
/// queued frames are written, capped at 1 s).
///
/// Queue order is respected: every message queued before a `Reset` is
/// written to the current connection, then the connection is closed and a
/// new one opened for the messages queued after it. A `Reset`-driven
/// reconnect does NOT raise `resync` (the producer already reset its state
/// synchronously); a reconnect after a connect failure or write failure
/// does, so the producer sends H, C and starts from a keyframe (rule 3).
pub fn open(addr: (String, u16)) -> Sink {
    let (tx, mut rx) = mpsc::unbounded_channel::<SinkMsg>();
    let pending = Arc::new(AtomicU64::new(0));
    let resync = Arc::new(AtomicBool::new(true));
    let delivered = Arc::new(AtomicBool::new(false));
    let p = pending.clone();
    let r = resync.clone();
    tokio::spawn(async move {
        // true: the next successful connection is a fresh one (the producer
        // must send H, C and start from a keyframe on it)
        let mut fresh = true;
        loop {
            match TcpStream::connect((addr.0.as_str(), addr.1)).await {
                Ok(s) => {
                    let _ = s.set_nodelay(true);
                    let mut w = s;
                    if std::env::var("SINKDBG").is_ok() {
                        eprintln!("[writer] connected fresh={fresh}");
                    }
                    if fresh {
                        r.store(true, Ordering::Relaxed);
                    }
                    loop {
                        match rx.recv().await {
                            None => {
                                // session ended: flush the queue, close within 1 s
                                let d = std::time::Duration::from_millis(900);
                                let _ = tokio::time::timeout(d, flush(&mut w, &mut rx)).await;
                                let _ = w.shutdown().await;
                                return;
                            }
                            Some(SinkMsg::Reset) => {
                                let _ = w.shutdown().await;
                                fresh = false;
                                break;
                            }
                            Some(SinkMsg::Bytes(b)) => {
                                if w.write_all(&b).await.is_err() {
                                    if std::env::var("SINKDBG").is_ok() {
                                        eprintln!("[writer] write fail t={}", b[0] as char);
                                    }
                                    let _ = w.shutdown().await;
                                    fresh = true;
                                    break;
                                }
                                p.fetch_sub(b.len() as u64, Ordering::Relaxed);
                            }
                        }
                    }
                    // Reset (reconnect at once) or write failure (retry every second)
                }
                Err(_) => {
                    fresh = true;
                }
            }
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
    });
    Sink { tx, pending, resync, delivered }
}

async fn flush<W: AsyncWrite + Unpin>(w: &mut W, rx: &mut mpsc::UnboundedReceiver<SinkMsg>) {
    loop {
        match rx.try_recv() {
            Ok(SinkMsg::Bytes(b)) => {
                if w.write_all(&b).await.is_err() {
                    return;
                }
            }
            Ok(SinkMsg::Reset) => return,
            Err(_) => return,
        }
    }
}
