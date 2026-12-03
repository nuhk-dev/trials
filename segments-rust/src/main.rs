mod cam;
mod json;
mod mp4;
mod recover;
mod store;

use cam::Cam;
use std::collections::HashMap;
use std::io::{ErrorKind, Read};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

const MAX_BODY: usize = 4 << 20;
const READ_CHUNK: usize = 256 << 10;

struct Entry {
    id: u64,
    stop: Arc<AtomicBool>,
    stream: TcpStream,
}

fn registry() -> &'static Mutex<HashMap<String, Entry>> {
    static R: OnceLock<Mutex<HashMap<String, Entry>>> = OnceLock::new();
    R.get_or_init(|| Mutex::new(HashMap::new()))
}

fn main() {
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(8080);
    let root = PathBuf::from(std::env::var("VIDEO_DIR").unwrap_or_else(|_| "video".to_string()));
    let _ = std::fs::create_dir_all(&root);

    let listener = loop {
        match TcpListener::bind(("127.0.0.1", port)) {
            Ok(l) => break l,
            Err(_) => thread::sleep(Duration::from_millis(100)),
        }
    };

    {
        let r = root.clone();
        thread::spawn(move || recover::janitor(r));
    }

    for conn in listener.incoming() {
        match conn {
            Ok(s) => {
                let r = root.clone();
                let _ = thread::Builder::new().spawn(move || handle(s, r));
            }
            Err(_) => thread::sleep(Duration::from_millis(5)),
        }
    }
}

struct Conn {
    root: PathBuf,
    id: u64,
    stop: Arc<AtomicBool>,
    camera: Option<String>,
    cam: Option<Cam>,
}

impl Conn {
    fn message(&mut self, t: u8, body: &[u8], stream: &TcpStream, now: Instant) -> Result<(), ()> {
        match t {
            b'H' => self.hello(body, stream),
            b'C' => {
                let cam = self.cam.as_mut().ok_or(())?;
                if body.len() < 2 {
                    return Err(());
                }
                let l1 = u16::from_be_bytes([body[0], body[1]]) as usize;
                if l1 == 0 || body.len() < 2 + l1 + 2 {
                    return Err(());
                }
                let sps = &body[2..2 + l1];
                let l2 = u16::from_be_bytes([body[2 + l1], body[3 + l1]]) as usize;
                if l2 == 0 || body.len() != 4 + l1 + l2 {
                    return Err(());
                }
                let pps = &body[4 + l1..];
                cam.set_config(sps, pps, now);
                Ok(())
            }
            b'F' => {
                let cam = self.cam.as_mut().ok_or(())?;
                if !cam.has_config() || body.len() < 9 {
                    return Err(());
                }
                let flags = body[0];
                if flags & !1 != 0 {
                    return Err(());
                }
                let mut p = [0u8; 8];
                p.copy_from_slice(&body[1..9]);
                let pts = u64::from_be_bytes(p);
                let au = &body[9..];
                if !mp4::valid_au(au) {
                    return Err(());
                }
                cam.frame(pts, flags & 1 == 1, au.to_vec(), now);
                Ok(())
            }
            _ => Err(()),
        }
    }

    fn hello(&mut self, body: &[u8], stream: &TcpStream) -> Result<(), ()> {
        if self.cam.is_some() {
            return Err(());
        }
        let h = json::parse_hello(body).ok_or(())?;
        let clone = stream.try_clone().map_err(|_| ())?;
        let old = store::lock(registry()).insert(
            h.camera.clone(),
            Entry {
                id: self.id,
                stop: self.stop.clone(),
                stream: clone,
            },
        );
        if let Some(old) = old {
            old.stop.store(true, Ordering::SeqCst);
            let _ = old.stream.shutdown(Shutdown::Both);
        }
        self.cam = Some(Cam::new(&self.root, &h.camera, h.epoch, h.width, h.height));
        self.camera = Some(h.camera);
        Ok(())
    }
}

fn handle(mut stream: TcpStream, root: PathBuf) {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let stop = Arc::new(AtomicBool::new(false));
    let _ = stream.set_read_timeout(Some(Duration::from_millis(100)));
    let mut conn = Conn {
        root,
        id,
        stop: stop.clone(),
        camera: None,
        cam: None,
    };
    let mut buf: Vec<u8> = Vec::with_capacity(READ_CHUNK);
    let mut tmp = vec![0u8; READ_CHUNK];

    loop {
        let now = Instant::now();
        let mut pos = 0usize;
        let mut need_total = 0usize;
        let mut failed = false;
        loop {
            if stop.load(Ordering::SeqCst) {
                failed = true;
                break;
            }
            let avail = buf.len() - pos;
            if avail == 0 {
                break;
            }
            let t = buf[pos];
            if !matches!(t, b'H' | b'C' | b'F') {
                failed = true;
                break;
            }
            if avail < 5 {
                break;
            }
            let len = u32::from_be_bytes([buf[pos + 1], buf[pos + 2], buf[pos + 3], buf[pos + 4]]) as usize;
            if len > MAX_BODY {
                failed = true;
                break;
            }
            if avail < 5 + len {
                need_total = 5 + len;
                break;
            }
            let body = &buf[pos + 5..pos + 5 + len];
            if conn.message(t, body, &stream, now).is_err() {
                failed = true;
                break;
            }
            pos += 5 + len;
        }
        if failed {
            break;
        }
        if pos > 0 {
            buf.drain(..pos);
        }
        if let Some(c) = conn.cam.as_mut() {
            c.tick(Instant::now());
        }
        if buf.capacity() > (1 << 20) && buf.len() < READ_CHUNK && need_total < READ_CHUNK {
            buf.shrink_to(READ_CHUNK);
        }
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len() + n > buf.capacity() {
                    let target = (buf.len() + n).max(need_total);
                    buf.reserve_exact(target - buf.len());
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) => {}
            Err(_) => break,
        }
    }

    if let Some(c) = conn.cam.as_mut() {
        c.close();
    }
    if let Some(name) = conn.camera.take() {
        let mut reg = store::lock(registry());
        if reg.get(&name).map(|e| e.id) == Some(id) {
            reg.remove(&name);
        }
    }
    let _ = stream.shutdown(Shutdown::Both);
}
