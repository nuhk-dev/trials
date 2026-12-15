mod camera;
mod core;
mod journal;
mod mp4;
mod protocol;

use camera::Live;
use protocol::Reader;
use std::sync::atomic::{AtomicBool, Ordering};
use std::collections::HashMap;
use std::io;
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

struct Conn {
    camera: String,
    flag: AtomicBool,
    live: Mutex<Option<Live>>,
}

impl Conn {
    fn new(camera: String) -> Arc<Conn> {
        Arc::new(Conn {
            camera,
            flag: AtomicBool::new(false),
            live: Mutex::new(None),
        })
    }
}

type Reg = Arc<Mutex<HashMap<String, Arc<Conn>>>>;

fn main() {
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(8080);
    let vdir = PathBuf::from(
        std::env::var("VIDEO_DIR")
            .or_else(|_| std::env::var("DATA_DIR"))
            .unwrap_or_else(|_| "video".to_string()),
    );
    let _ = std::fs::create_dir_all(&vdir);
    // Recovery: turn journals of the previous run into named segments.
    if let Ok(rd) = std::fs::read_dir(&vdir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                let r = std::panic::catch_unwind(|| camera::recover_camera(&p));
                match r {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) => eprintln!("recover {:?}: {err}", p),
                    Err(_) => eprintln!("recover {:?}: panic", p),
                }
            }
        }
    }
    let listener = match TcpListener::bind(("127.0.0.1", port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("bind {port}: {e}");
            std::process::exit(1);
        }
    };
    let reg: Reg = Arc::new(Mutex::new(HashMap::new()));
    for stream in listener.incoming() {
        let Ok(s) = stream else { continue };
        let vdir = vdir.clone();
        let reg = reg.clone();
        thread::spawn(move || handle(s, vdir, reg));
    }
}

fn handle(stream: std::net::TcpStream, vdir: PathBuf, reg: Reg) {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
    let _ = stream.set_nodelay(true);
    let mut rd = Reader::new(stream);
    let mut conn: Option<Arc<Conn>> = None;
    loop {
        let msg = match rd.read_msg() {
            Ok(Some(m)) => m,
            Ok(None) => break,
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                if conn.as_ref().map_or(false, |c| c.flag.load(Ordering::SeqCst)) {
                    break;
                }
                continue;
            }
            Err(_) => break,
        };
        if conn.is_none() {
            if msg.typ != b'H' {
                break; // hello must be the first message
            }
            let h = match protocol::parse_hello(&msg.body) {
                Some(h) => h,
                None => break,
            };
            let mut g = reg.lock().unwrap();
            let c = Conn::new(h.camera.clone());
            let old = g.insert(h.camera.clone(), c.clone());
            drop(g);
            if let Some(o) = old {
                o.flag.store(true, Ordering::SeqCst); // replace: end the old connection
                let mut olg = o.live.lock().unwrap();
                if let Some(mut old_live) = olg.take() {
                    old_live.finish(); // finish the predecessor's segment before starting
                }
                drop(olg);
            }
            let dir = vdir.join(&h.camera);
            let mut lg = c.live.lock().unwrap();
            let live = match Live::start(&dir, h.epoch, h.width, h.height) {
                Ok(l) => l,
                Err(_) => break,
            };
            *lg = Some(live);
            drop(lg);
            conn = Some(c);
            continue;
        }
        let c = conn.clone().unwrap();
        let mut lg = c.live.lock().unwrap();
        let l = match lg.as_mut() {
            Some(l) => l,
            None => break, // taken over by a new connection for this camera
        };
        match msg.typ {
            b'H' => break, // second hello
            b'C' => match protocol::parse_cfg(&msg.body) {
                Some(cfg) => {
                    let _ = l.on_config(cfg);
                }
                None => break,
            },
            b'F' => match protocol::parse_frame(&msg.body) {
                Some(f) => {
                    if !l.has_cfg() {
                        break; // frame before a configuration ends the connection
                    }
                    let _ = l.on_frame(f.key, f.pts, f.au);
                }
                None => break,
            },
            _ => break,
        }
        drop(lg);
    }
    rd.drain(); // clean close: no RST, so the client never sees EPIPE
    if let Some(c) = &conn {
        let mut lg = c.live.lock().unwrap();
        if let Some(mut l) = lg.take() {
            l.finish();
        }
        drop(lg);
        let mut g = reg.lock().unwrap();
        if g.get(&c.camera).map_or(false, |cc| Arc::ptr_eq(cc, c)) {
            g.remove(&c.camera);
        }
    }
}
