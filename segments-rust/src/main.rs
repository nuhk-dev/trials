mod conn;
mod json;
mod mp4;
mod recover;
mod segment;
mod syncer;

use std::collections::HashMap;
use std::env;
use std::fs;
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use segment::sync_dir;
use syncer::Syncer;

pub struct Ctx {
    pub video_dir: PathBuf,
    pub syncer: Arc<Syncer>,
    conns: Mutex<HashMap<String, (u64, TcpStream)>>,
}

impl Ctx {
    /// Makes this connection the camera's only one; an older one is ended.
    pub fn register(&self, camera: &str, id: u64, stream: &TcpStream) {
        let clone = stream.try_clone().ok();
        let old = {
            let mut g = self.conns.lock().unwrap_or_else(|e| e.into_inner());
            match clone {
                Some(c) => g.insert(camera.to_string(), (id, c)),
                None => g.remove(camera),
            }
        };
        if let Some((old_id, s)) = old {
            if old_id != id {
                let _ = s.shutdown(Shutdown::Both);
            }
        }
    }

    pub fn unregister(&self, camera: &str, id: u64) {
        let mut g = self.conns.lock().unwrap_or_else(|e| e.into_inner());
        if g.get(camera).map(|e| e.0) == Some(id) {
            g.remove(camera);
        }
    }

    pub fn camera_dir(&self, camera: &str) -> PathBuf {
        let dir = self.video_dir.join(camera);
        if !dir.is_dir() && fs::create_dir_all(&dir).is_ok() {
            sync_dir(&self.video_dir);
        }
        dir
    }
}

fn main() {
    let port: u16 = env::var("PORT")
        .ok()
        .and_then(|p| p.trim().parse().ok())
        .unwrap_or(8080);
    let video_dir = PathBuf::from(env::var("VIDEO_DIR").unwrap_or_else(|_| "video".to_string()));
    let _ = fs::create_dir_all(&video_dir);

    // Files left by a previous run, listed before any new one can be created.
    let pending = recover::list_pending(&video_dir);

    let syncer = Syncer::new();
    {
        let s = syncer.clone();
        thread::spawn(move || s.run());
    }

    let listener = loop {
        match TcpListener::bind(("127.0.0.1", port)) {
            Ok(l) => break l,
            Err(e) => {
                eprintln!("bind 127.0.0.1:{}: {}", port, e);
                thread::sleep(Duration::from_millis(200));
            }
        }
    };

    let ctx = Arc::new(Ctx {
        video_dir: video_dir.clone(),
        syncer: syncer.clone(),
        conns: Mutex::new(HashMap::new()),
    });

    {
        let s = syncer.clone();
        thread::spawn(move || recover::recover_all(pending, &s));
    }

    let mut next_id: u64 = 0;
    for conn in listener.incoming() {
        match conn {
            Ok(stream) => {
                next_id += 1;
                let id = next_id;
                let c = ctx.clone();
                let _ = thread::Builder::new()
                    .stack_size(1024 * 1024)
                    .spawn(move || conn::handle(stream, c, id));
            }
            Err(_) => thread::sleep(Duration::from_millis(5)),
        }
    }
}
