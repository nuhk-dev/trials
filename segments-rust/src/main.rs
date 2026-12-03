mod conn;
mod mp4;
mod recover;

use std::collections::HashMap;
use std::env;
use std::fs;
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

fn main() {
    let port: u16 = env::var("PORT")
        .ok()
        .and_then(|p| p.trim().parse().ok())
        .unwrap_or(8080);
    let video = PathBuf::from(env::var("VIDEO_DIR").unwrap_or_else(|_| "video".to_string()));
    let _ = fs::create_dir_all(&video);

    // Salvage whatever a kill or power cut left behind before taking new
    // connections, so temporary names can never collide.
    recover::recover_all(&video);

    let listener = loop {
        match TcpListener::bind(("127.0.0.1", port)) {
            Ok(l) => break l,
            Err(_) => thread::sleep(Duration::from_millis(100)),
        }
    };

    let shared = Arc::new(conn::Shared {
        video,
        cams: Mutex::new(HashMap::new()),
        counter: AtomicU64::new(1),
    });

    let mut next_id: u64 = 1;
    for s in listener.incoming() {
        match s {
            Ok(stream) => {
                let sh = shared.clone();
                let id = next_id;
                next_id += 1;
                let spawned = thread::Builder::new()
                    .stack_size(1024 * 1024)
                    .spawn(move || conn::handle(stream, sh, id));
                if spawned.is_err() {
                    thread::sleep(Duration::from_millis(10));
                }
            }
            Err(_) => thread::sleep(Duration::from_millis(10)),
        }
    }
}
