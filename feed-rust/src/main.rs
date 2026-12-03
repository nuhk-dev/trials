mod http;
mod store;

use std::env;
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

fn main() {
    let port: u16 = env::var("PORT")
        .ok()
        .and_then(|p| p.trim().parse().ok())
        .unwrap_or(8080);
    let dir = PathBuf::from(env::var("DATA_DIR").unwrap_or_else(|_| ".".to_string()));

    // Bind first so the kernel accepts connections while the log is scanned.
    let listener = match TcpListener::bind(("127.0.0.1", port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("bind 127.0.0.1:{}: {}", port, e);
            std::process::exit(1);
        }
    };

    let (shared, writer) = match store::open(&dir) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("open store in {}: {}", dir.display(), e);
            std::process::exit(1);
        }
    };

    let (tx, rx) = mpsc::channel::<store::WriteReq>();
    thread::Builder::new()
        .name("writer".to_string())
        .spawn(move || writer.run(rx))
        .expect("spawn writer thread");

    for conn in listener.incoming() {
        match conn {
            Ok(stream) => {
                let sh = shared.clone();
                let tx = tx.clone();
                let _ = thread::Builder::new()
                    .stack_size(512 * 1024)
                    .spawn(move || http::serve(stream, sh, tx));
            }
            Err(_) => thread::sleep(Duration::from_millis(5)),
        }
    }
}
