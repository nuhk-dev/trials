use std::path::PathBuf;

fn main() {
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(8000);
    let vdir = std::env::var("VIDEO_DIR")
        .or_else(|_| std::env::var("DATA_DIR"))
        .unwrap_or_else(|_| "videos".to_string());
    match app::start(port, &PathBuf::from(vdir)) {
        Ok(p) => eprintln!("segments: listening on 127.0.0.1:{}", p),
        Err(e) => {
            eprintln!("segments: cannot start: {}", e);
            std::process::exit(1);
        }
    }
    loop {
        std::thread::park();
    }
}
