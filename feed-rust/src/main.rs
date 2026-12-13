use std::path::PathBuf;
use std::sync::Arc;

#[tokio::main]
async fn main() {
    let data_dir = std::env::var("DATA_DIR").unwrap_or_else(|_| ".".to_string());
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.trim().parse().ok())
        .filter(|p: &u16| *p > 0)
        .unwrap_or(8080);
    let path = PathBuf::from(data_dir).join("feed.log");
    let pcopy = path.clone();
    let store = match tokio::task::spawn_blocking(move || app::recover(&pcopy)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            eprintln!("cannot open {}: {}", path.display(), e);
            std::process::exit(1);
        }
        Err(_) => {
            eprintln!("recovery panicked");
            std::process::exit(1);
        }
    };
    let app = Arc::new(app::App::new(store));
    let listener = match tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("cannot bind 127.0.0.1:{}: {}", port, e);
            std::process::exit(1);
        }
    };
    println!("listening on 127.0.0.1:{}", port);
    if let Err(e) = axum::serve(listener, app::router(app)).await {
        eprintln!("server error: {}", e);
        std::process::exit(1);
    }
}
