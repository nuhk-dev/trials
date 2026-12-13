use std::path::Path;

fn main() {
    let port: u16 = std::env::var("PORT")
        .expect("PORT env var required")
        .parse()
        .expect("PORT must be a number");
    let dir = std::env::var("DATA_DIR").unwrap_or_else(|_| "data".to_string());
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(app::serve(port, Path::new(&dir)))
        .expect("serve");
}
