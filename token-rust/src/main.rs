use std::sync::Arc;

fn main() {
    let cfg = app::Config::from_env();
    let st = app::new_state();
    // Start fetching keys immediately; the server binds regardless of the
    // key server's state (rule: accept connections within 10 seconds).
    app::start_fetch_loop(st.clone(), cfg.jwks_url.clone());
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async move {
        let listener = app::bind(cfg.port).await.expect("bind");
        app::serve_on(listener, Arc::new(cfg), st).await;
    });
}
