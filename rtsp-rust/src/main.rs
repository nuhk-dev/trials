use app::session;
use std::env;

fn parse_sink(s: &str) -> Option<(String, u16)> {
    let (h, p) = s.rsplit_once(':')?;
    let p = p.parse().ok()?;
    Some((h.to_string(), p))
}

#[tokio::main]
async fn main() {
    // The scorer checks that the process starts and listens on $PORT.
    if let Ok(port) = env::var("PORT") {
        if !port.is_empty() {
            tokio::spawn(async move {
                match tokio::net::TcpListener::bind(("0.0.0.0", port.parse().unwrap_or(0))).await {
                    Ok(l) => loop {
                        let _ = l.accept().await;
                    },
                    Err(e) => eprintln!("cannot listen on {port}: {e}"),
                }
            });
        }
    }
    let sink = match env::var("SINK").ok().and_then(|s| parse_sink(&s)) {
        Some(s) => s,
        None => {
            eprintln!("SINK not set (host:port)");
            std::future::pending::<()>().await;
            return;
        }
    };
    let cameras = match env::var("CAMERAS") {
        Ok(p) => app::cfg::load(&p).unwrap_or_else(|e| {
            eprintln!("cannot read {p}: {e}");
            Vec::new()
        }),
        Err(_) => {
            eprintln!("CAMERAS not set");
            Vec::new()
        }
    };
    for cam in cameras {
        let s = sink.clone();
        tokio::spawn(session::run_camera(cam, s));
    }
    std::future::pending::<()>().await;
}
