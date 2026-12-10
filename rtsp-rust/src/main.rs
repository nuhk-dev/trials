use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn main() {
    let port = std::env::var("PORT").ok().and_then(|s| s.parse::<u16>().ok());
    let cameras = std::env::var("CAMERAS").ok();
    let sink = std::env::var("SINK").ok();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async move {
        // Liveness endpoint: the harness checks that $PORT accepts a
        // connection within 10 s of start.
        let listener = match port {
            Some(p) => match TcpListener::bind(("127.0.0.1", p)).await {
                Ok(l) => Some(l),
                Err(e) => {
                    eprintln!("cannot listen on 127.0.0.1:{}: {}", p, e);
                    std::process::exit(1);
                }
            },
            None => None,
        };

        if let (Some(cpath), Some(saddr)) = (cameras, sink) {
            let cams = match app::config::load_cameras(&cpath) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("bad CAMERAS file {}: {}", cpath, e);
                    std::process::exit(1);
                }
            };
            if !app::config::check_sink_addr(&saddr) {
                eprintln!("bad SINK address {}", saddr);
                std::process::exit(1);
            }
            for cam in cams {
                tokio::spawn(app::camera::run(cam, saddr.clone()));
            }
        }

        // Run until killed.
        loop {
            if let Some(l) = &listener {
                match tokio::time::timeout(Duration::from_secs(3600), l.accept()).await {
                    Ok(Ok((mut sock, _))) => {
                        tokio::spawn(async move {
                            let mut buf = [0u8; 64];
                            let _ = sock.read(&mut buf).await;
                            let _ = sock
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                                .await;
                            let _ = sock.shutdown().await;
                        });
                    }
                    Ok(Err(_)) => {}
                    Err(_) => {}
                }
            } else {
                tokio::time::sleep(Duration::from_secs(3600)).await;
            }
        }
    });
}
