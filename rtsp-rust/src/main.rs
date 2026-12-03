mod auth;
mod h264;
mod rtsp;
mod sdp;
mod sink;
mod urls;
mod video;

use serde::Deserialize;
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct CameraCfg {
    pub camera: String,
    pub url: String,
    pub username: String,
    pub password: String,
}

#[derive(Deserialize)]
struct RawCamera {
    camera: String,
    url: String,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
}

#[tokio::main]
async fn main() {
    let cams_path = match std::env::var("CAMERAS") {
        Ok(p) => p,
        Err(_) => {
            eprintln!("CAMERAS is not set");
            std::process::exit(2);
        }
    };
    let sink = match std::env::var("SINK") {
        Ok(s) => s,
        Err(_) => {
            eprintln!("SINK is not set");
            std::process::exit(2);
        }
    };
    let text = match std::fs::read_to_string(&cams_path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("cannot read {}: {}", cams_path, e);
            std::process::exit(2);
        }
    };
    let raw: Vec<RawCamera> = match serde_json::from_str(&text) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("cannot parse {}: {}", cams_path, e);
            std::process::exit(2);
        }
    };
    for r in raw {
        let cam = CameraCfg {
            camera: r.camera,
            url: r.url.trim().to_string(),
            username: r.username.unwrap_or_default(),
            password: r.password.unwrap_or_default(),
        };
        let sink = sink.clone();
        // Supervisor: each camera runs in its own task; if it ever panics it is restarted
        // without touching any other camera.
        tokio::spawn(async move {
            loop {
                let h = tokio::spawn(rtsp::camera_loop(cam.clone(), sink.clone()));
                if let Err(e) = h.await {
                    eprintln!("[{}] camera task failed: {}", cam.camera, e);
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
    }
    std::future::pending::<()>().await;
}
