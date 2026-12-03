mod h264;
mod rtsp;
mod sink;
mod util;

use serde::Deserialize;
use std::thread;
use std::time::Duration;

#[derive(Deserialize, Clone, Debug)]
pub struct CameraCfg {
    pub camera: String,
    pub url: String,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
}

fn main() {
    let cameras_path = match std::env::var("CAMERAS") {
        Ok(v) => v,
        Err(_) => {
            eprintln!("CAMERAS is not set");
            std::process::exit(2);
        }
    };
    let sink = match std::env::var("SINK") {
        Ok(v) => v,
        Err(_) => {
            eprintln!("SINK is not set");
            std::process::exit(2);
        }
    };
    let text = match std::fs::read_to_string(&cameras_path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("cannot read {}: {}", cameras_path, e);
            std::process::exit(2);
        }
    };
    let cams: Vec<CameraCfg> = match serde_json::from_str(&text) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("cannot parse {}: {}", cameras_path, e);
            std::process::exit(2);
        }
    };

    let mut handles = Vec::new();
    for cam in cams {
        let sink = sink.clone();
        let name = format!("cam-{}", cam.camera);
        match thread::Builder::new()
            .name(name)
            .spawn(move || rtsp::run_camera(cam, sink))
        {
            Ok(h) => handles.push(h),
            Err(e) => eprintln!("cannot start camera thread: {}", e),
        }
    }
    for h in handles {
        let _ = h.join();
    }
    // Runs until killed.
    loop {
        thread::sleep(Duration::from_secs(3600));
    }
}
