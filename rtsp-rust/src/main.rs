mod auth;
mod h264;
mod rtsp;
mod sdp;
mod sink;
mod url;

use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

pub struct Camera {
    pub name: String,
    pub url: String,
    pub username: String,
    pub password: String,
}

/// Resolve an address and connect to the first one that answers.
pub fn connect_any<A: ToSocketAddrs>(a: A, timeout: Duration) -> Result<TcpStream, String> {
    let addrs = a.to_socket_addrs().map_err(|e| format!("resolve: {}", e))?;
    let mut last = String::from("no address");
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => return Ok(s),
            Err(e) => last = format!("connect {}: {}", addr, e),
        }
    }
    Err(last)
}

fn fatal(msg: String) -> ! {
    eprintln!("{}", msg);
    std::process::exit(2)
}

fn main() {
    let path = match std::env::var("CAMERAS") {
        Ok(p) => p,
        Err(_) => fatal("CAMERAS is not set".to_string()),
    };
    let sink = match std::env::var("SINK") {
        Ok(s) => s,
        Err(_) => fatal("SINK is not set".to_string()),
    };
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) => fatal(format!("cannot read {}: {}", path, e)),
    };
    let value: serde_json::Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(e) => fatal(format!("cannot parse {}: {}", path, e)),
    };
    let list = match value.as_array() {
        Some(l) => l.clone(),
        None => fatal(format!("{} is not a JSON list", path)),
    };

    let mut cams = Vec::new();
    for item in &list {
        let get = |k: &str| -> String {
            item.get(k)
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string()
        };
        let cam = Camera {
            name: get("camera"),
            url: get("url"),
            username: get("username"),
            password: get("password"),
        };
        if cam.name.is_empty() || cam.url.is_empty() {
            eprintln!("skipping camera entry without camera or url");
            continue;
        }
        cams.push(cam);
    }

    for cam in cams {
        let sink = sink.clone();
        let name = format!("cam-{}", cam.name);
        if let Err(e) = std::thread::Builder::new()
            .name(name)
            .spawn(move || rtsp::camera_loop(cam, sink))
        {
            eprintln!("cannot start camera thread: {}", e);
        }
    }

    loop {
        std::thread::park();
    }
}
