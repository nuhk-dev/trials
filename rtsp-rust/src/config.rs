use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub struct Camera {
    pub camera: String,
    pub url: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
}

pub fn parse_cameras(json: &str) -> Result<Vec<Camera>, serde_json::Error> {
    serde_json::from_str(json)
}

pub fn load_cameras(path: &str) -> Result<Vec<Camera>, Box<dyn std::error::Error>> {
    let data = std::fs::read_to_string(path)?;
    Ok(parse_cameras(&data)?)
}

/// Validate a "host:port" sink address string.
pub fn check_sink_addr(s: &str) -> bool {
    match s.rsplit_once(':') {
        Some((host, port)) => !host.is_empty() && port.parse::<u16>().is_ok(),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_camera_list() {
        let js = r#"[{"camera":"cam-1","url":"rtsp://127.0.0.1:554/live","username":"u","password":"p"},
                      {"camera":"cam2","url":"rtsp://h/p"}]"#;
        let cams = parse_cameras(js).unwrap();
        assert_eq!(cams.len(), 2);
        assert_eq!(cams[0].camera, "cam-1");
        assert_eq!(cams[0].password, "p");
        assert_eq!(cams[1].username, "");
    }

    #[test]
    fn sink_addr_validation() {
        assert!(check_sink_addr("127.0.0.1:7000"));
        assert!(check_sink_addr("rec:1"));
        assert!(!check_sink_addr("rec"));
        assert!(!check_sink_addr(":1234"));
        assert!(!check_sink_addr("h:99999"));
    }
}
