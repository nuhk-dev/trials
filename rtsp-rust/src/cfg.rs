use serde::Deserialize;
use std::collections::HashSet;

#[derive(Deserialize, Clone, Debug, PartialEq)]
pub struct Camera {
    pub camera: String,
    pub url: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
}

fn valid_name(s: &str) -> bool {
    let mut n = 0usize;
    for c in s.chars() {
        n += 1;
        if n > 40 {
            return false;
        }
        let ok = c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
        if !ok {
            return false;
        }
    }
    n >= 1
}

/// Load and validate the camera list. Invalid entries are skipped.
pub fn load(path: &str) -> Result<Vec<Camera>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    load_str(&text)
}

pub fn load_str(text: &str) -> Result<Vec<Camera>, String> {
    let all: Vec<Camera> = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for c in all {
        if !valid_name(&c.camera) {
            continue;
        }
        if !seen.insert(c.camera.clone()) {
            continue; // duplicate
        }
        let u = match url::Url::parse(&c.url) {
            Ok(u) => u,
            Err(_) => continue,
        };
        if u.scheme() != "rtsp" || u.host_str().is_none() {
            continue;
        }
        out.push(c);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_validates() {
        let j = r#"[
            {"camera":"cam-1","url":"rtsp://10.0.0.1:554/live","username":"u","password":"p"},
            {"camera":"BAD NAME","url":"rtsp://10.0.0.1:554/live"},
            {"camera":"cam-1","url":"rtsp://10.0.0.2:554/live"},
            {"camera":"cam2","url":"http://10.0.0.3/"},
            {"camera":"cam3","url":"rtsp://h:554/a"}
        ]"#;
        let v = load_str(j).unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].camera, "cam-1");
        assert_eq!(v[0].username, "u");
        assert_eq!(v[1].camera, "cam3");
        assert_eq!(v[1].username, "");
    }

    #[test]
    fn name_rules() {
        assert!(valid_name("a"));
        assert!(valid_name("cam-01"));
        assert!(!valid_name("Cam"));
        assert!(!valid_name("cam_1"));
        assert!(!valid_name(""));
        assert!(valid_name(&"a".repeat(40)));
        assert!(!valid_name(&"a".repeat(41)));
    }
}
