//! Request body and clock-file handling.

use crate::jsonval::JVal;

/// The body must be exactly `{"token":..,"action":..,"camera":..}`, all strings.
pub fn parse_body(buf: &[u8]) -> Option<(String, String, String)> {
    let v = crate::jsonval::parse_unique(buf).ok()?;
    let o = match &v {
        JVal::Obj(o) => o,
        _ => return None,
    };
    if o.len() != 3 {
        return None;
    }
    let mut token = None;
    let mut action = None;
    let mut camera = None;
    for (k, val) in o {
        let s = val.as_str()?.to_string();
        match k.as_str() {
            "token" => token = Some(s),
            "action" => action = Some(s),
            "camera" => camera = Some(s),
            _ => return None,
        }
    }
    Some((token?, action?, camera?))
}

/// The clock file holds the current Unix time in whole seconds.
/// Anything that is not a plain non-negative integer is refused (→ 503).
pub fn read_clock(path: &str) -> Option<f64> {
    let b = std::fs::read(path).ok()?;
    let s = std::str::from_utf8(&b).ok()?.trim();
    if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok().map(|v| v as f64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn body_exact_shape() {
        assert_eq!(
            parse_body(br#"{"token":"a.b.c","action":"view","camera":"cam1"}"#).unwrap(),
            ("a.b.c".to_string(), "view".to_string(), "cam1".to_string())
        );
        assert!(parse_body(br#"{"token":"a","action":"b"}"#).is_none());
        assert!(parse_body(br#"{"token":"a","action":"b","camera":"c","x":"d"}"#).is_none());
        assert!(parse_body(br#"{"token":1,"action":"b","camera":"c"}"#).is_none());
        assert!(parse_body(br#"{"token":null,"action":"b","camera":"c"}"#).is_none());
        assert!(parse_body(b"").is_none());
        assert!(parse_body(b"nonsense").is_none());
        assert!(parse_body(b"[]").is_none());
        assert!(parse_body(br#"{"token":"a","action":"b","camera":"c","token":"z"}"#).is_none());
    }

    #[test]
    fn clock_file() {
        let path = std::env::temp_dir().join(format!(
            "app-clock-test-{}-{}",
            std::process::id(),
            unsafe { COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed) }
        ));
        let p = path.to_str().unwrap();
        std::fs::write(p, "1700000000\n").unwrap();
        assert_eq!(read_clock(p), Some(1700000000.0));
        std::fs::write(p, "  42  ").unwrap();
        assert_eq!(read_clock(p), Some(42.0));
        std::fs::write(p, "12.5").unwrap();
        assert_eq!(read_clock(p), None);
        std::fs::write(p, "-5").unwrap();
        assert_eq!(read_clock(p), None);
        std::fs::write(p, "").unwrap();
        assert_eq!(read_clock(p), None);
        std::fs::write(p, "abc").unwrap();
        assert_eq!(read_clock(p), None);
        std::fs::write(p, "1e9").unwrap();
        assert_eq!(read_clock(p), None);
        std::fs::write(p, "\u{0}12").unwrap();
        assert_eq!(read_clock(p), None);
        assert_eq!(read_clock("/nonexistent/path/xyz"), None);
        let _ = std::fs::remove_file(p);
    }

    static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
}
