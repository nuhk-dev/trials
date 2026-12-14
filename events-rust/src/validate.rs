use regex::Regex;
use std::sync::OnceLock;

fn id_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"^[a-z0-9-]{1,40}$").unwrap())
}

/// ids for users and cameras: [a-z0-9-]{1,40}
pub fn valid_id(s: &str) -> bool {
    id_re().is_match(s)
}

/// camera ids plus the wildcard grant target `*`
pub fn valid_camera(s: &str) -> bool {
    s == "*" || valid_id(s)
}

pub fn valid_role(s: &str) -> bool {
    matches!(s, "admin" | "member" | "device")
}

pub fn valid_level(s: &str) -> bool {
    matches!(s, "view" | "manage")
}

pub fn valid_kind(s: &str) -> bool {
    matches!(s, "person" | "vehicle" | "animal" | "motion")
}

/// up to 16 distinct strings of 1..=40 characters
pub fn valid_labels(v: &[String]) -> bool {
    if v.len() > 16 {
        return false;
    }
    for s in v {
        let n = s.chars().count();
        if n < 1 || n > 40 {
            return false;
        }
    }
    for i in 0..v.len() {
        for j in (i + 1)..v.len() {
            if v[i] == v[j] {
                return false;
            }
        }
    }
    true
}

pub fn valid_note(s: &str) -> bool {
    s.chars().count() <= 2000
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids() {
        assert!(valid_id("a"));
        assert!(valid_id("cam-1"));
        assert!(valid_id(&"a".repeat(40)));
        assert!(!valid_id(&"a".repeat(41)));
        assert!(!valid_id(""));
        assert!(!valid_id("Cam"));
        assert!(!valid_id("cam_1"));
        assert!(!valid_id("cam 1"));
        assert!(!valid_id("café"));
        assert!(valid_camera("*"));
        assert!(!valid_camera("**"));
        assert!(!valid_camera(""));
    }

    #[test]
    fn enums() {
        assert!(valid_role("device"));
        assert!(!valid_role("root"));
        assert!(valid_level("manage"));
        assert!(!valid_level("admin"));
        assert!(valid_kind("motion"));
        assert!(!valid_kind("car"));
    }

    #[test]
    fn labels() {
        let l = |v: &[&str]| -> Vec<String> { v.iter().map(|s| s.to_string()).collect() };
        assert!(valid_labels(&l(&[])));
        assert!(valid_labels(&l(&["a", "b"])));
        assert!(!valid_labels(&l(&["a", "a"])));
        assert!(!valid_labels(&l(&[""])));
        assert!(valid_labels(&l(&["ü"]))); // 1 char
        assert!(!valid_labels(&l(&["a".repeat(41).as_str()])));
        let sixteen: Vec<String> = (0..16).map(|i| format!("l{}", i)).collect();
        assert!(valid_labels(&sixteen));
        assert!(!valid_labels(&l(&vec!["x"; 16].as_slice()))); // duplicates
        let many: Vec<String> = (0..17).map(|i| format!("l{}", i)).collect();
        assert!(!valid_labels(&many));
    }

    #[test]
    fn notes() {
        assert!(valid_note(""));
        assert!(valid_note(&"n".repeat(2000)));
        assert!(!valid_note(&"n".repeat(2001)));
        assert!(valid_note(&"ü".repeat(2000))); // counts chars, not bytes
    }
}
