use regex::Regex;
use serde::Deserialize;
use std::sync::OnceLock;

fn name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z0-9-]{1,40}$").unwrap())
}

/// user ids and camera ids share the same shape
pub fn valid_name(s: &str) -> bool {
    name_re().is_match(s)
}

pub fn valid_grant_camera(s: &str) -> bool {
    s == "*" || valid_name(s)
}

pub fn valid_labels(v: &[String]) -> bool {
    v.len() <= 16
        && v.iter()
            .all(|l| !l.is_empty() && l.chars().count() <= 40)
        && (0..v.len()).all(|i| (i + 1..v.len()).all(|j| v[i] != v[j]))
}

pub fn valid_note(s: &str) -> bool {
    s.chars().count() <= 2000
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Admin,
    Member,
    Device,
}

impl Role {
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Member => "member",
            Role::Device => "device",
        }
    }
    pub fn from_str(s: &str) -> Role {
        match s {
            "admin" => Role::Admin,
            "device" => Role::Device,
            _ => Role::Member,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    View,
    Manage,
}

impl Level {
    pub fn as_str(&self) -> &'static str {
        match self {
            Level::View => "view",
            Level::Manage => "manage",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleBody {
    pub role: Role,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantBody {
    pub user: String,
    pub camera: String,
    pub level: Level,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelGrantBody {
    pub user: String,
    pub camera: String,
}

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct EventBody {
    pub camera: String,
    pub at: i64,
    pub kind: Kind,
    pub labels: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Kind(pub &'static str);

impl Kind {
    pub fn parse(s: &str) -> Option<Kind> {
        match s {
            "person" => Some(Kind("person")),
            "vehicle" => Some(Kind("vehicle")),
            "animal" => Some(Kind("animal")),
            "motion" => Some(Kind("motion")),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        self.0
    }
}

impl<'de> Deserialize<'de> for Kind {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Kind, D::Error> {
        let s = String::deserialize(d)?;
        Kind::parse(&s).ok_or_else(|| serde::de::Error::custom("bad kind"))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchBody {
    pub note: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert!(valid_name("a"));
        assert!(valid_name("cam-01x"));
        assert!(valid_name(&"a".repeat(40)));
        assert!(!valid_name(&"a".repeat(41)));
        assert!(!valid_name(""));
        assert!(!valid_name("Cam"));
        assert!(!valid_name("cam 1"));
        assert!(!valid_name("cam/.."));
        assert!(valid_grant_camera("*"));
        assert!(valid_grant_camera("front-door"));
        assert!(!valid_grant_camera("**"));
        assert!(!valid_grant_camera("*x"));
    }

    #[test]
    fn labels() {
        assert!(valid_labels(&[]));
        assert!(valid_labels(&["a".into(), "b".into()]));
        assert!(valid_labels(&(0..16).map(|i| i.to_string()).collect::<Vec<_>>()));
        assert!(!valid_labels(&(0..17).map(|i| i.to_string()).collect::<Vec<_>>()));
        assert!(!valid_labels(&["x".into(), "x".into()])); // duplicates
        assert!(!valid_labels(&[String::new()]));
        assert!(!valid_labels(&["x".repeat(41)]));
        assert!(valid_labels(&["x".repeat(40)]));
        // unicode counted in chars, not bytes
        assert!(valid_labels(&["é".repeat(40)]));
        assert!(!valid_labels(&["é".repeat(41)]));
    }

    #[test]
    fn kinds() {
        assert!(Kind::parse("person").is_some());
        assert!(Kind::parse("vehicle").is_some());
        assert!(Kind::parse("animal").is_some());
        assert!(Kind::parse("motion").is_some());
        assert!(Kind::parse("Person").is_none());
        assert!(Kind::parse("").is_none());
    }
}
