//! JSON value that refuses repeated names at any depth.
//!
//! serde_json's default `Value` silently collapses duplicate object keys.
//! The token brief requires "no name repeated at any depth" for the JWS
//! header and payload, so we deserialize through a custom visitor that
//! sees every map entry (duplicates included) and rejects the second one.

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use std::fmt;

#[derive(Debug, Clone, PartialEq)]
pub enum JVal {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<JVal>),
    Obj(Vec<(String, JVal)>),
}

impl JVal {
    pub fn get(&self, k: &str) -> Option<&JVal> {
        match self {
            JVal::Obj(o) => o.iter().find(|(s, _)| s == k).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            JVal::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }
    pub fn as_arr(&self) -> Option<&[JVal]> {
        match self {
            JVal::Arr(a) => Some(a.as_slice()),
            _ => None,
        }
    }
    pub fn is_obj(&self) -> bool {
        matches!(self, JVal::Obj(_))
    }
}

struct V;

impl<'de> Visitor<'de> for V {
    type Value = JVal;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "a JSON value")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<JVal, E> {
        Ok(JVal::Bool(v))
    }
    fn visit_i64<E: de::Error>(self, v: i64) -> Result<JVal, E> {
        Ok(JVal::Num(v as f64))
    }
    fn visit_u64<E: de::Error>(self, v: u64) -> Result<JVal, E> {
        Ok(JVal::Num(v as f64))
    }
    fn visit_f64<E: de::Error>(self, v: f64) -> Result<JVal, E> {
        if !v.is_finite() {
            return Err(de::Error::custom("non-finite number"));
        }
        Ok(JVal::Num(v))
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<JVal, E> {
        Ok(JVal::Str(v.to_string()))
    }
    fn visit_string<E: de::Error>(self, v: String) -> Result<JVal, E> {
        Ok(JVal::Str(v))
    }
    fn visit_unit<E: de::Error>(self) -> Result<JVal, E> {
        Ok(JVal::Null)
    }
    fn visit_none<E: de::Error>(self) -> Result<JVal, E> {
        Ok(JVal::Null)
    }
    fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<JVal, D::Error> {
        JVal::deserialize(d)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<JVal, A::Error> {
        let mut out = Vec::new();
        while let Some(v) = seq.next_element::<JVal>()? {
            out.push(v);
        }
        Ok(JVal::Arr(out))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<JVal, A::Error> {
        let mut out: Vec<(String, JVal)> = Vec::new();
        while let Some(k) = map.next_key::<String>()? {
            if out.iter().any(|(s, _)| *s == k) {
                return Err(de::Error::custom("repeated object key"));
            }
            let v = map.next_value::<JVal>()?;
            out.push((k, v));
        }
        Ok(JVal::Obj(out))
    }
}

impl<'de> Deserialize<'de> for JVal {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(V)
    }
}

/// Parse JSON that must contain no repeated names at any depth.
pub fn parse_unique(buf: &[u8]) -> Result<JVal, ()> {
    serde_json::from_slice(buf).map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Result<JVal, ()> {
        parse_unique(s.as_bytes())
    }

    #[test]
    fn accepts_simple() {
        assert_eq!(p(r#"{"a":1,"b":[true,null,"x",1.5]}"#).unwrap().get("a").unwrap(), &JVal::Num(1.0));
        assert_eq!(p("[]").unwrap(), JVal::Arr(vec![]));
        assert_eq!(p("null").unwrap(), JVal::Null);
    }

    #[test]
    fn rejects_repeated_at_depth() {
        assert!(p(r#"{"a":1,"a":2}"#).is_err());
        assert!(p(r#"{"x":{"b":1,"b":2}}"#).is_err());
        assert!(p(r#"[{"c":1},{"c":1,"c":2}]"#).is_err());
        assert!(p(r#"{"a":{"z":1},"b":[{"z":2,"z":3}]}"#).is_err());
        // different keys at sibling depths are fine
        assert!(p(r#"{"a":{"z":1},"b":[{"z":2}]}"#).is_ok());
    }

    #[test]
    fn obj_helpers() {
        let v = p(r#"{"s":"t","arr":[1,2]}"#).unwrap();
        assert!(v.is_obj());
        assert_eq!(v.get("s").unwrap().as_str(), Some("t"));
        assert_eq!(v.get("arr").unwrap().as_arr().unwrap().len(), 2);
        assert!(v.get("nope").is_none());
    }
}
