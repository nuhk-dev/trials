//! Opaque keyset cursor: base64url(JSON {"at":..,"id":..}).

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
struct CursorBody {
    at: i64,
    id: String,
}

pub fn encode(at: i64, id: &str) -> String {
    let j = serde_json::to_vec(&CursorBody {
        at,
        id: id.to_string(),
    })
    .expect("serializable");
    URL_SAFE_NO_PAD.encode(j)
}

/// Returns None for anything that is not a cursor this service issued.
pub fn decode(s: &str) -> Option<(i64, String)> {
    if s.is_empty() {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(s).ok()?;
    let c: CursorBody = serde_json::from_slice(&bytes).ok()?;
    if c.at < 0 {
        return None;
    }
    if !crate::validate::valid_id(&c.id) {
        return None;
    }
    Some((c.at, c.id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let c = encode(1234, "0f1e2d3c-4b5a-4978-897a-bcdef0123456");
        let (at, id) = decode(&c).unwrap();
        assert_eq!(at, 1234);
        assert_eq!(id, "0f1e2d3c-4b5a-4978-897a-bcdef0123456");
    }

    #[test]
    fn rejects_junk() {
        assert!(decode("").is_none());
        assert!(decode("not base64 !!").is_none());
        assert!(decode("aGVsbG8").is_none()); // "hello" — not JSON
        // negative at
        let bad = URL_SAFE_NO_PAD.encode(br#"{"at":-1,"id":"a"}"#);
        assert!(decode(&bad).is_none());
        // bad id
        let bad = URL_SAFE_NO_PAD.encode(br#"{"at":1,"id":"BAD ID"}"#);
        assert!(decode(&bad).is_none());
        // missing field
        let bad = URL_SAFE_NO_PAD.encode(br#"{"at":1}"#);
        assert!(decode(&bad).is_none());
    }
}
