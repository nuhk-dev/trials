//! Opaque pagination cursors: base64url("<at>|<id>").
//!
//! Events are listed newest `at` first with ties broken by ascending id.
//! A cursor is the (at, id) of the last event of a page; the next page is the
//! set of events strictly after it in that total order. A total order with a
//! keyset (not offset) cursor means concurrent inserts and deletes can never
//! repeat or skip an event that existed at the first page and still exists.

use base64::Engine;

pub fn encode(at: i64, id: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(format!("{at}|{id}"))
}

pub fn decode(s: &str) -> Option<(i64, String)> {
    use base64::engine::general_purpose::*;
    let bytes = URL_SAFE_NO_PAD
        .decode(s)
        .or_else(|_| URL_SAFE.decode(s))
        .or_else(|_| STANDARD_NO_PAD.decode(s))
        .or_else(|_| STANDARD.decode(s))
        .ok()?;
    let text = String::from_utf8(bytes).ok()?;
    let (a, b) = text.split_once('|')?;
    if b.is_empty() || !b.is_ascii() {
        return None;
    }
    let at = a.parse::<i64>().ok()?;
    Some((at, b.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let c = encode(1701234567890, "018f-abc-def");
        let (at, id) = decode(&c).unwrap();
        assert_eq!(at, 1701234567890);
        assert_eq!(id, "018f-abc-def");
    }

    #[test]
    fn rejects_garbage() {
        assert!(decode("").is_none());
        assert!(decode("not base64!!").is_none());
        assert!(decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("no pipe")).is_none());
        assert!(decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("xx|1")).is_none());
        assert!(decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("1|")).is_none());
        assert!(decode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("1|ünïcödé")
        )
        .is_none());
    }
}
