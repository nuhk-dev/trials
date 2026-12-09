//! Base64url in the one canonical spelling: no padding, no `=`, no
//! non-zero unused trailing bits, and only the URL-safe alphabet.

use base64::engine::general_purpose::GeneralPurpose;
use base64::engine::{Engine, GeneralPurposeConfig};
use std::sync::OnceLock;

fn engine() -> &'static GeneralPurpose {
    static E: OnceLock<GeneralPurpose> = OnceLock::new();
    E.get_or_init(|| {
        let cfg = GeneralPurposeConfig::new().with_decode_allow_trailing_bits(false);
        GeneralPurpose::new(&base64::alphabet::URL_SAFE, cfg)
    })
}

pub fn decode(s: &str) -> Result<Vec<u8>, ()> {
    engine().decode(s).map_err(|_| ())
}

/// Encode for tests / fixtures.
pub fn encode(data: &[u8]) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    URL_SAFE_NO_PAD.encode(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_roundtrip() {
        for n in 0..40usize {
            let v: Vec<u8> = (0..n).map(|i| (i * 7 + 3) as u8).collect();
            let e = encode(&v);
            assert!(!e.contains('='));
            assert_eq!(decode(&e).unwrap(), v);
        }
    }

    #[test]
    fn rejects_noncanonical() {
        assert_eq!(decode(""), Ok(vec![]));
        assert_eq!(decode("AA"), Ok(vec![0]));
        // "AB" leaves non-zero unused bits in the last symbol
        assert!(decode("AB").is_err());
        // padding is refused
        assert!(decode("AA=").is_err());
        assert!(decode("A").is_err()); // length % 4 == 1
        // other alphabets and stray characters are refused
        assert!(decode("A+/").is_err());
        assert!(decode("AA AA").is_err());
        assert!(decode("aa\r\n").is_err());
    }

    #[test]
    fn alphabet_is_urlsafe() {
        // '-' and '_' decode, and 'A_A' is canonical (2 trailing bits are zero)
        assert_eq!(decode("A_A"), Ok(vec![0x03, 0xF0]));
        assert_eq!(decode(&encode(&[0xFF, 0xFE])), Ok(vec![0xFF, 0xFE]));
    }
}
