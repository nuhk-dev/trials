//! JSON Web Key Set parsing (RFC 7517) and signature verification (ring).
//!
//! Rules enforced here (brief rules 2–3):
//! - only RS256 (RSA >= 2048 bits), ES256 (EC P-256) and EdDSA (OKP Ed25519)
//! - a stated `alg` on the key must equal the key kind's algorithm
//! - a stated `use` must be `sig`
//! - two entries sharing one `kid` poison that `kid`
//! - a key that fails any of this, or cannot be parsed, is dropped alone

use crate::b64;
use ring::signature::{
    UnparsedPublicKey, ECDSA_P256_SHA256_FIXED, ED25519, RSA_PKCS1_2048_8192_SHA256,
};
use std::collections::HashMap;

pub const A_RS256: u8 = 1;
pub const A_ES256: u8 = 2;
pub const A_EDDSA: u8 = 4;

pub fn alg_name(bit: u8) -> &'static str {
    match bit {
        A_RS256 => "RS256",
        A_ES256 => "ES256",
        A_EDDSA => "EdDSA",
        _ => "",
    }
}

#[derive(Debug)]
pub enum VerKey {
    /// DER-encoded PKCS#1 RSAPublicKey
    Rsa(Vec<u8>),
    /// uncompressed SEC1 point 0x04 || X || Y
    Ec([u8; 65]),
    Ed([u8; 32]),
}

impl VerKey {
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        match self {
            VerKey::Rsa(der) => {
                UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, der).verify(msg, sig).is_ok()
            }
            VerKey::Ec(p) => {
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, p).verify(msg, sig).is_ok()
            }
            VerKey::Ed(k) => UnparsedPublicKey::new(&ED25519, k).verify(msg, sig).is_ok(),
        }
    }
}

#[derive(Debug)]
pub struct PubKey {
    /// bitset of allowed algs (A_*)
    pub algs: u8,
    pub key: VerKey,
}

#[derive(Debug)]
pub enum Slot {
    Key(Box<PubKey>),
    /// two entries claimed this kid: unusable
    Poisoned,
}

#[derive(Debug)]
pub struct KeySet {
    pub slots: HashMap<String, Slot>,
}

fn modulus_bits(n: &[u8]) -> usize {
    let mut i = 0;
    while i < n.len() && n[i] == 0 {
        i += 1;
    }
    let m = &n[i..];
    if m.is_empty() {
        0
    } else {
        8 * (m.len() - 1) + (8 - m[0].leading_zeros()) as usize
    }
}

fn der_len(out: &mut Vec<u8>, n: usize) {
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let be = n.to_be_bytes();
        let first = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
        out.push(0x80 | (be.len() - first) as u8);
        out.extend_from_slice(&be[first..]);
    }
}

fn der_int(out: &mut Vec<u8>, b: &[u8]) {
    let mut i = 0;
    while i + 1 < b.len() && b[i] == 0 {
        i += 1;
    }
    let s = &b[i..];
    let pad = if s[0] & 0x80 != 0 { 1 } else { 0 };
    out.push(0x02);
    der_len(out, s.len() + pad);
    if pad == 1 {
        out.push(0);
    }
    out.extend_from_slice(s);
}

/// DER encoding of `ASN.1 RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }`
/// in the form ring's RSA verification expects.
pub fn pkcs1_der(n: &[u8], e: &[u8]) -> Vec<u8> {
    let mut content = Vec::with_capacity(n.len() + e.len() + 6);
    der_int(&mut content, n);
    der_int(&mut content, e);
    let mut out = Vec::with_capacity(content.len() + 4);
    out.push(0x30);
    der_len(&mut out, content.len());
    out.extend_from_slice(&content);
    out
}

fn key_str<'a>(ko: &'a serde_json::Map<String, serde_json::Value>, k: &str) -> Option<&'a str> {
    ko.get(k).and_then(|v| v.as_str())
}

fn parse_pub(ko: &serde_json::Map<String, serde_json::Value>) -> Option<Box<PubKey>> {
    if let Some(u) = ko.get("use") {
        if u.as_str() != Some("sig") {
            return None;
        }
    }
    let stated_alg = match ko.get("alg") {
        None => None,
        Some(v) => Some(v.as_str()?),
    };
    let kty = key_str(ko, "kty")?;
    let (bit, key) = match kty {
        "RSA" => {
            let n = b64::decode(key_str(ko, "n")?).ok()?;
            let e = b64::decode(key_str(ko, "e")?).ok()?;
            if n.is_empty() || e.is_empty() || e.iter().all(|&b| b == 0) {
                return None;
            }
            if modulus_bits(&n) < 2048 {
                return None;
            }
            (A_RS256, VerKey::Rsa(pkcs1_der(&n, &e)))
        }
        "EC" => {
            if key_str(ko, "crv")? != "P-256" {
                return None;
            }
            let x = b64::decode(key_str(ko, "x")?).ok()?;
            let y = b64::decode(key_str(ko, "y")?).ok()?;
            if x.len() != 32 || y.len() != 32 {
                return None;
            }
            let mut p = [0u8; 65];
            p[0] = 0x04;
            p[1..33].copy_from_slice(&x);
            p[33..65].copy_from_slice(&y);
            (A_ES256, VerKey::Ec(p))
        }
        "OKP" => {
            if key_str(ko, "crv")? != "Ed25519" {
                return None;
            }
            let x = b64::decode(key_str(ko, "x")?).ok()?;
            if x.len() != 32 {
                return None;
            }
            let mut k = [0u8; 32];
            k.copy_from_slice(&x);
            (A_EDDSA, VerKey::Ed(k))
        }
        _ => return None,
    };
    if let Some(a) = stated_alg {
        if a != alg_name(bit) {
            return None;
        }
    }
    Some(Box::new(PubKey { algs: bit, key }))
}

/// Parse a JWKS body. `None` means the document is not a valid key set
/// (a fetch failure). A single unusable key only drops that key.
pub fn parse_jwks(buf: &[u8]) -> Option<KeySet> {
    let v: serde_json::Value = serde_json::from_slice(buf).ok()?;
    let keys = v.as_object()?.get("keys")?.as_array()?;
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut parsed: Vec<(String, Option<Box<PubKey>>)> = Vec::new();
    for k in keys {
        let ko = match k.as_object() {
            Some(o) => o,
            None => continue,
        };
        let kid = match key_str(ko, "kid") {
            Some(s) if !s.is_empty() => s.to_string(),
            _ => continue,
        };
        *counts.entry(kid.clone()).or_insert(0) += 1;
        parsed.push((kid, parse_pub(ko)));
    }
    let mut slots = HashMap::new();
    for (kid, pk) in parsed {
        if counts[&kid] >= 2 {
            slots.insert(kid, Slot::Poisoned);
        } else if let Some(pk) = pk {
            slots.insert(kid, Slot::Key(pk));
        }
    }
    Some(KeySet { slots })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ks(body: &str) -> KeySet {
        parse_jwks(body.as_bytes()).expect("valid set")
    }

    fn ec_key(kid: &str) -> serde_json::Map<String, serde_json::Value> {
        serde_json::from_str::<serde_json::Value>(&format!(
            r#"{{"kty":"EC","crv":"P-256","kid":"{kid}","x":"{}","y":"{}"}}"#,
            b64::encode(&[1u8; 32]),
            b64::encode(&[2u8; 32])
        ))
        .unwrap()
        .as_object()
        .unwrap()
        .clone()
    }

    #[test]
    fn valid_ec_key_parses() {
        let set = ks(&format!(
            r#"{{"keys":[{{"kty":"EC","crv":"P-256","kid":"a","x":"{}","y":"{}"}}]}}"#,
            b64::encode(&[1u8; 32]),
            b64::encode(&[2u8; 32])
        ));
        match set.slots.get("a") {
            Some(Slot::Key(pk)) => assert_eq!(pk.algs, A_ES256),
            other => panic!("bad slot {other:?}"),
        }
    }

    #[test]
    fn duplicate_kid_poisons() {
        let set = ks(&format!(
            r#"{{"keys":[{},{{"kty":"OKP","crv":"Ed25519","kid":"a","x":"{}"}}]}}"#,
            serde_json::to_string(&ec_key("a")).unwrap(),
            b64::encode(&[3u8; 32])
        ));
        assert!(matches!(set.slots.get("a"), Some(Slot::Poisoned)));
    }

    #[test]
    fn bad_keys_drop_alone() {
        let good = format!(
            r#"{{"kty":"EC","crv":"P-256","kid":"good","x":"{}","y":"{}"}}"#,
            b64::encode(&[1u8; 32]),
            b64::encode(&[2u8; 32])
        );
        let cases = vec![
            // unknown kty
            r#"{"kty":"oct","kid":"k1","k":"AAA"}"#.to_string(),
            // wrong crv
            r#"{"kty":"EC","crv":"P-384","kid":"k2","x":"AA","y":"AA"}"#.to_string(),
            // short coords
            &format!(r#"{{"kty":"EC","crv":"P-256","kid":"k3","x":"A","y":"{}"}}"#, b64::encode(&[2u8; 32])),
            // use enc
            &format!(r#"{{"kty":"EC","crv":"P-256","kid":"k4","use":"enc","x":"{}","y":"{}"}}"#, b64::encode(&[1u8; 32]), b64::encode(&[2u8; 32])),
            // stated alg mismatch
            &format!(r#"{{"kty":"EC","crv":"P-256","kid":"k5","alg":"RS256","x":"{}","y":"{}"}}"#, b64::encode(&[1u8; 32]), b64::encode(&[2u8; 32])),
            // non-canonical base64 in x
            r#"{"kty":"EC","crv":"P-256","kid":"k6","x":"AB","y":"AA"}"#.to_string(),
            // RSA under 2048 bits
            r#"{"kty":"RSA","kid":"k7","n":"AAAAAAAAAAAAAAAAAAAAAAAAAAAA","e":"AQAB"}"#.to_string(),
        ];
        for c in cases {
            let body = format!(r#"{{"keys":[{},{}]}}"#, c, good);
            let set = ks(&body);
            assert!(matches!(set.slots.get("good"), Some(Slot::Key(_))), "good key lost by {c}");
            for kid in ["k1", "k2", "k3", "k4", "k5", "k6", "k7"] {
                if c.contains(&format!("\"{kid}\"")) {
                    assert!(set.slots.get(kid).is_none(), "{kid} should be absent");
                }
            }
        }
    }

    #[test]
    fn rsa_min_size_boundary() {
        // 256 bytes with high bit set => 2048 bits, accepted
        let n = vec![0x80u8; 256];
        let body = format!(
            r#"{{"keys":[{{"kty":"RSA","kid":"r","n":"{}","e":"AQAB"}}]}}"#,
            b64::encode(&n)
        );
        assert!(matches!(ks(&body).slots.get("r"), Some(Slot::Key(_))));
        // leading zero stripped then still 2048
        let mut n2 = vec![0u8];
        n2.extend(std::iter::repeat(0x80u8).take(256));
        let body2 = format!(
            r#"{{"keys":[{{"kty":"RSA","kid":"r","n":"{}","e":"AQAB"}}]}}"#,
            b64::encode(&n2)
        );
        assert!(matches!(ks(&body2).slots.get("r"), Some(Slot::Key(_))));
        // 255 bytes + 0x80 => 2040 bits, refused
        let n3 = vec![0x80u8; 255];
        let body3 = format!(
            r#"{{"keys":[{{"kty":"RSA","kid":"r","n":"{}","e":"AQAB"}}]}}"#,
            b64::encode(&n3)
        );
        assert!(ks(&body3).slots.get("r").is_none());
    }

    #[test]
    fn invalid_jwks_documents() {
        assert!(parse_jwks(b"not json").is_none());
        assert!(parse_jwks(b"[]").is_none());
        assert!(parse_jwks(b"{}").is_none()); // no keys member
        assert!(parse_jwks(r#"{"keys":{}}"#.as_bytes()).is_none());
        // an empty but well-formed set is valid
        assert!(parse_jwks(br#"{"keys":[]}"#).is_some());
        // a non-object element is skipped, not fatal
        assert!(parse_jwks(br#"{"keys":[1,2,3]}"#).is_some());
    }

    #[test]
    fn pkcs1_der_shape() {
        let der = pkcs1_der(&[0x01, 0x00], &[0x01, 0x00, 0x01]);
        // SEQUENCE(0x30) LEN  INTEGER(0x02) 0x02 01 00  INTEGER 0x03 01 00 01
        assert_eq!(der, vec![0x30, 0x09, 0x02, 0x02, 0x01, 0x00, 0x02, 0x03, 0x01, 0x00, 0x01]);
        // high bit forces a sign byte
        let der2 = pkcs1_der(&[0xFF], &[0x03]);
        assert_eq!(der2, vec![0x30, 0x07, 0x02, 0x02, 0x00, 0xFF, 0x02, 0x01, 0x03]);
    }
}
