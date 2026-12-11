//! JWS compact-form parsing, header checks, claims and grants (brief rules 1–6).
//!
//! Everything here is pure: given the token, the key set and `now`, the
//! answer is deterministic — which is what makes the door testable.

use crate::b64;
use crate::jsonval::JVal;
use crate::keys::{KeySet, Slot, A_EDDSA, A_ES256, A_RS256};

const MAX_TOKEN: usize = 8192;
const CLOCK_LEEWAY: f64 = 30.0;
const MAX_LIFETIME: f64 = 3600.0;

pub struct Parsed<'a> {
    pub kid: String,
    pub algbit: u8,
    pub p1: &'a str,
    /// byte offset of the second '.'; signing input is token[..sig_dot]
    pub sig_dot: usize,
}

pub struct Claims {
    pub sub: String,
    pub grants: Vec<(String, String)>,
}

fn find_dot(b: &[u8], from: usize) -> Option<usize> {
    b[from..].iter().position(|&c| c == b'.').map(|i| from + i)
}

/// Rules 1 and 2: structure, canonical base64url, header member checks.
pub fn parse_header(token: &str) -> Option<Parsed<'_>> {
    if token.is_empty() || token.len() > MAX_TOKEN {
        return None;
    }
    let b = token.as_bytes();
    let i1 = find_dot(b, 0)?;
    let i2 = find_dot(b, i1 + 1)?;
    if find_dot(b, i2 + 1).is_some() {
        return None; // more than three parts
    }
    let p0 = &token[..i1];
    let p1 = &token[i1 + 1..i2];
    let hb = b64::decode(p0).ok()?;
    let hs = std::str::from_utf8(&hb).ok()?;
    let hv = crate::jsonval::parse_unique(hs.as_bytes()).ok()?;
    let h = match &hv {
        JVal::Obj(h) => h,
        _ => return None,
    };
    for (k, _) in h {
        // rule 2: only `crit` is refused. `jku`, `jwk`, `x5u` and `x5c` are
        // *never used* — they are ignored, never fetched and never consulted
        // for a key. A token carrying them is judged on its signature under
        // the key set alone. RFC 7515 §4: header parameters "MUST be ignored
        // when not understood"; only §4.1.11 `crit` invalidates the JWS.
        if k == "crit" {
            return None;
        }
    }
    let algbit = match h.iter().find(|(k, _)| k == "alg").map(|(_, v)| v).and_then(|v| v.as_str()) {
        Some("RS256") => A_RS256,
        Some("ES256") => A_ES256,
        Some("EdDSA") => A_EDDSA,
        _ => return None,
    };
    let typ_ok = h
        .iter()
        .find(|(k, _)| k == "typ")
        .and_then(|(_, v)| v.as_str())
        .map(|t| t.eq_ignore_ascii_case("at+jwt"))
        .unwrap_or(false);
    if !typ_ok {
        return None;
    }
    let kid = h
        .iter()
        .find(|(k, _)| k == "kid")
        .and_then(|(_, v)| v.as_str())
        .filter(|s| !s.is_empty())?
        .to_string();
    Some(Parsed { kid, algbit, p1, sig_dot: i2 })
}

fn num_at_least_zero(o: &[(String, JVal)], k: &str, required: bool) -> Result<Option<f64>, ()> {
    match o.iter().find(|(s, _)| s == k).map(|(_, v)| v) {
        None => {
            if required {
                Err(())
            } else {
                Ok(None)
            }
        }
        Some(JVal::Num(v)) if *v >= 0.0 && v.is_finite() => Ok(Some(*v)),
        Some(_) => Err(()),
    }
}

/// Rules 3, 4, 5, 6: signature, iss/aud/sub, exp/iat/nbf with 30 s leeway,
/// lifetime bound, grants well-formedness.
pub fn verify(
    token: &str,
    p: &Parsed,
    ks: &KeySet,
    iss: &str,
    aud: &str,
    now: f64,
) -> Result<Claims, ()> {
    let sb = b64::decode(&token[p.sig_dot + 1..])?;
    let pb = b64::decode(p.p1)?;
    let ps = std::str::from_utf8(&pb).map_err(|_| ())?;
    let pv = crate::jsonval::parse_unique(ps.as_bytes())?;
    let o = match &pv {
        JVal::Obj(o) => o,
        _ => return Err(()),
    };

    // rule 3: key of the kind alg needs, signature valid
    let pk = match ks.slots.get(&p.kid) {
        Some(Slot::Key(pk)) if pk.algs & p.algbit != 0 => pk,
        _ => return Err(()),
    };
    if !pk.key.verify(&token.as_bytes()[..p.sig_dot], &sb) {
        return Err(());
    }

    claims_from(o, iss, aud, now)
}

/// Rules 4, 5 and 6 over an already-parsed payload object.
pub fn claims_from(o: &[(String, JVal)], iss: &str, aud: &str, now: f64) -> Result<Claims, ()> {
    // rule 4
    match o.iter().find(|(s, _)| s == "iss").map(|(_, v)| v) {
        Some(JVal::Str(s)) if s == iss => {}
        _ => return Err(()),
    }
    match o.iter().find(|(s, _)| s == "aud").map(|(_, v)| v) {
        Some(JVal::Str(s)) if s == aud => {}
        Some(JVal::Arr(a)) => {
            if !a.iter().all(|v| matches!(v, JVal::Str(_))) || !a.iter().any(|v| v.as_str() == Some(aud)) {
                return Err(());
            }
        }
        _ => return Err(()),
    }
    let sub = match o.iter().find(|(s, _)| s == "sub").map(|(_, v)| v) {
        Some(JVal::Str(s)) if !s.is_empty() => s.clone(),
        _ => return Err(()),
    };

    // rule 5
    let exp = num_at_least_zero(o, "exp", true)?.ok_or(())?;
    let iat = num_at_least_zero(o, "iat", true)?.ok_or(())?;
    let nbf = num_at_least_zero(o, "nbf", false)?;
    if now >= exp + CLOCK_LEEWAY {
        return Err(());
    }
    if let Some(nbf) = nbf {
        if now < nbf - CLOCK_LEEWAY {
            return Err(());
        }
    }
    if iat > now + CLOCK_LEEWAY {
        return Err(());
    }
    if exp > iat + MAX_LIFETIME {
        return Err(());
    }

    // rule 6: grants well-formed (exactly action and camera, both strings)
    let gv = match o.iter().find(|(s, _)| s == "grants").map(|(_, v)| v) {
        Some(JVal::Arr(a)) => a.as_slice(),
        _ => return Err(()),
    };
    let mut grants = Vec::with_capacity(gv.len());
    for g in gv {
        let go = match g {
            JVal::Obj(o) if o.len() == 2 => o,
            _ => return Err(()),
        };
        let a = go.iter().find(|(s, _)| s == "action").ok_or(())?.1.as_str().ok_or(())?;
        let c = go.iter().find(|(s, _)| s == "camera").ok_or(())?.1.as_str().ok_or(())?;
        grants.push((a.to_string(), c.to_string()));
    }
    Ok(Claims { sub, grants })
}

/// Authorization: an exact (action, camera) grant or a `"*"` camera.
pub fn authorize(c: &Claims, action: &str, camera: &str) -> bool {
    c.grants
        .iter()
        .any(|(a, cm)| a == action && (cm == "*" || cm == camera))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::parse_jwks;

    fn b64j(v: &str) -> String {
        b64::encode(v.as_bytes())
    }

    fn tok(h: &str, p: &str, sig: &str) -> String {
        format!("{}.{}.{}", b64j(h), b64j(p), sig)
    }

    const HDR: &str = r#"{"alg":"ES256","typ":"at+jwt","kid":"a"}"#;
    const PAY: &str = r#"{"iss":"i","aud":"u","sub":"s","exp":1001000,"iat":1000000,"grants":[{"action":"view","camera":"cam1"}]}"#;

    fn empty_ks() -> KeySet {
        parse_jwks(br#"{"keys":[]}"#).unwrap()
    }

    #[test]
    fn header_structure_rejects() {
        assert!(parse_header("a.b").is_none());
        assert!(parse_header("a.b.c.d").is_none());
        assert!(parse_header(&tok(r#"{"alg":"HS256","typ":"at+jwt","kid":"a"}"#, PAY, "c")).is_none());
        assert!(parse_header(&tok(r#"{"alg":"ES256","typ":"jwt","kid":"a"}"#, PAY, "c")).is_none());
        assert!(parse_header(&tok(r#"{"alg":"ES256","typ":"at+jwt"}"#, PAY, "c")).is_none()); // no kid
        assert!(parse_header(&tok(r#"{"alg":"ES256","typ":"at+jwt","kid":""}"#, PAY, "c")).is_none());
        assert!(parse_header(&tok(r#"{"alg":"ES256","typ":"at+jwt","kid":"a","crit":["b64"]}"#, PAY, "c")).is_none());
        // jku/jwk/x5u/x5c are never *used*: they are ignored, not refused.
        // (A token with them is judged on its signature under the key set.)
        let t1 = tok(
            r#"{"alg":"ES256","typ":"at+jwt","kid":"a","jwk":{"kty":"EC","crv":"P-256","x":"AA","y":"AA"}}"#,
            PAY,
            "c",
        );
        let p = parse_header(&t1).expect("jwk header must be ignored");
        assert_eq!(p.kid, "a");
        let t2 = tok(
            r#"{"alg":"ES256","typ":"AT+JWT","kid":"a","x5c":["MIIB"],"x5u":"https://e/x","jku":"https://e/j"}"#,
            PAY,
            "c",
        );
        let p = parse_header(&t2).expect("x5c/x5u/jku headers must be ignored");
        assert_eq!(p.kid, "a");
        // repeated name at any depth in the header
        assert!(parse_header(&tok(r#"{"alg":"ES256","alg":"RS256","typ":"at+jwt","kid":"a"}"#, PAY, "c")).is_none());
        // typ case-insensitive
        assert!(parse_header(&tok(r#"{"alg":"ES256","typ":"AT+JWT","kid":"a"}"#, PAY, "c")).is_some());
        // non-canonical base64 part
        assert!(parse_header(&tok(r#"{"alg":"ES256","typ":"at+jwt","kid":"a"}"#, PAY, "AB")).is_some()); // sig "AB" is bad base64 but caught at verify
        assert!(parse_header(&tok("AB", PAY, "AA")).is_none());
        // not JSON / not an object
        assert!(parse_header(&tok("5", PAY, "AA")).is_none());
        assert!(parse_header(&tok("null", PAY, "AA")).is_none());
        // over 8192 chars
        let long = format!("{}.{}", "A".repeat(4096), "A".repeat(4096));
        assert!(parse_header(&long).is_none());
    }

    #[test]
    fn payload_rules_without_signature_need_a_key() {
        // verify() checks the key first; with no key for kid "a" it refuses.
        let t = tok(HDR, PAY, "AA");
        let p = parse_header(&t).unwrap();
        assert!(verify(&t, &p, &empty_ks(), "i", "u", 1000500.0).is_err());
    }

    fn claims(pay: &str, now: f64) -> Result<Claims, ()> {
        let v = crate::jsonval::parse_unique(pay.as_bytes()).unwrap();
        let o = match &v {
            JVal::Obj(o) => o,
            _ => panic!("not an object"),
        };
        claims_from(o, "i", "u", now)
    }

    fn pay_with(extra: &str) -> String {
        format!(
            r#"{{"iss":"i","aud":"u","sub":"s","exp":1001000,"iat":1000000{},"grants":[]}}"#,
            if extra.is_empty() { String::new() } else { format!(",{extra}") }
        )
    }

    #[test]
    fn claims_basic() {
        assert_eq!(claims(PAY, 1000500.0).unwrap().sub, "s");
        assert!(claims(r#"{"iss":"other","aud":"u","sub":"s","exp":1001000,"iat":1000000,"grants":[]}"#, 1000500.0).is_err());
        assert!(claims(r#"{"iss":"i","aud":["x","u"],"sub":"s","exp":1001000,"iat":1000000,"grants":[]}"#, 1000500.0).is_ok());
        assert!(claims(r#"{"iss":"i","aud":["x"],"sub":"s","exp":1001000,"iat":1000000,"grants":[]}"#, 1000500.0).is_err());
        assert!(claims(r#"{"iss":"i","aud":["u",1],"sub":"s","exp":1001000,"iat":1000000,"grants":[]}"#, 1000500.0).is_err());
        assert!(claims(r#"{"iss":"i","sub":"s","exp":1001000,"iat":1000000,"grants":[]}"#, 1000500.0).is_err());
        assert!(claims(r#"{"iss":"i","aud":"u","sub":"","exp":1001000,"iat":1000000,"grants":[]}"#, 1000500.0).is_err());
    }

    #[test]
    fn claims_time_rules() {
        // expired from exp+30 on
        assert!(claims(&pay_with(""), 1001029.9).is_ok());
        assert!(claims(&pay_with(""), 1001030.0).is_err());
        // iat more than 30 in the future refused, exactly 30 accepted
        assert!(claims(&pay_with(""), 999969.0).is_err());
        assert!(claims(&pay_with(""), 999970.0).is_ok());
        assert!(claims(r#"{"iss":"i","aud":"u","sub":"s","exp":1000050,"iat":1000000,"grants":[]}"#, 999985.0).is_ok());
        assert!(claims(r#"{"iss":"i","aud":"u","sub":"s","exp":1000050,"iat":1000000,"grants":[]}"#, 999969.0).is_err());
        // nbf with leeway
        assert!(claims(r#"{"iss":"i","aud":"u","sub":"s","exp":1001000,"iat":1000000,"nbf":1000560,"grants":[]}"#, 1000529.9).is_err());
        assert!(claims(r#"{"iss":"i","aud":"u","sub":"s","exp":1001000,"iat":1000000,"nbf":1000560,"grants":[]}"#, 1000530.0).is_ok());
        // exp - iat over 3600 refused, exactly 3600 fine
        assert!(claims(r#"{"iss":"i","aud":"u","sub":"s","exp":1003600,"iat":1000000,"grants":[]}"#, 1000500.0).is_ok());
        assert!(claims(r#"{"iss":"i","aud":"u","sub":"s","exp":1003600.1,"iat":1000000,"grants":[]}"#, 1000500.0).is_err());
        // missing / bad numbers
        assert!(claims(r#"{"iss":"i","aud":"u","sub":"s","iat":1000000,"grants":[]}"#, 1000500.0).is_err());
        assert!(claims(r#"{"iss":"i","aud":"u","sub":"s","exp":1001000,"grants":[]}"#, 1000500.0).is_err());
        assert!(claims(r#"{"iss":"i","aud":"u","sub":"s","exp":-5,"iat":1000000,"grants":[]}"#, 1000500.0).is_err());
        assert!(claims(r#"{"iss":"i","aud":"u","sub":"s","exp":"1001000","iat":1000000,"grants":[]}"#, 1000500.0).is_err());
        assert!(claims(r#"{"iss":"i","aud":"u","sub":"s","exp":1001000,"iat":1000000,"nbf":-1,"grants":[]}"#, 1000500.0).is_err());
        // grants missing refused
        assert!(claims(r#"{"iss":"i","aud":"u","sub":"s","exp":1001000,"iat":1000000}"#, 1000500.0).is_err());
    }

    #[test]
    fn grant_shape() {
        // grants must be an array of objects with exactly action+camera
        for bad in [
            r#"[{"action":"a","camera":"c","extra":1}]"#,
            r#"[{"action":"a"}]"#,
            r#"[{"action":1,"camera":"c"}]"#,
            r#"[{"action":"a","camera":"c"},{"a":1}]"#,
            r#"42"#,
        ] {
            let pay = format!(r#"{{"iss":"i","aud":"u","sub":"s","exp":10,"iat":1,"grants":{bad}}}"#);
            assert!(claims(&pay, 5.0).is_err(), "accepted bad grants {bad}");
        }
        let pay = r#"{"iss":"i","aud":"u","sub":"s","exp":10,"iat":1,"grants":[{"action":"a","camera":"c"}]}"#;
        assert_eq!(claims(pay, 5.0).unwrap().grants, vec![("a".to_string(), "c".to_string())]);
        assert_eq!(claims(r#"{"iss":"i","aud":"u","sub":"s","exp":10,"iat":1,"grants":[]}"#, 5.0).unwrap().grants.len(), 0);
    }

    #[test]
    fn authorize_matrix() {
        let c = Claims {
            sub: "s".into(),
            grants: vec![("view".into(), "cam1".into()), ("ctl".into(), "*".into())],
        };
        assert!(authorize(&c, "view", "cam1"));
        assert!(!authorize(&c, "view", "cam2"));
        assert!(authorize(&c, "ctl", "anything"));
        assert!(!authorize(&c, "ptz", "cam1"));
    }
}
