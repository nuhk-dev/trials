//! Token check service: verifies signed JWS tokens against a JWKS key set.
//!
//! Design notes (see NOTES.md):
//! - Keys live in a shared snapshot; a background loop refreshes every 5s and
//!   retries every 1s after failures. A missing `kid` triggers an immediate
//!   (rate-limited) refresh that the waiting check uses.
//! - Every check reads the clock file; all time rules use that reading.
//! - Signature-only verification via jsonwebtoken; claims are checked by hand
//!   with the exact boundaries the spec asks for.

use std::collections::HashMap;
use std::fmt;
use std::io::Read;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use jsonwebtoken::jwk::{
    AlgorithmParameters, EllipticCurve, Jwk, KeyAlgorithm, PublicKeyUse,
};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::Deserializer;
use serde_json::{Map, Value};
use tokio::net::TcpListener;

pub const MAX_TOKEN_LEN: usize = 8192;
pub const MAX_JWKS_BYTES: u64 = 256 * 1024;
pub const CLOCK_LEEWAY: f64 = 30.0;
pub const MAX_LIFETIME: f64 = 3600.0;
pub const REFRESH_SECS: u64 = 5;
pub const RETRY_SECS: u64 = 1;
pub const STALE_AFTER: Duration = Duration::from_secs(20);
pub const KID_FETCH_GAP: Duration = Duration::from_secs(1);
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(2);
pub const BODY_TIMEOUT: Duration = Duration::from_secs(15);
pub const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
pub const MAX_BODY_BYTES: usize = 1 << 20;

pub struct Config {
    pub port: u16,
    pub issuer: String,
    pub audience: String,
    pub jwks_url: String,
    pub clock_file: String,
}

impl Config {
    pub fn from_env() -> Config {
        let g = |k: &str| std::env::var(k).unwrap_or_default();
        Config {
            port: g("PORT").trim().parse().unwrap_or(8080),
            issuer: g("ISSUER"),
            audience: g("AUDIENCE"),
            jwks_url: g("JWKS_URL"),
            clock_file: g("CLOCK_FILE"),
        }
    }
}

#[derive(Clone)]
pub enum KidEntry {
    Ok(Arc<Jwk>),
    Duplicate,
}

pub struct KeySet {
    pub by_kid: HashMap<String, KidEntry>,
}

pub struct Inner {
    current: Option<Arc<KeySet>>,
    last_good: Option<Instant>,
    last_kid_fetch: Option<Instant>,
}

pub type Shared = Arc<Mutex<Inner>>;

pub fn new_state() -> Shared {
    Arc::new(Mutex::new(Inner {
        current: None,
        last_good: None,
        last_kid_fetch: None,
    }))
}

/// Strict canonical base64url (no padding, unused bits zero, alphabet only).
pub fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s).ok()
}

/// JSON that is UTF-8, valid, and has no name repeated at any depth.
pub fn parse_json_no_dups(bytes: &[u8]) -> Option<Value> {
    serde_json::from_slice::<NoDupValue>(bytes).ok().map(|v| v.0)
}

struct NoDupValue(Value);

impl<'de> de::Deserialize<'de> for NoDupValue {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(NoDupVisitor).map(NoDupValue)
    }
}

struct NoDupVisitor;

impl<'de> Visitor<'de> for NoDupVisitor {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }
    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }
    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite number"))
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }
    fn visit_none<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(v) = seq.next_element::<NoDupValue>()? {
            items.push(v.0);
        }
        Ok(Value::Array(items))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut obj = Map::new();
        let mut seen = 0usize;
        while let Some(k) = map.next_key::<String>()? {
            seen += 1;
            let v = map.next_value::<NoDupValue>()?;
            obj.insert(k, v.0);
        }
        if obj.len() != seen {
            return Err(de::Error::custom("name repeated in JSON object"));
        }
        Ok(Value::Object(obj))
    }
}

/// Header policy: alg in the allowed set, typ "at+jwt" (any case), kid a
/// non-empty string, no crit. jku/jwk/x5u/x5c are never used.
pub fn header_policy(h: &Map<String, Value>) -> Option<(Algorithm, String)> {
    let alg = match h.get("alg").and_then(Value::as_str) {
        Some("RS256") => Algorithm::RS256,
        Some("ES256") => Algorithm::ES256,
        Some("EdDSA") => Algorithm::EdDSA,
        _ => return None,
    };
    match h.get("typ").and_then(Value::as_str) {
        Some(t) if t.eq_ignore_ascii_case("at+jwt") => {}
        _ => return None,
    }
    match h.get("kid").and_then(Value::as_str) {
        Some(k) if !k.is_empty() => {}
        _ => return None,
    }
    if h.contains_key("crit") {
        return None;
    }
    let kid = h["kid"].as_str().unwrap().to_owned();
    Some((alg, kid))
}

fn bit_len_be(bytes: &[u8]) -> usize {
    match bytes.first() {
        None => 0,
        Some(b) => bytes.len() * 8 - b.leading_zeros() as usize,
    }
}

/// Rule 3: key kind must match alg, RSA >= 2048 bits, EC on P-256, OKP
/// Ed25519; stated alg must equal the token alg; stated use must be sig.
pub fn key_for(jwk: &Jwk, alg: Algorithm) -> Option<DecodingKey> {
    match alg {
        Algorithm::RS256 => {
            let p = match &jwk.algorithm {
                AlgorithmParameters::RSA(p) => p,
                _ => return None,
            };
            let n = b64url_decode(&p.n)?;
            if bit_len_be(&n) < 2048 {
                return None;
            }
            if b64url_decode(&p.e)?.is_empty() {
                return None;
            }
        }
        Algorithm::ES256 => {
            let p = match &jwk.algorithm {
                AlgorithmParameters::EllipticCurve(p) => p,
                _ => return None,
            };
            if !matches!(p.curve, EllipticCurve::P256) {
                return None;
            }
            if b64url_decode(&p.x)?.len() != 32 || b64url_decode(&p.y)?.len() != 32 {
                return None;
            }
        }
        Algorithm::EdDSA => {
            let p = match &jwk.algorithm {
                AlgorithmParameters::OctetKeyPair(p) => p,
                _ => return None,
            };
            if !matches!(p.curve, EllipticCurve::Ed25519) {
                return None;
            }
            if b64url_decode(&p.x)?.len() != 32 {
                return None;
            }
        }
        _ => return None,
    }
    let want = KeyAlgorithm::from_str(alg_name(alg)).ok()?;
    if let Some(ka) = &jwk.common.key_algorithm {
        if ka != &want {
            return None;
        }
    }
    if let Some(u) = &jwk.common.public_key_use {
        if !matches!(u, PublicKeyUse::Signature) {
            return None;
        }
    }
    DecodingKey::from_jwk(jwk).ok()
}

pub fn alg_name(alg: Algorithm) -> &'static str {
    match alg {
        Algorithm::RS256 => "RS256",
        Algorithm::ES256 => "ES256",
        Algorithm::EdDSA => "EdDSA",
        _ => "",
    }
}

fn time_claim(p: &Map<String, Value>, k: &str) -> Option<f64> {
    match p.get(k) {
        Some(Value::Number(n)) => {
            let f = n.as_f64()?;
            if f.is_finite() && f >= 0.0 {
                Some(f)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn audience_ok(p: &Map<String, Value>, audience: &str) -> bool {
    match p.get("aud") {
        Some(Value::String(s)) => s == audience,
        Some(Value::Array(a)) => {
            let mut found = false;
            for v in a {
                match v.as_str() {
                    Some(s) if s == audience => found = true,
                    Some(_) => {}
                    None => return false, // not an array of strings
                }
            }
            found
        }
        _ => false,
    }
}

/// Rules 4-5. Returns the subject when genuine.
pub fn claim_check(p: &Map<String, Value>, cfg: &Config, now: f64) -> Option<String> {
    match p.get("iss").and_then(Value::as_str) {
        Some(s) if s == cfg.issuer => {}
        _ => return None,
    }
    if !audience_ok(p, &cfg.audience) {
        return None;
    }
    let sub = match p.get("sub").and_then(Value::as_str) {
        Some(s) if !s.is_empty() => s.to_owned(),
        _ => return None,
    };
    let exp = time_claim(p, "exp")?;
    let iat = time_claim(p, "iat")?;
    // nbf is optional, but when present it must be a finite number >= 0.
    if p.contains_key("nbf") {
        let nbf = time_claim(p, "nbf")?;
        if now < nbf - CLOCK_LEEWAY {
            return None;
        }
    }
    if now >= exp + CLOCK_LEEWAY {
        return None;
    }
    if iat > now + CLOCK_LEEWAY {
        return None;
    }
    if exp > iat + MAX_LIFETIME {
        return None;
    }
    // Rule 6: grants is an array of objects with exactly action and camera.
    let grants = match p.get("grants") {
        Some(Value::Array(g)) => g,
        _ => return None,
    };
    for g in grants {
        match g {
            Value::Object(m) => {
                if m.len() != 2 || !m.contains_key("action") || !m.contains_key("camera") {
                    return None;
                }
                if m.get("action").and_then(Value::as_str).is_none()
                    || m.get("camera").and_then(Value::as_str).is_none()
                {
                    return None;
                }
            }
            _ => return None,
        }
    }
    Some(sub)
}

pub fn grants_match(p: &Map<String, Value>, action: &str, camera: &str) -> bool {
    match p.get("grants") {
        Some(Value::Array(g)) => g.iter().any(|g| {
            match g {
                Value::Object(m) => {
                    let a = m.get("action").and_then(Value::as_str);
                    let c = m.get("camera").and_then(Value::as_str);
                    a == Some(action) && (c == Some(camera) || c == Some("*"))
                }
                _ => false,
            }
        }),
        _ => false,
    }
}

/// Fetch the key set. Failure: not 200, no answer within 2s, not a valid key
/// set, bigger than 256 KB. Redirects are not followed.
pub fn fetch_jwks(url: &str) -> Option<Arc<KeySet>> {
    if url.is_empty() {
        return None;
    }
    let agent = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(FETCH_TIMEOUT)
        .timeout_connect(FETCH_TIMEOUT)
        .timeout_read(FETCH_TIMEOUT)
        .build();
    let resp = agent.get(url).call().ok()?;
    if resp.status() != 200 {
        return None;
    }
    let mut buf = Vec::new();
    let mut r = resp.into_reader().take(MAX_JWKS_BYTES + 1);
    if r.read_to_end(&mut buf).is_err() || buf.len() as u64 > MAX_JWKS_BYTES {
        return None;
    }
    let v: Value = serde_json::from_slice(&buf).ok()?;
    let keys = v.get("keys").and_then(Value::as_array)?;
    let mut by_kid = HashMap::new();
    for k in keys {
        if !k.is_object() {
            continue;
        }
        let Ok(jwk) = serde_json::from_value::<Jwk>(k.clone()) else {
            continue; // a key that cannot be parsed does not stop the others
        };
        let Some(kid) = jwk
            .common
            .key_id
            .clone()
            .filter(|k| !k.is_empty())
        else {
            continue;
        };
        match by_kid.get(&kid) {
            None => {
                by_kid.insert(kid, KidEntry::Ok(Arc::new(jwk)));
            }
            Some(_) => {
                by_kid.insert(kid, KidEntry::Duplicate); // two keys, one kid
            }
        }
    }
    Some(Arc::new(KeySet { by_kid }))
}

fn store_good(st: &Shared, set: Arc<KeySet>) {
    let mut g = st.lock().unwrap();
    g.current = Some(set);
    g.last_good = Some(Instant::now());
}

pub fn start_fetch_loop(st: Shared, url: String) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || loop {
        match fetch_jwks(&url) {
            Some(set) => {
                store_good(&st, set);
                std::thread::sleep(Duration::from_secs(REFRESH_SECS));
            }
            None => {
                std::thread::sleep(Duration::from_secs(RETRY_SECS));
            }
        }
    })
}

fn read_clock(path: &str) -> Option<i64> {
    let s = std::fs::read_to_string(path).ok()?;
    s.trim().parse::<i64>().ok()
}

pub enum Verdict {
    Valid(String),
    NoGrant,
    NotGenuine,
    ServiceUnavailable,
}

fn strict_validation(alg: Algorithm) -> Validation {
    let mut v = Validation::new(alg);
    v.set_required_spec_claims::<String>(&[]);
    v.validate_exp = false;
    v.validate_nbf = false;
    v.validate_aud = false;
    v.iss = None;
    v.leeway = 0;
    v
}

fn lookup_key(st: &Shared, cfg: &Config, kid: &str, alg: Algorithm) -> Option<DecodingKey> {
    let entry = {
        let g = st.lock().unwrap();
        g.current.as_ref().and_then(|s| s.by_kid.get(kid)).cloned()
    };
    match entry {
        Some(KidEntry::Ok(jwk)) => key_for(&jwk, alg),
        Some(KidEntry::Duplicate) => None,
        None => {
            // Rule 8: unknown kid fetches at once (at most one a second), and
            // the check waits for it.
            let go = {
                let mut g = st.lock().unwrap();
                match g.last_kid_fetch {
                    Some(t) if t.elapsed() < KID_FETCH_GAP => false,
                    _ => {
                        g.last_kid_fetch = Some(Instant::now());
                        true
                    }
                }
            };
            if !go {
                return None;
            }
            let set = fetch_jwks(&cfg.jwks_url)?;
            store_good(st, set.clone());
            match set.by_kid.get(kid) {
                Some(KidEntry::Ok(jwk)) => key_for(&jwk, alg),
                _ => None,
            }
        }
    }
}

pub fn check_sync(st: &Shared, cfg: &Config, token: &str, action: &str, camera: &str) -> Verdict {
    // Rule 10: no good fetch (recently) means every check is 503.
    let fresh = {
        let g = st.lock().unwrap();
        match g.last_good {
            Some(t) => t.elapsed() <= STALE_AFTER,
            None => false,
        }
    };
    if !fresh {
        return Verdict::ServiceUnavailable;
    }
    // Rule 1: compact JWS, canonical base64url parts.
    if token.len() > MAX_TOKEN_LEN {
        return Verdict::NotGenuine;
    }
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Verdict::NotGenuine;
    }
    let hb = match b64url_decode(parts[0]) {
        Some(v) => v,
        None => return Verdict::NotGenuine,
    };
    let pb = match b64url_decode(parts[1]) {
        Some(v) => v,
        None => return Verdict::NotGenuine,
    };
    if b64url_decode(parts[2]).is_none() {
        return Verdict::NotGenuine;
    }
    let h = match parse_json_no_dups(&hb) {
        Some(Value::Object(h)) if !h.is_empty() => h,
        _ => return Verdict::NotGenuine,
    };
    let p = match parse_json_no_dups(&pb) {
        Some(Value::Object(p)) => p,
        _ => return Verdict::NotGenuine,
    }
    ;
    // Rule 2: header policy.
    let (alg, kid) = match header_policy(&h) {
        Some(v) => v,
        None => return Verdict::NotGenuine,
    };
    // Rules 3, 8, 9: verify under the current set's key for this kid.
    let key = match lookup_key(st, cfg, &kid, alg) {
        Some(k) => k,
        None => return Verdict::NotGenuine,
    };
    // Rule 3: signature valid over the raw compact form.
    if jsonwebtoken::decode::<Value>(token, &key, &strict_validation(alg)).is_err() {
        return Verdict::NotGenuine;
    }
    let now = match read_clock(&cfg.clock_file) {
        Some(n) => n as f64,
        None => return Verdict::ServiceUnavailable,
    };
    // Rules 4-6.
    let sub = match claim_check(&p, cfg, now) {
        Some(s) => s,
        None => return Verdict::NotGenuine,
    };
    if grants_match(&p, action, camera) {
        Verdict::Valid(sub)
    } else {
        Verdict::NoGrant
    }
}

fn json_response(status: StatusCode, body: impl Into<Bytes>) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(Full::new(body.into()))
        .unwrap()
}

pub fn respond(v: Verdict) -> Response<Full<Bytes>> {
    match v {
        Verdict::Valid(sub) => {
            let b = serde_json::to_string(&serde_json::json!({ "sub": sub })).unwrap();
            json_response(StatusCode::OK, b)
        }
        Verdict::NoGrant => json_response(StatusCode::FORBIDDEN, "{}"),
        Verdict::NotGenuine => json_response(StatusCode::UNAUTHORIZED, "{}"),
        Verdict::ServiceUnavailable => json_response(StatusCode::SERVICE_UNAVAILABLE, "{}"),
    }
}

async fn handle(
    req: Request<hyper::body::Incoming>,
    cfg: Arc<Config>,
    st: Shared,
) -> Response<Full<Bytes>> {
    let (parts, body) = req.into_parts();
    if parts.uri.path() != "/check" {
        return json_response(StatusCode::NOT_FOUND, "{}");
    }
    if parts.method != Method::POST {
        return json_response(StatusCode::METHOD_NOT_ALLOWED, "{}");
    }
    let bytes = match tokio::time::timeout(BODY_TIMEOUT, body.collect()).await {
        Ok(Ok(c)) => c.to_bytes(),
        _ => return json_response(StatusCode::BAD_REQUEST, "{}"),
    };
    if bytes.len() > MAX_BODY_BYTES {
        return json_response(StatusCode::BAD_REQUEST, "{}");
    }
    let v: Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(_) => return json_response(StatusCode::BAD_REQUEST, "{}"),
    };
    let obj = match v {
        Value::Object(o) => o,
        _ => return json_response(StatusCode::BAD_REQUEST, "{}"),
    };
    let token = match obj.get("token").and_then(Value::as_str) {
        Some(s) => s.to_owned(),
        None => return json_response(StatusCode::BAD_REQUEST, "{}"),
    };
    let action = match obj.get("action").and_then(Value::as_str) {
        Some(s) => s.to_owned(),
        None => return json_response(StatusCode::BAD_REQUEST, "{}"),
    };
    let camera = match obj.get("camera").and_then(Value::as_str) {
        Some(s) => s.to_owned(),
        None => return json_response(StatusCode::BAD_REQUEST, "{}"),
    };
    // The check is blocking (clock file, JWKS fetch); keep the event loop free.
    let res = match tokio::task::spawn_blocking(move || {
        check_sync(&st, &cfg, &token, &action, &camera)
    })
    .await
    {
        Ok(r) => r,
        Err(_) => Verdict::ServiceUnavailable,
    };
    respond(res)
}

pub async fn bind(port: u16) -> std::io::Result<TcpListener> {
    TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).await
}

pub async fn serve_on(listener: TcpListener, cfg: Arc<Config>, st: Shared) {
    let (cfg2, st2) = (cfg.clone(), st.clone());
    let make_svc = service_fn(move |req: Request<hyper::body::Incoming>| {
        let (cfg, st) = (cfg2.clone(), st2.clone());
        async move { Ok::<_, std::convert::Infallible>(handle(req, cfg, st).await) }
    });
    loop {
        let Ok((stream, _peer)) = listener.accept().await else {
            continue;
        };
        let svc = make_svc.clone();
        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            let mut b = http1::Builder::new();
            b.timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(HEADER_TIMEOUT);
            let _ = b.serve_connection(io, svc).await;
        });
    }
}

/// Start the whole service (key loop + HTTP) on a background runtime; returns
/// the bound port (use port 0 in cfg for tests).
pub fn spawn_app(mut cfg: Config) -> u16 {
    let st = new_state();
    start_fetch_loop(st.clone(), cfg.jwks_url.clone());
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let listener = bind(cfg.port).await.unwrap();
            cfg.port = listener.local_addr().unwrap().port();
            let _ = tx.send(cfg.port);
            serve_on(listener, Arc::new(cfg), st).await;
        });
    });
    rx.recv().unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_base64url() {
        assert_eq!(b64url_decode("YQ").unwrap(), b"a");
        // trailing (unused) bits set
        assert!(b64url_decode("YR").is_none());
        // padding is not canonical
        assert!(b64url_decode("YQ==").is_none());
        // alphabet: '+' and '/' are not base64url
        assert!(b64url_decode("YQ+/").is_none());
        assert!(b64url_decode("").is_some());
    }

    #[test]
    fn json_duplicate_names() {
        assert!(parse_json_no_dups(br#"{"a":1,"a":2}"#).is_none());
        assert!(parse_json_no_dups(br#"{"a":{"b":1,"b":2}}"#).is_none());
        assert!(parse_json_no_dups(br#"[{"a":1,"a":2}]"#).is_none());
        assert!(parse_json_no_dups(br#"{"a":1,"b":{"c":2},"a":3}"#).is_none());
        assert!(parse_json_no_dups(br#"{"a":1,"b":2}"#).is_some());
        assert!(parse_json_no_dups(br#"not json"#).is_none());
        assert!(parse_json_no_dups(b"{\"\xff\":1}").is_none()); // invalid UTF-8
    }

    #[test]
    fn header_rules() {
        let mk = |s: &str| -> Map<String, Value> {
            serde_json::from_str::<Map<String, Value>>(s).unwrap()
        };
        assert!(header_policy(&mk(r#"{"alg":"ES256","typ":"AT+JWT","kid":"k"}"#)).is_some());
        assert!(header_policy(&mk(r#"{"alg":"HS256","typ":"at+jwt","kid":"k"}"#)).is_none());
        assert!(header_policy(&mk(r#"{"alg":"ES256","typ":"JWT","kid":"k"}"#)).is_none());
        assert!(header_policy(&mk(r#"{"alg":"ES256","typ":"at+jwt"}"#)).is_none());
        assert!(header_policy(&mk(r#"{"alg":"ES256","typ":"at+jwt","kid":""}"#)).is_none());
        assert!(header_policy(&mk(r#"{"alg":"ES256","typ":"at+jwt","kid":"k","crit":["b"]}"#)).is_none());
    }

    #[test]
    fn time_rules_boundaries() {
        let cfg = Config {
            port: 0,
            issuer: "iss".into(),
            audience: "aud".into(),
            jwks_url: String::new(),
            clock_file: String::new(),
        };
        let p = |s: &str| -> Map<String, Value> {
            serde_json::from_str::<Map<String, Value>>(s).unwrap()
        };
        let base = r#"{"iss":"iss","aud":"aud","sub":"s","exp":1030,"iat":1000,"grants":[]}"#;
        assert_eq!(claim_check(&p(base), &cfg, 1000.0).as_deref(), Some("s"));
        // refused from exp+30 on
        assert_eq!(claim_check(&p(base), &cfg, 1059.0).as_deref(), Some("s"));
        assert!(claim_check(&p(base), &cfg, 1060.0).is_none());
        // refused if iat is more than 30 in the future
        assert!(claim_check(&p(base), &cfg, 969.0).is_none());
        assert!(claim_check(&p(base), &cfg, 970.0).is_some());
        // exp more than 3600 after iat
        let long = r#"{"iss":"iss","aud":"aud","sub":"s","exp":4601,"iat":1,"grants":[]}"#;
        assert!(claim_check(&p(long), &cfg, 1000.0).is_none());
        let fits = r#"{"iss":"iss","aud":"aud","sub":"s","exp":3601,"iat":1,"grants":[]}"#;
        assert!(claim_check(&p(fits), &cfg, 1000.0).is_some());
        // nbf: refused before nbf-30
        let nbf = r#"{"iss":"iss","aud":"aud","sub":"s","exp":1200,"iat":1000,"nbf":1100,"grants":[]}"#;
        assert!(claim_check(&p(nbf), &cfg, 1069.0).is_none());
        assert!(claim_check(&p(nbf), &cfg, 1070.0).is_some());
        // time claims must be finite numbers >= 0
        let neg = r#"{"iss":"iss","aud":"aud","sub":"s","exp":-1,"iat":1000,"grants":[]}"#;
        assert!(claim_check(&p(neg), &cfg, 1000.0).is_none());
        let str_exp = r#"{"iss":"iss","aud":"aud","sub":"s","exp":"1030","iat":1000,"grants":[]}"#;
        assert!(claim_check(&p(str_exp), &cfg, 1000.0).is_none());
    }

    #[test]
    fn aud_forms() {
        let cfg = Config {
            port: 0,
            issuer: "iss".into(),
            audience: "aud".into(),
            jwks_url: String::new(),
            clock_file: String::new(),
        };
        let p = |s: &str| -> Map<String, Value> {
            serde_json::from_str::<Map<String, Value>>(s).unwrap()
        };
        assert!(claim_check(
            &p(r#"{"iss":"iss","aud":["x","aud"],"sub":"s","exp":1030,"iat":1000,"grants":[]}"#),
            &cfg,
            1000.0
        )
        .is_some());
        assert!(claim_check(
            &p(r#"{"iss":"iss","aud":["x"],"sub":"s","exp":1030,"iat":1000,"grants":[]}"#),
            &cfg,
            1000.0
        )
        .is_none());
        assert!(claim_check(
            &p(r#"{"iss":"iss","aud":["x",5],"sub":"s","exp":1030,"iat":1000,"grants":[]}"#),
            &cfg,
            1000.0
        )
        .is_none());
    }

    #[test]
    fn grant_shape_and_match() {
        let cfg = Config {
            port: 0,
            issuer: "iss".into(),
            audience: "aud".into(),
            jwks_url: String::new(),
            clock_file: String::new(),
        };
        let p = |s: &str| -> Map<String, Value> {
            serde_json::from_str::<Map<String, Value>>(s).unwrap()
        };
        let ok = r#"{"iss":"iss","aud":"aud","sub":"s","exp":1030,"iat":1000,"grants":[{"action":"a","camera":"c"}]}"#;
        let g = &p(ok);
        assert!(claim_check(g, &cfg, 1000.0).is_some());
        assert!(grants_match(g, "a", "c"));
        assert!(!grants_match(g, "a", "other"));
        assert!(!grants_match(g, "b", "c"));
        let star = r#"{"iss":"iss","aud":"aud","sub":"s","exp":1030,"iat":1000,"grants":[{"action":"a","camera":"*"}]}"#;
        assert!(grants_match(&p(star), "a", "anywhere"));
        // exactly action and camera
        let extra = r#"{"iss":"iss","aud":"aud","sub":"s","exp":1030,"iat":1000,"grants":[{"action":"a","camera":"c","x":1}]}"#;
        assert!(claim_check(&p(extra), &cfg, 1000.0).is_none());
        let missing = r#"{"iss":"iss","aud":"aud","sub":"s","exp":1030,"iat":1000,"grants":[{"action":"a"}]}"#;
        assert!(claim_check(&p(missing), &cfg, 1000.0).is_none());
        let nonstr = r#"{"iss":"iss","aud":"aud","sub":"s","exp":1030,"iat":1000,"grants":[{"action":1,"camera":"c"}]}"#;
        assert!(claim_check(&p(nonstr), &cfg, 1000.0).is_none());
        let notarr = r#"{"iss":"iss","aud":"aud","sub":"s","exp":1030,"iat":1000,"grants":{"action":"a","camera":"c"}}"#;
        assert!(claim_check(&p(notarr), &cfg, 1000.0).is_none());
    }

    #[test]
    fn rsa_size_rule() {
        // 2048-bit and 1024-bit moduli as big-endian bytes (JWK n form)
        let n2048 = vec![0x80u8; 256];
        assert_eq!(bit_len_be(&n2048), 2048);
        let n1024 = vec![0x80u8; 128];
        assert_eq!(bit_len_be(&n1024), 1024);
        // leading zero byte: 2047 bits -> below 2048
        let mut n2047 = vec![0u8; 256];
        n2047[1] = 0xff;
        assert!(bit_len_be(&n2047) < 2048);
    }
}
