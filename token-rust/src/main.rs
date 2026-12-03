#![allow(dead_code)]

mod http;
mod json;

use json::Json;
use ring::signature;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};

const MAX_TOKEN: usize = 8192;
const MAX_JWKS: usize = 256 * 1024;
const SKEW: f64 = 30.0;
const MAX_LIFETIME: f64 = 3600.0;
const REFRESH_OK: Duration = Duration::from_secs(5);
const REFRESH_RETRY: Duration = Duration::from_secs(1);
const FETCH_TIMEOUT: Duration = Duration::from_secs(2);
const STALE_AFTER: Duration = Duration::from_secs(20);
const ON_DEMAND_GAP: Duration = Duration::from_secs(1);
const CLIENT_TIMEOUT: Duration = Duration::from_secs(10);

// ------------------------------------------------------------------ keys

#[derive(Clone, Copy, PartialEq, Eq)]
enum Alg {
    Rs256,
    Es256,
    EdDsa,
}

impl Alg {
    fn name(self) -> &'static str {
        match self {
            Alg::Rs256 => "RS256",
            Alg::Es256 => "ES256",
            Alg::EdDsa => "EdDSA",
        }
    }
}

enum KeyMat {
    Rsa { n: Vec<u8>, e: Vec<u8> },
    Ec(Vec<u8>),
    Ed(Vec<u8>),
}

struct Jwk {
    alg: Option<String>,
    mat: KeyMat,
}

/// kid -> usable key, or None when the kid is present but unusable
/// (duplicated or malformed).
type KeyMap = HashMap<String, Option<Arc<Jwk>>>;

struct KeyState {
    keys: Arc<KeyMap>,
    last_good: Option<Instant>,
}

struct FetchMeta {
    last_on_demand: Option<Instant>,
    /// Start time of the most recently completed fetch (good or bad).
    last_done_start: Option<Instant>,
}

struct Shared {
    issuer: Option<String>,
    audience: Option<String>,
    clock_file: Option<String>,
    jwks: Option<http::Url>,
    state: RwLock<KeyState>,
    fetch: tokio::sync::Mutex<FetchMeta>,
}

/// Strict, canonical base64url without padding.
fn b64d(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if b.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(b.len() * 3 / 4 + 1);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &c in b {
        let v: u32 = (match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        }) as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1u32 << bits) - 1;
        }
    }
    if acc != 0 {
        // unused trailing bits must be zero
        return None;
    }
    Some(out)
}

fn strip_zeros(mut v: Vec<u8>) -> Vec<u8> {
    let k = v.iter().take_while(|&&b| b == 0).count();
    v.drain(..k);
    v
}

fn parse_jwk(v: &Json) -> Option<Jwk> {
    if !matches!(v, Json::Obj(_)) || json::has_dup(v) {
        return None;
    }
    let alg = match v.get("alg") {
        None => None,
        Some(Json::Str(s)) => Some(s.clone()),
        Some(_) => return None,
    };
    match v.get("use") {
        None => {}
        Some(Json::Str(s)) if s.as_str() == "sig" => {}
        Some(_) => return None,
    }
    let kty = v.get("kty")?.as_str()?;
    let mat = match kty {
        "RSA" => {
            let n = strip_zeros(b64d(v.get("n")?.as_str()?)?);
            let e = strip_zeros(b64d(v.get("e")?.as_str()?)?);
            if n.is_empty() || e.is_empty() {
                return None;
            }
            let bits = (n.len() - 1) * 8 + (8 - n[0].leading_zeros() as usize);
            if bits < 2048 {
                return None;
            }
            KeyMat::Rsa { n, e }
        }
        "EC" => {
            if v.get("crv")?.as_str()? != "P-256" {
                return None;
            }
            let x = b64d(v.get("x")?.as_str()?)?;
            let y = b64d(v.get("y")?.as_str()?)?;
            if x.len() != 32 || y.len() != 32 {
                return None;
            }
            let mut p = Vec::with_capacity(65);
            p.push(4u8);
            p.extend_from_slice(&x);
            p.extend_from_slice(&y);
            KeyMat::Ec(p)
        }
        "OKP" => {
            if v.get("crv")?.as_str()? != "Ed25519" {
                return None;
            }
            let x = b64d(v.get("x")?.as_str()?)?;
            if x.len() != 32 {
                return None;
            }
            KeyMat::Ed(x)
        }
        _ => return None,
    };
    Some(Jwk { alg, mat })
}

fn parse_jwks(body: &[u8]) -> Option<KeyMap> {
    if body.len() > MAX_JWKS {
        return None;
    }
    let s = std::str::from_utf8(body).ok()?;
    let v = json::parse(s)?;
    let top = match &v {
        Json::Obj(m) => m,
        _ => return None,
    };
    let mut seen: HashSet<&str> = HashSet::new();
    for (k, _) in top {
        if !seen.insert(k.as_str()) {
            return None;
        }
    }
    let arr = match v.get("keys")? {
        Json::Arr(a) => a,
        _ => return None,
    };
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut map: KeyMap = HashMap::new();
    for item in arr {
        if !matches!(item, Json::Obj(_)) {
            continue;
        }
        let kid = match item.get("kid") {
            Some(Json::Str(k)) if !k.is_empty() => k.clone(),
            _ => continue,
        };
        *counts.entry(kid.clone()).or_insert(0) += 1;
        map.insert(kid, parse_jwk(item).map(Arc::new));
    }
    for (kid, c) in counts {
        if c > 1 {
            map.insert(kid, None);
        }
    }
    Some(map)
}

impl Shared {
    fn stale(&self) -> bool {
        let g = self.state.read().unwrap_or_else(|e| e.into_inner());
        match g.last_good {
            None => true,
            Some(t) => t.elapsed() >= STALE_AFTER,
        }
    }

    /// None: kid absent. Some(None): present but unusable.
    fn lookup_now(&self, kid: &str) -> Option<Option<Arc<Jwk>>> {
        let keys = {
            let g = self.state.read().unwrap_or_else(|e| e.into_inner());
            g.keys.clone()
        };
        keys.get(kid).cloned()
    }

    async fn fetch_once(&self, m: &mut FetchMeta) -> bool {
        let start = Instant::now();
        let body = match &self.jwks {
            Some(u) => match tokio::time::timeout(FETCH_TIMEOUT, http::http_get(u, MAX_JWKS)).await {
                Ok(Ok(b)) => Some(b),
                _ => None,
            },
            None => None,
        };
        let parsed = body.and_then(|b| parse_jwks(&b));
        let ok = parsed.is_some();
        if let Some(map) = parsed {
            let mut g = self.state.write().unwrap_or_else(|e| e.into_inner());
            g.keys = Arc::new(map);
            g.last_good = Some(Instant::now());
        }
        m.last_done_start = Some(start);
        ok
    }

    /// Find the key for `kid`; an unknown kid triggers (rate-limited) fetch.
    async fn lookup(&self, kid: &str) -> Option<Arc<Jwk>> {
        let t0 = Instant::now();
        if let Some(k) = self.lookup_now(kid) {
            return k;
        }
        let mut m = self.fetch.lock().await;
        if let Some(k) = self.lookup_now(kid) {
            return k;
        }
        if let Some(s) = m.last_done_start {
            if s >= t0 {
                // A fetch begun after this check arrived has already finished.
                return None;
            }
        }
        if let Some(l) = m.last_on_demand {
            let next = l + ON_DEMAND_GAP;
            if Instant::now() < next {
                tokio::time::sleep_until(tokio::time::Instant::from_std(next)).await;
            }
        }
        m.last_on_demand = Some(Instant::now());
        self.fetch_once(&mut m).await;
        drop(m);
        self.lookup_now(kid).flatten()
    }
}

async fn refresher(sh: Arc<Shared>) {
    loop {
        let start = Instant::now();
        let ok = {
            let mut m = sh.fetch.lock().await;
            sh.fetch_once(&mut m).await
        };
        let next = start + if ok { REFRESH_OK } else { REFRESH_RETRY };
        tokio::time::sleep_until(tokio::time::Instant::from_std(next)).await;
    }
}

// ----------------------------------------------------------------- token

struct Parsed<'a> {
    alg: Alg,
    kid: String,
    signing_input: &'a str,
    sig: Vec<u8>,
    sub: String,
    grants: Vec<(String, String)>,
}

fn decode_obj(seg: &str) -> Option<Json> {
    let raw = b64d(seg)?;
    let s = std::str::from_utf8(&raw).ok()?;
    let v = json::parse(s)?;
    if !matches!(v, Json::Obj(_)) || json::has_dup(&v) {
        return None;
    }
    Some(v)
}

fn num(v: &Json) -> Option<f64> {
    match v {
        Json::Num(n) if n.is_finite() && *n >= 0.0 => Some(*n),
        _ => None,
    }
}

fn parse_token<'a>(tok: &'a str, now: i64, sh: &Shared) -> Option<Parsed<'a>> {
    if tok.is_empty() || tok.len() > MAX_TOKEN {
        return None;
    }
    let mut parts = tok.split('.');
    let h = parts.next()?;
    let p = parts.next()?;
    let s = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let header = decode_obj(h)?;
    let payload = decode_obj(p)?;
    let sig = b64d(s)?;

    // header
    let alg = match header.get("alg")?.as_str()? {
        "RS256" => Alg::Rs256,
        "ES256" => Alg::Es256,
        "EdDSA" => Alg::EdDsa,
        _ => return None,
    };
    if !header.get("typ")?.as_str()?.eq_ignore_ascii_case("at+jwt") {
        return None;
    }
    let kid = header.get("kid")?.as_str()?;
    if kid.is_empty() {
        return None;
    }
    if header.get("crit").is_some() {
        return None;
    }

    // payload
    let iss = payload.get("iss")?.as_str()?;
    if Some(iss) != sh.issuer.as_deref() {
        return None;
    }
    let audience = sh.audience.as_deref()?;
    let aud_ok = match payload.get("aud")? {
        Json::Str(a) => a.as_str() == audience,
        Json::Arr(list) => {
            let mut found = false;
            for a in list {
                match a {
                    Json::Str(x) => {
                        if x.as_str() == audience {
                            found = true;
                        }
                    }
                    _ => return None,
                }
            }
            found
        }
        _ => false,
    };
    if !aud_ok {
        return None;
    }
    let sub = payload.get("sub")?.as_str()?;
    if sub.is_empty() {
        return None;
    }
    let exp = num(payload.get("exp")?)?;
    let iat = num(payload.get("iat")?)?;
    let nbf = match payload.get("nbf") {
        None => None,
        Some(v) => Some(num(v)?),
    };
    let nowf = now as f64;
    if nowf >= exp + SKEW {
        return None;
    }
    if let Some(nbf) = nbf {
        if nowf < nbf - SKEW {
            return None;
        }
    }
    if iat > nowf + SKEW {
        return None;
    }
    if exp - iat > MAX_LIFETIME {
        return None;
    }
    let mut grants = Vec::new();
    match payload.get("grants")? {
        Json::Arr(list) => {
            for g in list {
                match g {
                    Json::Obj(m) if m.len() == 2 => {
                        let a = g.get("action")?.as_str()?;
                        let c = g.get("camera")?.as_str()?;
                        grants.push((a.to_string(), c.to_string()));
                    }
                    _ => return None,
                }
            }
        }
        _ => return None,
    }

    Some(Parsed {
        alg,
        kid: kid.to_string(),
        signing_input: &tok[..h.len() + 1 + p.len()],
        sig,
        sub: sub.to_string(),
        grants,
    })
}

fn verify(key: &Jwk, t: &Parsed) -> bool {
    if let Some(a) = &key.alg {
        if a.as_str() != t.alg.name() {
            return false;
        }
    }
    let msg = t.signing_input.as_bytes();
    let sig = t.sig.as_slice();
    match (t.alg, &key.mat) {
        (Alg::Rs256, KeyMat::Rsa { n, e }) => signature::RsaPublicKeyComponents {
            n: n.as_slice(),
            e: e.as_slice(),
        }
        .verify(&signature::RSA_PKCS1_2048_8192_SHA256, msg, sig)
        .is_ok(),
        (Alg::Es256, KeyMat::Ec(p)) => {
            signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, p.as_slice())
                .verify(msg, sig)
                .is_ok()
        }
        (Alg::EdDsa, KeyMat::Ed(x)) => {
            signature::UnparsedPublicKey::new(&signature::ED25519, x.as_slice())
                .verify(msg, sig)
                .is_ok()
        }
        _ => false,
    }
}

fn read_clock(sh: &Shared) -> Option<i64> {
    let path = sh.clock_file.as_ref()?;
    let s = std::fs::read_to_string(path).ok()?;
    let t = s.trim();
    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    t.parse::<i64>().ok()
}

fn empty(code: u16) -> (u16, String) {
    (code, "{}".to_string())
}

async fn check(sh: &Shared, token: &str, action: &str, camera: &str) -> (u16, String) {
    let now = match read_clock(sh) {
        Some(n) => n,
        None => return empty(503),
    };
    if sh.stale() {
        return empty(503);
    }
    let t = match parse_token(token, now, sh) {
        Some(t) => t,
        None => return empty(401),
    };
    let key = sh.lookup(&t.kid).await;
    if sh.stale() {
        return empty(503);
    }
    let key = match key {
        Some(k) => k,
        None => return empty(401),
    };
    if !verify(&key, &t) {
        return empty(401);
    }
    let allowed = t
        .grants
        .iter()
        .any(|(a, c)| a.as_str() == action && (c.as_str() == camera || c.as_str() == "*"));
    if allowed {
        (200, format!("{{\"sub\":{}}}", json::quote(&t.sub)))
    } else {
        empty(403)
    }
}

// ------------------------------------------------------------------ http

fn parse_body(b: &[u8]) -> Option<(String, String, String)> {
    let s = std::str::from_utf8(b).ok()?;
    let v = json::parse(s)?;
    if !matches!(v, Json::Obj(_)) || json::has_dup(&v) {
        return None;
    }
    Some((
        v.get("token")?.as_str()?.to_string(),
        v.get("action")?.as_str()?.to_string(),
        v.get("camera")?.as_str()?.to_string(),
    ))
}

async fn route(sh: &Shared, req: &http::Request) -> (u16, String) {
    let path = req.target.split('?').next().unwrap_or("");
    if path != "/check" {
        return empty(404);
    }
    if req.method != "POST" {
        return empty(405);
    }
    let (token, action, camera) = match parse_body(&req.body) {
        Some(b) => b,
        None => return empty(400),
    };
    check(sh, &token, &action, &camera).await
}

async fn serve(stream: TcpStream, sh: Arc<Shared>) {
    let _ = stream.set_nodelay(true);
    let mut c = http::Conn::new(stream);
    loop {
        let req = match tokio::time::timeout(CLIENT_TIMEOUT, http::read_request(&mut c)).await {
            Err(_) => return,
            Ok(Ok(None)) => return,
            Ok(Err(())) => {
                let _ = tokio::time::timeout(
                    CLIENT_TIMEOUT,
                    http::write_response(&mut c, 400, "{}", false),
                )
                .await;
                return;
            }
            Ok(Ok(Some(r))) => r,
        };
        let (code, body) = route(&sh, &req).await;
        let keep = req.keep_alive;
        match tokio::time::timeout(CLIENT_TIMEOUT, http::write_response(&mut c, code, &body, keep))
            .await
        {
            Ok(Ok(())) => {}
            _ => return,
        }
        if !keep {
            return;
        }
    }
}

#[tokio::main]
async fn main() {
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.trim().parse().ok())
        .unwrap_or(8080);
    let jwks = std::env::var("JWKS_URL").ok().and_then(|u| http::parse_url(&u));
    if jwks.is_none() {
        eprintln!("warning: JWKS_URL missing or not an http URL; every check will be 503");
    }
    let sh = Arc::new(Shared {
        issuer: std::env::var("ISSUER").ok(),
        audience: std::env::var("AUDIENCE").ok(),
        clock_file: std::env::var("CLOCK_FILE").ok(),
        jwks,
        state: RwLock::new(KeyState {
            keys: Arc::new(HashMap::new()),
            last_good: None,
        }),
        fetch: tokio::sync::Mutex::new(FetchMeta {
            last_on_demand: None,
            last_done_start: None,
        }),
    });
    let listener = match TcpListener::bind(("127.0.0.1", port)).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("cannot listen on 127.0.0.1:{}: {}", port, e);
            std::process::exit(1);
        }
    };
    tokio::spawn(refresher(sh.clone()));
    loop {
        match listener.accept().await {
            Ok((s, _)) => {
                let sh = sh.clone();
                tokio::spawn(async move {
                    serve(s, sh).await;
                });
            }
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }
}
