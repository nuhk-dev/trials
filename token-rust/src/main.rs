mod json;

use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::header::{HeaderValue, ALLOW, CONTENT_TYPE};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use ring::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};
use tokio::net::TcpListener;
use tokio::sync::{watch, Notify};
use tokio::time::Instant;

use json::{has_dups, Json};

const MAX_TOKEN: usize = 8192;
const MAX_JWKS: usize = 256 * 1024;
const MAX_BODY: usize = 64 * 1024;
const SKEW: f64 = 30.0;
const MAX_LIFETIME: f64 = 3600.0;
const FETCH_TIMEOUT: Duration = Duration::from_secs(2);
const REFRESH_OK: Duration = Duration::from_secs(5);
const REFRESH_FAIL: Duration = Duration::from_secs(1);
const MIN_FETCH_GAP: Duration = Duration::from_secs(1);
const STALE_AFTER: Duration = Duration::from_secs(20);
const UNKNOWN_KID_WAIT: Duration = Duration::from_millis(4000);
const BODY_TIMEOUT: Duration = Duration::from_secs(10);
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);

// ---------------------------------------------------------------- keys

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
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

enum Material {
    Rsa { n: Vec<u8>, e: Vec<u8> },
    Ec { point: Vec<u8> },
    Ed { x: Vec<u8> },
}

struct Jwk {
    alg: Option<String>,
    mat: Material,
}

enum Entry {
    Usable(Jwk),
    Unusable,
}

type KeyMap = HashMap<String, Entry>;

/// Canonical base64url without padding: unused trailing bits must be zero.
fn b64url_decode(s: &[u8]) -> Option<Vec<u8>> {
    if s.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() * 3 / 4 + 1);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &c in s {
        let v: u32 = match c {
            b'A'..=b'Z' => (c - b'A') as u32,
            b'a'..=b'z' => (c - b'a') as u32 + 26,
            b'0'..=b'9' => (c - b'0') as u32 + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1u32 << bits) - 1;
        }
    }
    if acc != 0 {
        return None;
    }
    Some(out)
}

fn strip_zeros(v: Vec<u8>) -> Vec<u8> {
    let i = v.iter().position(|&b| b != 0).unwrap_or(v.len());
    v[i..].to_vec()
}

fn b64_member(k: &Json, name: &str) -> Option<Vec<u8>> {
    match k.get(name)? {
        Json::Str(s) => b64url_decode(s.as_bytes()),
        _ => None,
    }
}

fn str_member<'a>(k: &'a Json, name: &str) -> Option<&'a str> {
    match k.get(name)? {
        Json::Str(s) => Some(s.as_str()),
        _ => None,
    }
}

fn parse_key(k: &Json) -> Option<Jwk> {
    if !matches!(k, Json::Obj(_)) || has_dups(k) {
        return None;
    }
    if let Some(u) = k.get("use") {
        match u {
            Json::Str(s) if s == "sig" => {}
            _ => return None,
        }
    }
    let alg = match k.get("alg") {
        None => None,
        Some(Json::Str(s)) => Some(s.clone()),
        Some(_) => return None,
    };
    let mat = match str_member(k, "kty")? {
        "RSA" => {
            let n = strip_zeros(b64_member(k, "n")?);
            let e = strip_zeros(b64_member(k, "e")?);
            if n.is_empty() || e.is_empty() {
                return None;
            }
            let bits = (n.len() - 1) * 8 + (8 - n[0].leading_zeros() as usize);
            if bits < 2048 || bits > 8192 {
                return None;
            }
            Material::Rsa { n, e }
        }
        "EC" => {
            if str_member(k, "crv")? != "P-256" {
                return None;
            }
            let x = b64_member(k, "x")?;
            let y = b64_member(k, "y")?;
            if x.len() != 32 || y.len() != 32 {
                return None;
            }
            let mut point = Vec::with_capacity(65);
            point.push(4u8);
            point.extend_from_slice(&x);
            point.extend_from_slice(&y);
            Material::Ec { point }
        }
        "OKP" => {
            if str_member(k, "crv")? != "Ed25519" {
                return None;
            }
            let x = b64_member(k, "x")?;
            if x.len() != 32 {
                return None;
            }
            Material::Ed { x }
        }
        _ => return None,
    };
    Some(Jwk { alg, mat })
}

/// A valid key set is a JSON object (no repeated top-level names) with a
/// `keys` array. Bad keys become unusable; repeated kids become unusable.
fn parse_jwks(text: &str) -> Option<KeyMap> {
    let root = json::parse(text)?;
    let members = match &root {
        Json::Obj(m) => m,
        _ => return None,
    };
    let mut names: HashSet<&str> = HashSet::new();
    for (k, _) in members {
        if !names.insert(k.as_str()) {
            return None;
        }
    }
    let keys = match root.get("keys")? {
        Json::Arr(a) => a,
        _ => return None,
    };
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut parsed: HashMap<String, Option<Jwk>> = HashMap::new();
    for k in keys {
        let kid = match k.get("kid") {
            Some(Json::Str(s)) if !s.is_empty() => s.clone(),
            _ => continue,
        };
        *counts.entry(kid.clone()).or_insert(0) += 1;
        parsed.insert(kid, parse_key(k));
    }
    let mut map = KeyMap::new();
    for (kid, jwk) in parsed {
        let dup = counts.get(&kid).copied().unwrap_or(0) > 1;
        let entry = match jwk {
            Some(j) if !dup => Entry::Usable(j),
            _ => Entry::Unusable,
        };
        map.insert(kid, entry);
    }
    Some(map)
}

fn verify(alg: Alg, key: &Jwk, msg: &[u8], sig: &[u8]) -> bool {
    if let Some(a) = &key.alg {
        if a.as_str() != alg.name() {
            return false;
        }
    }
    match (alg, &key.mat) {
        (Alg::Rs256, Material::Rsa { n, e }) => RsaPublicKeyComponents {
            n: n.as_slice(),
            e: e.as_slice(),
        }
        .verify(&signature::RSA_PKCS1_2048_8192_SHA256, msg, sig)
        .is_ok(),
        (Alg::Es256, Material::Ec { point }) => {
            sig.len() == 64
                && UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point.as_slice())
                    .verify(msg, sig)
                    .is_ok()
        }
        (Alg::EdDsa, Material::Ed { x }) => {
            sig.len() == 64
                && UnparsedPublicKey::new(&signature::ED25519, x.as_slice())
                    .verify(msg, sig)
                    .is_ok()
        }
        _ => false,
    }
}

// ---------------------------------------------------------------- tokens

struct Parsed {
    alg: Alg,
    kid: String,
    signed_len: usize,
    sig: Vec<u8>,
    payload: Json,
}

fn parse_json_object(bytes: &[u8]) -> Option<Json> {
    let s = std::str::from_utf8(bytes).ok()?;
    let v = json::parse(s)?;
    if !matches!(v, Json::Obj(_)) || has_dups(&v) {
        return None;
    }
    Some(v)
}

fn parse_token(token: &str) -> Option<Parsed> {
    if token.len() > MAX_TOKEN {
        return None;
    }
    let mut parts = token.split('.');
    let h = parts.next()?;
    let p = parts.next()?;
    let s = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let hb = b64url_decode(h.as_bytes())?;
    let pb = b64url_decode(p.as_bytes())?;
    let sig = b64url_decode(s.as_bytes())?;
    let header = parse_json_object(&hb)?;
    let payload = parse_json_object(&pb)?;

    let alg = match str_member(&header, "alg")? {
        "RS256" => Alg::Rs256,
        "ES256" => Alg::Es256,
        "EdDSA" => Alg::EdDsa,
        _ => return None,
    };
    if !str_member(&header, "typ")?.eq_ignore_ascii_case("at+jwt") {
        return None;
    }
    let kid = str_member(&header, "kid")?;
    if kid.is_empty() {
        return None;
    }
    if header.get("crit").is_some() {
        return None;
    }
    Some(Parsed {
        alg,
        kid: kid.to_string(),
        signed_len: h.len() + 1 + p.len(),
        sig,
        payload,
    })
}

struct Claims {
    sub: String,
    grants: Vec<(String, String)>,
}

fn time_num(v: Option<&Json>) -> Option<f64> {
    match v? {
        Json::Num(f) if f.is_finite() && *f >= 0.0 => Some(*f),
        _ => None,
    }
}

fn check_claims(p: &Json, now: i64, issuer: Option<&str>, audience: Option<&str>) -> Option<Claims> {
    let issuer = issuer?;
    let audience = audience?;
    if str_member(p, "iss")? != issuer {
        return None;
    }
    match p.get("aud")? {
        Json::Str(s) => {
            if s.as_str() != audience {
                return None;
            }
        }
        Json::Arr(a) => {
            let mut found = false;
            for x in a {
                match x {
                    Json::Str(s) => {
                        if s.as_str() == audience {
                            found = true;
                        }
                    }
                    _ => return None,
                }
            }
            if !found {
                return None;
            }
        }
        _ => return None,
    }
    let sub = str_member(p, "sub")?;
    if sub.is_empty() {
        return None;
    }

    let exp = time_num(p.get("exp"))?;
    let iat = time_num(p.get("iat"))?;
    let nbf = match p.get("nbf") {
        None => None,
        Some(v) => Some(time_num(Some(v))?),
    };
    let now = now as f64;
    if now >= exp + SKEW {
        return None;
    }
    if let Some(n) = nbf {
        if now < n - SKEW {
            return None;
        }
    }
    if iat > now + SKEW {
        return None;
    }
    if exp - iat > MAX_LIFETIME {
        return None;
    }

    let list = match p.get("grants")? {
        Json::Arr(a) => a,
        _ => return None,
    };
    let mut grants = Vec::with_capacity(list.len());
    for g in list {
        match g {
            Json::Obj(m) if m.len() == 2 => {
                let action = str_member(g, "action")?;
                let camera = str_member(g, "camera")?;
                grants.push((action.to_string(), camera.to_string()));
            }
            _ => return None,
        }
    }
    Some(Claims {
        sub: sub.to_string(),
        grants,
    })
}

fn read_clock(path: Option<&str>) -> Option<i64> {
    let s = std::fs::read_to_string(path?).ok()?;
    let t = s.trim();
    let digits = t.strip_prefix('-').unwrap_or(t);
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    t.parse::<i64>().ok()
}

fn json_str(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

// ---------------------------------------------------------------- shared state

struct KeyState {
    map: Arc<KeyMap>,
    last_good: Option<Instant>,
}

struct Shared {
    issuer: Option<String>,
    audience: Option<String>,
    clock_file: Option<String>,
    keys: RwLock<KeyState>,
    notify: Notify,
    started: AtomicU64,
    done: watch::Sender<u64>,
}

fn empty() -> String {
    "{}".to_string()
}

impl Shared {
    /// Current key map and whether it is fresh enough to use.
    fn snapshot(&self) -> (Arc<KeyMap>, bool) {
        let g = self.keys.read().unwrap_or_else(|e| e.into_inner());
        let fresh = match g.last_good {
            Some(t) => t.elapsed() <= STALE_AFTER,
            None => false,
        };
        (g.map.clone(), fresh)
    }

    /// Ask the fetcher for a fetch that starts after now, and wait for it.
    async fn refresh_now(&self) {
        let mut rx = self.done.subscribe();
        let target = self.started.load(Ordering::SeqCst) + 1;
        self.notify.notify_one();
        let _ = tokio::time::timeout(UNKNOWN_KID_WAIT, async move {
            let _ = rx.wait_for(|v| *v >= target).await.map(|_| ());
        })
        .await;
    }

    async fn check(&self, token: &str, action: &str, camera: &str) -> (u16, String) {
        let now = match read_clock(self.clock_file.as_deref()) {
            Some(n) => n,
            None => return (503, empty()),
        };
        let (mut keys, fresh) = self.snapshot();
        if !fresh {
            return (503, empty());
        }
        let tok = match parse_token(token) {
            Some(t) => t,
            None => return (401, empty()),
        };
        let claims = match check_claims(
            &tok.payload,
            now,
            self.issuer.as_deref(),
            self.audience.as_deref(),
        ) {
            Some(c) => c,
            None => return (401, empty()),
        };
        if !keys.contains_key(tok.kid.as_str()) {
            self.refresh_now().await;
            let (k2, fresh2) = self.snapshot();
            if !fresh2 {
                return (503, empty());
            }
            keys = k2;
        }
        let key = match keys.get(tok.kid.as_str()) {
            Some(Entry::Usable(k)) => k,
            _ => return (401, empty()),
        };
        let msg = &token.as_bytes()[..tok.signed_len];
        if !verify(tok.alg, key, msg, &tok.sig) {
            return (401, empty());
        }
        let allowed = claims
            .grants
            .iter()
            .any(|(a, c)| a.as_str() == action && (c.as_str() == camera || c.as_str() == "*"));
        if allowed {
            (200, format!("{{\"sub\":{}}}", json_str(&claims.sub)))
        } else {
            (403, empty())
        }
    }
}

// ---------------------------------------------------------------- fetching

async fn fetch_body(client: &reqwest::Client, url: &str) -> Option<Vec<u8>> {
    let mut resp = client.get(url).send().await.ok()?;
    if resp.status().as_u16() != 200 {
        return None;
    }
    if let Some(len) = resp.content_length() {
        if len > MAX_JWKS as u64 {
            return None;
        }
    }
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = resp.chunk().await.ok()? {
        if buf.len() + chunk.len() > MAX_JWKS {
            return None;
        }
        buf.extend_from_slice(&chunk);
    }
    Some(buf)
}

async fn fetch_jwks(client: &reqwest::Client, url: &str) -> Option<KeyMap> {
    let buf = tokio::time::timeout(FETCH_TIMEOUT, fetch_body(client, url))
        .await
        .ok()??;
    let text = std::str::from_utf8(&buf).ok()?;
    parse_jwks(text)
}

async fn fetcher(sh: Arc<Shared>, client: reqwest::Client, url: Option<String>) {
    let mut next = Instant::now();
    let mut last_start: Option<Instant> = None;
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(next) => {}
            _ = sh.notify.notified() => {}
        }
        if let Some(ls) = last_start {
            let earliest = ls + MIN_FETCH_GAP;
            if Instant::now() < earliest {
                tokio::time::sleep_until(earliest).await;
            }
        }
        let start = Instant::now();
        last_start = Some(start);
        let id = sh.started.fetch_add(1, Ordering::SeqCst) + 1;
        let result = match url.as_deref() {
            Some(u) => fetch_jwks(&client, u).await,
            None => None,
        };
        let ok = match result {
            Some(map) => {
                let mut g = sh.keys.write().unwrap_or_else(|e| e.into_inner());
                g.map = Arc::new(map);
                g.last_good = Some(Instant::now());
                true
            }
            None => false,
        };
        sh.done.send_replace(id);
        next = start + if ok { REFRESH_OK } else { REFRESH_FAIL };
    }
}

// ---------------------------------------------------------------- http

fn reply(code: u16, body: String) -> Response<Full<Bytes>> {
    let mut r = Response::new(Full::new(Bytes::from(body)));
    *r.status_mut() = StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    r.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    r
}

fn parse_body(b: &[u8]) -> Option<(String, String, String)> {
    let v = parse_json_object(b)?;
    match &v {
        Json::Obj(m) if m.len() == 3 => {}
        _ => return None,
    }
    let token = str_member(&v, "token")?.to_string();
    let action = str_member(&v, "action")?.to_string();
    let camera = str_member(&v, "camera")?.to_string();
    Some((token, action, camera))
}

async fn handle(sh: Arc<Shared>, req: Request<Incoming>) -> Response<Full<Bytes>> {
    if req.uri().path() != "/check" {
        return reply(404, empty());
    }
    if *req.method() != Method::POST {
        let mut r = reply(405, empty());
        r.headers_mut().insert(ALLOW, HeaderValue::from_static("POST"));
        return r;
    }
    let collected =
        tokio::time::timeout(BODY_TIMEOUT, Limited::new(req.into_body(), MAX_BODY).collect()).await;
    let body = match collected {
        Ok(Ok(c)) => c.to_bytes(),
        _ => return reply(400, empty()),
    };
    let (token, action, camera) = match parse_body(&body) {
        Some(x) => x,
        None => return reply(400, empty()),
    };
    let (code, out) = sh.check(&token, &action, &camera).await;
    reply(code, out)
}

#[tokio::main]
async fn main() {
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.trim().parse().ok())
        .expect("PORT must be a port number");
    let issuer = std::env::var("ISSUER").ok();
    let audience = std::env::var("AUDIENCE").ok();
    let jwks_url = std::env::var("JWKS_URL").ok();
    let clock_file = std::env::var("CLOCK_FILE").ok();

    let (done_tx, _done_rx) = watch::channel(0u64);
    let shared = Arc::new(Shared {
        issuer,
        audience,
        clock_file,
        keys: RwLock::new(KeyState {
            map: Arc::new(KeyMap::new()),
            last_good: None,
        }),
        notify: Notify::new(),
        started: AtomicU64::new(0),
        done: done_tx,
    });

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(FETCH_TIMEOUT)
        .connect_timeout(FETCH_TIMEOUT)
        .no_proxy()
        .pool_max_idle_per_host(0)
        .build()
        .expect("http client");

    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port)))
        .await
        .expect("bind");

    tokio::spawn(fetcher(shared.clone(), client, jwks_url));

    loop {
        let stream = match listener.accept().await {
            Ok((s, _)) => s,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let sh = shared.clone();
        tokio::spawn(async move {
            let svc = service_fn(move |req: Request<Incoming>| {
                let sh = sh.clone();
                async move { Ok::<_, Infallible>(handle(sh, req).await) }
            });
            let mut builder = http1::Builder::new();
            builder.timer(TokioTimer::new());
            builder.header_read_timeout(HEADER_TIMEOUT);
            let _ = builder.serve_connection(TokioIo::new(stream), svc).await;
        });
    }
}
