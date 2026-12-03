use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock, RwLockReadGuard};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::response::Response;
use axum::routing::any;
use axum::Router;
use ring::signature::{
    RsaPublicKeyComponents, UnparsedPublicKey, ECDSA_P256_SHA256_FIXED, ED25519,
    RSA_PKCS1_2048_8192_SHA256,
};
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use tokio::sync::{watch, Notify};
use tokio::time::{sleep_until, Instant};

const MAX_TOKEN: usize = 8192;
const MAX_JWKS: usize = 256 * 1024;
const MAX_BODY: usize = 1024 * 1024;
const FETCH_TIMEOUT: Duration = Duration::from_secs(2);
const REFRESH_OK: Duration = Duration::from_secs(4);
const REFRESH_FAIL: Duration = Duration::from_secs(1);
const STALE_AFTER: Duration = Duration::from_secs(20);
const DEMAND_GAP: Duration = Duration::from_secs(1);
const DEMAND_WAIT: Duration = Duration::from_secs(6);
const SKEW: f64 = 30.0;
const MAX_LIFETIME: f64 = 3600.0;

// ---------------------------------------------------------------------------
// Strict JSON value: rejects duplicate names at any depth and non-finite numbers.

#[derive(Debug, Clone)]
enum J {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<J>),
    Obj(Vec<(String, J)>),
}

struct JVisitor;

impl<'de> Visitor<'de> for JVisitor {
    type Value = J;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<J, E>
    where
        E: de::Error,
    {
        Ok(J::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<J, E>
    where
        E: de::Error,
    {
        Ok(J::Num(v as f64))
    }

    fn visit_u64<E>(self, v: u64) -> Result<J, E>
    where
        E: de::Error,
    {
        Ok(J::Num(v as f64))
    }

    fn visit_f64<E>(self, v: f64) -> Result<J, E>
    where
        E: de::Error,
    {
        if v.is_finite() {
            Ok(J::Num(v))
        } else {
            Err(E::custom("non-finite number"))
        }
    }

    fn visit_str<E>(self, v: &str) -> Result<J, E>
    where
        E: de::Error,
    {
        Ok(J::Str(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<J, E>
    where
        E: de::Error,
    {
        Ok(J::Str(v))
    }

    fn visit_unit<E>(self) -> Result<J, E>
    where
        E: de::Error,
    {
        Ok(J::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<J, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut out = Vec::new();
        while let Some(x) = seq.next_element::<J>()? {
            out.push(x);
        }
        Ok(J::Arr(out))
    }

    fn visit_map<A>(self, mut map: A) -> Result<J, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut out: Vec<(String, J)> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        while let Some(k) = map.next_key::<String>()? {
            if !seen.insert(k.clone()) {
                return Err(de::Error::custom("duplicate name"));
            }
            let v = map.next_value::<J>()?;
            out.push((k, v));
        }
        Ok(J::Obj(out))
    }
}

impl<'de> Deserialize<'de> for J {
    fn deserialize<D>(d: D) -> Result<J, D::Error>
    where
        D: Deserializer<'de>,
    {
        d.deserialize_any(JVisitor)
    }
}

fn parse_obj(bytes: &[u8]) -> Option<Vec<(String, J)>> {
    let s = std::str::from_utf8(bytes).ok()?;
    let v: J = serde_json::from_str(s).ok()?;
    match v {
        J::Obj(o) => Some(o),
        _ => None,
    }
}

fn get<'a>(o: &'a [(String, J)], k: &str) -> Option<&'a J> {
    o.iter().find(|(n, _)| n == k).map(|(_, v)| v)
}

fn as_str(j: &J) -> Option<&str> {
    match j {
        J::Str(s) => Some(s.as_str()),
        _ => None,
    }
}

fn as_time(j: &J) -> Option<f64> {
    match j {
        J::Num(n) if n.is_finite() && *n >= 0.0 => Some(*n),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Canonical base64url without padding.

fn b64url(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if b.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(b.len() * 3 / 4 + 1);
    let mut acc: u32 = 0;
    let mut nbits: u32 = 0;
    for &c in b {
        let v: u32 = match c {
            b'A'..=b'Z' => (c - b'A') as u32,
            b'a'..=b'z' => (c - b'a') as u32 + 26,
            b'0'..=b'9' => (c - b'0') as u32 + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        acc = (acc << 6) | v;
        nbits += 6;
        if nbits >= 8 {
            nbits -= 8;
            out.push(((acc >> nbits) & 0xff) as u8);
            acc &= (1u32 << nbits) - 1;
        }
    }
    if acc != 0 {
        // unused trailing bits must be zero
        return None;
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// Keys.

enum KeyMat {
    Rsa { n: Vec<u8>, e: Vec<u8> },
    Ec(Vec<u8>),
    Ed(Vec<u8>),
}

struct Key {
    mat: KeyMat,
    alg: Option<String>,
}

#[derive(Default)]
struct KeySet {
    // kid -> Some(usable key) or None (kid present but unusable)
    keys: HashMap<String, Option<Arc<Key>>>,
}

fn strip_zeros(v: Vec<u8>) -> Vec<u8> {
    let i = v.iter().position(|&b| b != 0).unwrap_or(v.len());
    v[i..].to_vec()
}

fn parse_key(v: &serde_json::Value) -> Option<Key> {
    use serde_json::Value;
    let o = v.as_object()?;
    let alg = match o.get("alg") {
        None => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return None,
    };
    match o.get("use") {
        None => {}
        Some(Value::String(s)) if s == "sig" => {}
        _ => return None,
    }
    let kty = o.get("kty")?.as_str()?;
    let mat = match kty {
        "RSA" => {
            let n = strip_zeros(b64url(o.get("n")?.as_str()?)?);
            let e = strip_zeros(b64url(o.get("e")?.as_str()?)?);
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
            if o.get("crv")?.as_str()? != "P-256" {
                return None;
            }
            let x = b64url(o.get("x")?.as_str()?)?;
            let y = b64url(o.get("y")?.as_str()?)?;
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
            if o.get("crv")?.as_str()? != "Ed25519" {
                return None;
            }
            let x = b64url(o.get("x")?.as_str()?)?;
            if x.len() != 32 {
                return None;
            }
            KeyMat::Ed(x)
        }
        _ => return None,
    };
    let own = match &mat {
        KeyMat::Rsa { .. } => "RS256",
        KeyMat::Ec(_) => "ES256",
        KeyMat::Ed(_) => "EdDSA",
    };
    if let Some(a) = &alg {
        if a != own {
            return None;
        }
    }
    Some(Key { mat, alg })
}

fn parse_jwks(bytes: &[u8]) -> Option<KeySet> {
    let v: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let keys = v.as_object()?.get("keys")?.as_array()?;
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut parsed: HashMap<String, Option<Key>> = HashMap::new();
    for k in keys {
        let kid = match k.get("kid").and_then(|x| x.as_str()) {
            Some(s) if !s.is_empty() => s.to_string(),
            _ => continue,
        };
        *counts.entry(kid.clone()).or_insert(0) += 1;
        parsed.insert(kid, parse_key(k));
    }
    let mut set = KeySet::default();
    for (kid, key) in parsed {
        let usable = if counts.get(&kid).copied() == Some(1) {
            key.map(Arc::new)
        } else {
            None
        };
        set.keys.insert(kid, usable);
    }
    Some(set)
}

fn verify(key: &Key, alg: &str, msg: &[u8], sig: &[u8]) -> bool {
    if let Some(a) = &key.alg {
        if a != alg {
            return false;
        }
    }
    match (alg, &key.mat) {
        ("RS256", KeyMat::Rsa { n, e }) => RsaPublicKeyComponents {
            n: n.as_slice(),
            e: e.as_slice(),
        }
        .verify(&RSA_PKCS1_2048_8192_SHA256, msg, sig)
        .is_ok(),
        ("ES256", KeyMat::Ec(p)) => {
            if sig.len() != 64 {
                return false;
            }
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, p.as_slice())
                .verify(msg, sig)
                .is_ok()
        }
        ("EdDSA", KeyMat::Ed(x)) => {
            if sig.len() != 64 {
                return false;
            }
            UnparsedPublicKey::new(&ED25519, x.as_slice())
                .verify(msg, sig)
                .is_ok()
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Application state.

struct Store {
    set: Arc<KeySet>,
    last_good: Option<Instant>,
    applied_seq: u64,
}

struct App {
    issuer: Option<String>,
    audience: Option<String>,
    clock_file: Option<String>,
    jwks_url: String,
    client: reqwest::Client,
    store: RwLock<Store>,
    fetch_seq: AtomicU64,
    demand_notify: Notify,
    demand_started: AtomicU64,
    demand_done: watch::Sender<u64>,
}

enum Lookup {
    Found(Arc<Key>),
    Unusable,
    Missing,
}

impl App {
    fn read_store(&self) -> RwLockReadGuard<'_, Store> {
        self.store.read().unwrap_or_else(|e| e.into_inner())
    }

    fn fresh(&self) -> bool {
        let st = self.read_store();
        match st.last_good {
            Some(t) => t.elapsed() < STALE_AFTER,
            None => false,
        }
    }

    fn lookup(&self, kid: &str) -> Lookup {
        let st = self.read_store();
        match st.set.keys.get(kid) {
            Some(Some(k)) => Lookup::Found(k.clone()),
            Some(None) => Lookup::Unusable,
            None => Lookup::Missing,
        }
    }

    async fn fetch_raw(&self) -> Option<Vec<u8>> {
        let mut resp = self.client.get(self.jwks_url.as_str()).send().await.ok()?;
        if resp.status().as_u16() != 200 {
            return None;
        }
        if let Some(len) = resp.content_length() {
            if len > MAX_JWKS as u64 {
                return None;
            }
        }
        let mut buf: Vec<u8> = Vec::new();
        loop {
            match resp.chunk().await {
                Ok(Some(c)) => {
                    if buf.len() + c.len() > MAX_JWKS {
                        return None;
                    }
                    buf.extend_from_slice(&c);
                }
                Ok(None) => break,
                Err(_) => return None,
            }
        }
        Some(buf)
    }

    /// One fetch attempt; returns true when a valid key set was obtained.
    async fn fetch_and_apply(&self) -> bool {
        let seq = self.fetch_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let started = Instant::now();
        let raw = match tokio::time::timeout(FETCH_TIMEOUT, self.fetch_raw()).await {
            Ok(Some(b)) => b,
            _ => return false,
        };
        let set = match parse_jwks(&raw) {
            Some(s) => s,
            None => return false,
        };
        let mut st = self.store.write().unwrap_or_else(|e| e.into_inner());
        if seq > st.applied_seq {
            st.applied_seq = seq;
            st.set = Arc::new(set);
            let newer = match st.last_good {
                Some(t) => started > t,
                None => true,
            };
            if newer {
                st.last_good = Some(started);
            }
        }
        true
    }

    /// Ask for a fetch caused by an unknown kid and wait for one that started after the ask.
    async fn demand_fetch(&self) {
        let mut rx = self.demand_done.subscribe();
        let need = self.demand_started.load(Ordering::SeqCst) + 1;
        self.demand_notify.notify_one();
        let _ = tokio::time::timeout(DEMAND_WAIT, async move {
            loop {
                let cur = *rx.borrow_and_update();
                if cur >= need {
                    break;
                }
                if rx.changed().await.is_err() {
                    break;
                }
            }
        })
        .await;
    }
}

async fn periodic_loop(app: Arc<App>) {
    loop {
        let start = Instant::now();
        let ok = app.fetch_and_apply().await;
        let wait = if ok { REFRESH_OK } else { REFRESH_FAIL };
        sleep_until(start + wait).await;
    }
}

async fn demand_loop(app: Arc<App>) {
    let mut last: Option<Instant> = None;
    loop {
        app.demand_notify.notified().await;
        if let Some(l) = last {
            let next = l + DEMAND_GAP;
            if Instant::now() < next {
                sleep_until(next).await;
            }
        }
        last = Some(Instant::now());
        let gen = app.demand_started.fetch_add(1, Ordering::SeqCst) + 1;
        app.fetch_and_apply().await;
        app.demand_done.send_replace(gen);
    }
}

// ---------------------------------------------------------------------------
// Token checking.

struct Grant {
    action: String,
    camera: String,
}

struct Parsed {
    alg: String,
    kid: String,
    signing_input: Vec<u8>,
    sig: Vec<u8>,
    sub: String,
    grants: Vec<Grant>,
}

fn parse_token(app: &App, token: &str, now: i64) -> Option<Parsed> {
    if token.len() > MAX_TOKEN {
        return None;
    }
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    let hb = b64url(parts[0])?;
    let pb = b64url(parts[1])?;
    let sig = b64url(parts[2])?;
    let header = parse_obj(&hb)?;
    let payload = parse_obj(&pb)?;

    // Header.
    let alg = as_str(get(&header, "alg")?)?;
    if !matches!(alg, "RS256" | "ES256" | "EdDSA") {
        return None;
    }
    let typ = as_str(get(&header, "typ")?)?;
    if !typ.eq_ignore_ascii_case("at+jwt") {
        return None;
    }
    let kid = as_str(get(&header, "kid")?)?;
    if kid.is_empty() {
        return None;
    }
    if get(&header, "crit").is_some() {
        return None;
    }

    // Issuer, audience, subject.
    let issuer = app.issuer.as_deref()?;
    let audience = app.audience.as_deref()?;
    let iss = as_str(get(&payload, "iss")?)?;
    if iss != issuer {
        return None;
    }
    let aud_ok = match get(&payload, "aud")? {
        J::Str(s) => s == audience,
        J::Arr(a) => {
            let mut found = false;
            for x in a {
                match x {
                    J::Str(s) => {
                        if s == audience {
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
    let sub = as_str(get(&payload, "sub")?)?;
    if sub.is_empty() {
        return None;
    }

    // Times.
    let now = now as f64;
    let exp = as_time(get(&payload, "exp")?)?;
    let iat = as_time(get(&payload, "iat")?)?;
    let nbf = match get(&payload, "nbf") {
        None => None,
        Some(j) => Some(as_time(j)?),
    };
    if now >= exp + SKEW {
        return None;
    }
    if let Some(nbf) = nbf {
        if now < nbf - SKEW {
            return None;
        }
    }
    if iat > now + SKEW {
        return None;
    }
    if exp - iat > MAX_LIFETIME {
        return None;
    }

    // Grants.
    let mut grants = Vec::new();
    match get(&payload, "grants")? {
        J::Arr(a) => {
            for g in a {
                let o = match g {
                    J::Obj(o) => o,
                    _ => return None,
                };
                if o.len() != 2 {
                    return None;
                }
                let action = as_str(get(o, "action")?)?;
                let camera = as_str(get(o, "camera")?)?;
                grants.push(Grant {
                    action: action.to_string(),
                    camera: camera.to_string(),
                });
            }
        }
        _ => return None,
    }

    let signing_input = token.as_bytes()[..parts[0].len() + 1 + parts[1].len()].to_vec();
    Some(Parsed {
        alg: alg.to_string(),
        kid: kid.to_string(),
        signing_input,
        sig,
        sub: sub.to_string(),
        grants,
    })
}

fn parse_body(b: &[u8]) -> Option<(String, String, String)> {
    let o = parse_obj(b)?;
    if o.len() != 3 {
        return None;
    }
    let token = as_str(get(&o, "token")?)?.to_string();
    let action = as_str(get(&o, "action")?)?.to_string();
    let camera = as_str(get(&o, "camera")?)?.to_string();
    Some((token, action, camera))
}

async fn read_clock(path: Option<&str>) -> Option<i64> {
    let path = path?;
    let s = tokio::fs::read_to_string(path).await.ok()?;
    let t = s.trim();
    if t.is_empty() || t.len() > 18 || !t.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    t.parse::<i64>().ok()
}

// ---------------------------------------------------------------------------
// HTTP.

fn reply(code: StatusCode, body: String) -> Response {
    let mut r = Response::new(Body::from(body));
    *r.status_mut() = code;
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    r
}

fn empty(code: StatusCode) -> Response {
    reply(code, "{}".to_string())
}

async fn not_found() -> Response {
    empty(StatusCode::NOT_FOUND)
}

async fn check(State(app): State<Arc<App>>, req: Request) -> Response {
    if req.method() != Method::POST {
        let mut r = empty(StatusCode::METHOD_NOT_ALLOWED);
        r.headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("POST"));
        return r;
    }
    let body = match tokio::time::timeout(
        Duration::from_secs(10),
        axum::body::to_bytes(req.into_body(), MAX_BODY),
    )
    .await
    {
        Ok(Ok(b)) => b,
        _ => return empty(StatusCode::BAD_REQUEST),
    };
    let (token, action, camera) = match parse_body(&body) {
        Some(x) => x,
        None => return empty(StatusCode::BAD_REQUEST),
    };
    let now = match read_clock(app.clock_file.as_deref()).await {
        Some(n) => n,
        None => return empty(StatusCode::SERVICE_UNAVAILABLE),
    };
    if !app.fresh() {
        return empty(StatusCode::SERVICE_UNAVAILABLE);
    }
    let p = match parse_token(&app, &token, now) {
        Some(p) => p,
        None => return empty(StatusCode::UNAUTHORIZED),
    };
    let key = match app.lookup(&p.kid) {
        Lookup::Found(k) => k,
        Lookup::Unusable => return empty(StatusCode::UNAUTHORIZED),
        Lookup::Missing => {
            app.demand_fetch().await;
            if !app.fresh() {
                return empty(StatusCode::SERVICE_UNAVAILABLE);
            }
            match app.lookup(&p.kid) {
                Lookup::Found(k) => k,
                _ => return empty(StatusCode::UNAUTHORIZED),
            }
        }
    };
    if !verify(&key, &p.alg, &p.signing_input, &p.sig) {
        return empty(StatusCode::UNAUTHORIZED);
    }
    let allowed = p
        .grants
        .iter()
        .any(|g| g.action == action && (g.camera == camera || g.camera == "*"));
    if !allowed {
        return empty(StatusCode::FORBIDDEN);
    }
    reply(StatusCode::OK, serde_json::json!({ "sub": p.sub }).to_string())
}

#[tokio::main]
async fn main() {
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.trim().parse().ok())
        .unwrap_or(8080);
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .expect("bind");

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(FETCH_TIMEOUT)
        .connect_timeout(FETCH_TIMEOUT)
        .no_proxy()
        .build()
        .expect("http client");

    let (done_tx, _done_rx) = watch::channel(0u64);
    let app = Arc::new(App {
        issuer: std::env::var("ISSUER").ok(),
        audience: std::env::var("AUDIENCE").ok(),
        clock_file: std::env::var("CLOCK_FILE").ok(),
        jwks_url: std::env::var("JWKS_URL").unwrap_or_default(),
        client,
        store: RwLock::new(Store {
            set: Arc::new(KeySet::default()),
            last_good: None,
            applied_seq: 0,
        }),
        fetch_seq: AtomicU64::new(0),
        demand_notify: Notify::new(),
        demand_started: AtomicU64::new(0),
        demand_done: done_tx,
    });

    tokio::spawn(periodic_loop(app.clone()));
    tokio::spawn(demand_loop(app.clone()));

    let router = Router::new()
        .route("/check", any(check))
        .fallback(not_found)
        .with_state(app);

    axum::serve(listener, router).await.expect("serve");
}
