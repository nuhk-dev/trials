use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use axum::body::to_bytes;
use axum::extract::State;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;
use serde_json::{Map, Number, Value};
use tokio::sync::{mpsc, oneshot};

// ---------------------------------------------------------------------------
// Strict JSON: rejects repeated object names at every depth.
// ---------------------------------------------------------------------------

struct Strict(Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(StrictVisitor)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Strict;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(Strict(Value::Bool(v)))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(Strict(Value::Number(Number::from(v))))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(Strict(Value::Number(Number::from(v))))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        match Number::from_f64(v) {
            Some(n) => Ok(Strict(Value::Number(n))),
            None => Err(E::custom("non-finite number")),
        }
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(Strict(Value::String(v.to_owned())))
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(Strict(Value::String(v)))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(Strict(Value::Null))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(Strict(Value::Null))
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        Strict::deserialize(deserializer)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element::<Strict>()? {
            items.push(item.0);
        }
        Ok(Strict(Value::Array(items)))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut object = Map::new();
        let mut seen: HashSet<String> = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(de::Error::custom("duplicate object name"));
            }
            let value = map.next_value::<Strict>()?;
            let _ = object.insert(key, value.0);
        }
        Ok(Strict(Value::Object(object)))
    }
}

fn parse_strict(bytes: &[u8]) -> Option<Value> {
    serde_json::from_slice::<Strict>(bytes).ok().map(|s| s.0)
}

// ---------------------------------------------------------------------------
// Base64url
// ---------------------------------------------------------------------------

/// Canonical base64url without padding: decode, then re-encode and compare.
fn decode_canonical(input: &str) -> Option<Vec<u8>> {
    let bytes = URL_SAFE_NO_PAD.decode(input).ok()?;
    let encoded = URL_SAFE_NO_PAD.encode(bytes.as_slice());
    if encoded.as_str() != input {
        return None;
    }
    Some(bytes)
}

/// JWK components are base64url but we do not demand a canonical spelling.
fn decode_jwk(input: &str) -> Option<Vec<u8>> {
    if input.contains('=') {
        URL_SAFE.decode(input).ok()
    } else {
        URL_SAFE_NO_PAD.decode(input).ok()
    }
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

enum KeyMaterial {
    Rsa(rsa::RsaPublicKey),
    Ec(p256::ecdsa::VerifyingKey),
    Ed(ed25519_dalek::VerifyingKey),
}

struct KeyEntry {
    material: KeyMaterial,
    alg: Option<String>,
    key_use: Option<String>,
}

struct KeyState {
    keys: HashMap<String, Arc<KeyEntry>>,
    last_good: Option<Instant>,
}

struct AppState {
    keys: RwLock<KeyState>,
    issuer: String,
    audience: String,
    clock_file: String,
    jwks_url: String,
    client: reqwest::Client,
    fetch_tx: mpsc::UnboundedSender<oneshot::Sender<()>>,
}

fn parse_jwk(value: &Value) -> Option<(String, KeyMaterial, Option<String>, Option<String>)> {
    let obj = value.as_object()?;

    let kid = obj.get("kid")?.as_str()?;
    if kid.is_empty() {
        return None;
    }

    let kty = obj.get("kty")?.as_str()?;

    let alg = match obj.get("alg") {
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return None,
        None => None,
    };
    let key_use = match obj.get("use") {
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return None,
        None => None,
    };

    let material = match kty {
        "RSA" => {
            let n_bytes = decode_jwk(obj.get("n")?.as_str()?)?;
            let e_bytes = decode_jwk(obj.get("e")?.as_str()?)?;
            let n = rsa::BigUint::from_bytes_be(&n_bytes);
            let e = rsa::BigUint::from_bytes_be(&e_bytes);
            if n.bits() < 2048 {
                return None;
            }
            KeyMaterial::Rsa(rsa::RsaPublicKey::new(n, e).ok()?)
        }
        "EC" => {
            if obj.get("crv")?.as_str()? != "P-256" {
                return None;
            }
            let x = decode_jwk(obj.get("x")?.as_str()?)?;
            let y = decode_jwk(obj.get("y")?.as_str()?)?;
            if x.len() != 32 || y.len() != 32 {
                return None;
            }
            let mut sec1 = Vec::with_capacity(65);
            sec1.push(0x04);
            sec1.extend_from_slice(&x);
            sec1.extend_from_slice(&y);
            KeyMaterial::Ec(p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1).ok()?)
        }
        "OKP" => {
            if obj.get("crv")?.as_str()? != "Ed25519" {
                return None;
            }
            let x = decode_jwk(obj.get("x")?.as_str()?)?;
            let arr: [u8; 32] = x.as_slice().try_into().ok()?;
            KeyMaterial::Ed(ed25519_dalek::VerifyingKey::from_bytes(&arr).ok()?)
        }
        _ => return None,
    };

    Some((kid.to_owned(), material, alg, key_use))
}

fn parse_keyset(bytes: &[u8]) -> Option<HashMap<String, Arc<KeyEntry>>> {
    let value: Value = serde_json::from_slice(bytes).ok()?;
    let array = value.as_object()?.get("keys")?.as_array()?;

    let mut keys: HashMap<String, Arc<KeyEntry>> = HashMap::new();
    let mut duplicated: HashSet<String> = HashSet::new();

    for item in array {
        if let Some((kid, material, alg, key_use)) = parse_jwk(item) {
            if duplicated.contains(&kid) {
                continue;
            }
            if keys.contains_key(&kid) {
                // Two keys share this kid: the kid is unusable.
                let _ = keys.remove(&kid);
                let _ = duplicated.insert(kid);
            } else {
                let _ = keys.insert(
                    kid,
                    Arc::new(KeyEntry {
                        material,
                        alg,
                        key_use,
                    }),
                );
            }
        }
    }

    Some(keys)
}

fn verify_signature(entry: &KeyEntry, alg: &str, input: &[u8], signature: &[u8]) -> bool {
    if let Some(stated) = &entry.alg {
        if stated.as_str() != alg {
            return false;
        }
    }
    if let Some(stated) = &entry.key_use {
        if stated.as_str() != "sig" {
            return false;
        }
    }

    match (&entry.material, alg) {
        (KeyMaterial::Rsa(key), "RS256") => {
            use sha2::{Digest, Sha256};
            let digest = Sha256::digest(input);
            key.verify(
                rsa::Pkcs1v15Sign::new::<Sha256>(),
                digest.as_slice(),
                signature,
            )
            .is_ok()
        }
        (KeyMaterial::Ec(key), "ES256") => match p256::ecdsa::Signature::from_slice(signature) {
            Ok(sig) => {
                use signature::Verifier;
                key.verify(input, &sig).is_ok()
            }
            Err(_) => false,
        },
        (KeyMaterial::Ed(key), "EdDSA") => match ed25519_dalek::Signature::from_slice(signature) {
            Ok(sig) => {
                use signature::Verifier;
                key.verify(input, &sig).is_ok()
            }
            Err(_) => false,
        },
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Token
// ---------------------------------------------------------------------------

struct TokenInfo {
    alg: String,
    kid: String,
    signing_input: Vec<u8>,
    signature: Vec<u8>,
    sub: String,
    grants: Vec<(String, String)>,
}

fn json_number(value: &Value) -> Option<f64> {
    let n = value.as_f64()?;
    if n.is_finite() && n >= 0.0 {
        Some(n)
    } else {
        None
    }
}

fn parse_token(token: &str, now: f64, issuer: &str, audience: &str) -> Option<TokenInfo> {
    if token.len() > 8192 {
        return None;
    }

    let mut parts = token.split('.');
    let header_b64 = parts.next()?;
    let payload_b64 = parts.next()?;
    let signature_b64 = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if header_b64.is_empty() || payload_b64.is_empty() || signature_b64.is_empty() {
        return None;
    }

    let header_bytes = decode_canonical(header_b64)?;
    let payload_bytes = decode_canonical(payload_b64)?;
    let signature = decode_canonical(signature_b64)?;

    let header_value = parse_strict(&header_bytes)?;
    let payload_value = parse_strict(&payload_bytes)?;
    let header = header_value.as_object()?;
    let payload = payload_value.as_object()?;

    // Header rules.
    let alg = header.get("alg")?.as_str()?;
    if !matches!(alg, "RS256" | "ES256" | "EdDSA") {
        return None;
    }
    let typ = header.get("typ")?.as_str()?;
    if !typ.eq_ignore_ascii_case("at+jwt") {
        return None;
    }
    let kid = header.get("kid")?.as_str()?;
    if kid.is_empty() {
        return None;
    }
    if header.contains_key("crit") {
        return None;
    }
    // jku / jwk / x5u / x5c are ignored: keys only come from $JWKS_URL.

    // Payload rules.
    if payload.get("iss")?.as_str()? != issuer {
        return None;
    }

    let aud_ok = match payload.get("aud")? {
        Value::String(s) => s.as_str() == audience,
        Value::Array(items) => {
            let mut found = false;
            for item in items {
                let s = item.as_str()?;
                if s == audience {
                    found = true;
                }
            }
            found
        }
        _ => return None,
    };
    if !aud_ok {
        return None;
    }

    let sub = payload.get("sub")?.as_str()?;
    if sub.is_empty() {
        return None;
    }

    let exp = json_number(payload.get("exp")?)?;
    let iat = json_number(payload.get("iat")?)?;
    let nbf = match payload.get("nbf") {
        Some(v) => Some(json_number(v)?),
        None => None,
    };

    // 30 seconds of clock leeway.
    if now >= exp + 30.0 {
        return None;
    }
    if let Some(nbf) = nbf {
        if now < nbf - 30.0 {
            return None;
        }
    }
    if iat > now + 30.0 {
        return None;
    }
    if exp > iat + 3600.0 {
        return None;
    }

    let grants_value = payload.get("grants")?.as_array()?;
    let mut grants = Vec::with_capacity(grants_value.len());
    for grant in grants_value {
        let obj = grant.as_object()?;
        if obj.len() != 2 {
            return None;
        }
        let action = obj.get("action")?.as_str()?;
        let camera = obj.get("camera")?.as_str()?;
        grants.push((action.to_owned(), camera.to_owned()));
    }

    let mut signing_input = Vec::with_capacity(header_b64.len() + 1 + payload_b64.len());
    signing_input.extend_from_slice(header_b64.as_bytes());
    signing_input.push(b'.');
    signing_input.extend_from_slice(payload_b64.as_bytes());

    Some(TokenInfo {
        alg: alg.to_owned(),
        kid: kid.to_owned(),
        signing_input,
        signature,
        sub: sub.to_owned(),
        grants,
    })
}

fn grant_allows(grants: &[(String, String)], action: &str, camera: &str) -> bool {
    grants
        .iter()
        .any(|(a, c)| a.as_str() == action && (c.as_str() == camera || c.as_str() == "*"))
}

// ---------------------------------------------------------------------------
// Fetching
// ---------------------------------------------------------------------------

async fn fetch_once(state: &AppState) -> bool {
    let result = tokio::time::timeout(Duration::from_secs(2), async {
        let response = state
            .client
            .get(state.jwks_url.as_str())
            .send()
            .await
            .ok()?;
        if response.status() != reqwest::StatusCode::OK {
            return None;
        }
        let bytes = response.bytes().await.ok()?;
        if bytes.len() > 256 * 1024 {
            return None;
        }
        parse_keyset(bytes.as_ref())
    })
    .await;

    match result {
        Ok(Some(keys)) => {
            let mut guard = state.keys.write().unwrap_or_else(|e| e.into_inner());
            guard.keys = keys;
            guard.last_good = Some(Instant::now());
            true
        }
        _ => false,
    }
}

/// Owns all timing decisions: periodic 5 s refresh, 1 s retry after failure,
/// and rate-limited immediate fetches for unknown kids.
async fn scheduler(state: Arc<AppState>, mut rx: mpsc::UnboundedReceiver<oneshot::Sender<()>>) {
    let retry = Duration::from_secs(1);
    let period = Duration::from_secs(5);

    let mut next_fetch = tokio::time::Instant::now();
    let mut last_trigger: Option<tokio::time::Instant> = None;
    let mut scheduled_trigger: Option<tokio::time::Instant> = None;
    // Each waiter is released by the first fetch that starts at or after
    // `not_before` (the time this trigger was allowed to fetch).
    let mut waiters: Vec<(tokio::time::Instant, oneshot::Sender<()>)> = Vec::new();

    loop {
        let deadline = match scheduled_trigger {
            Some(t) if t < next_fetch => t,
            _ => next_fetch,
        };

        tokio::select! {
            message = rx.recv() => {
                match message {
                    Some(tx) => {
                        let now = tokio::time::Instant::now();
                        let allowed = match last_trigger {
                            Some(t) => t + retry,
                            None => now,
                        };
                        waiters.push((allowed, tx));
                        if allowed <= now {
                            last_trigger = Some(now);
                            if next_fetch > now {
                                next_fetch = now;
                            }
                        } else {
                            scheduled_trigger = Some(match scheduled_trigger {
                                Some(s) if s < allowed => s,
                                _ => allowed,
                            });
                        }
                    }
                    None => return,
                }
            }
            _ = tokio::time::sleep_until(deadline) => {}
        }

        let now = tokio::time::Instant::now();
        let trigger_due = scheduled_trigger.map_or(false, |t| now >= t);
        let periodic_due = now >= next_fetch;
        if !trigger_due && !periodic_due {
            continue;
        }
        if trigger_due {
            scheduled_trigger = None;
            last_trigger = Some(now);
        }

        let started = tokio::time::Instant::now();
        let ok = fetch_once(&state).await;
        let after = tokio::time::Instant::now();
        // Keep the refresh cadence measured from fetch start, so a slow
        // (but successful) fetch cannot stretch the 5 second period.
        next_fetch = if ok { started + period } else { after + retry };

        // Release checks whose trigger was allowed before this fetch began.
        let mut index = 0;
        while index < waiters.len() {
            if waiters[index].0 <= started {
                let (_, tx) = waiters.remove(index);
                let _ = tx.send(());
            } else {
                index += 1;
            }
        }
    }
}

enum KeyLookup {
    Found(Arc<KeyEntry>),
    Missing,
    Unavailable,
}

fn fresh(state: &KeyState) -> bool {
    state
        .last_good
        .map_or(false, |t| t.elapsed() < Duration::from_secs(20))
}

async fn lookup_key(state: &Arc<AppState>, kid: &str) -> KeyLookup {
    {
        let guard = state.keys.read().unwrap_or_else(|e| e.into_inner());
        if !fresh(&guard) {
            return KeyLookup::Unavailable;
        }
        if let Some(entry) = guard.keys.get(kid) {
            return KeyLookup::Found(entry.clone());
        }
    }

    let (tx, rx) = oneshot::channel();
    if state.fetch_tx.send(tx).is_ok() {
        let _ = tokio::time::timeout(Duration::from_secs(6), rx).await;
    }

    let guard = state.keys.read().unwrap_or_else(|e| e.into_inner());
    if !fresh(&guard) {
        return KeyLookup::Unavailable;
    }
    match guard.keys.get(kid) {
        Some(entry) => KeyLookup::Found(entry.clone()),
        None => KeyLookup::Missing,
    }
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

fn read_clock(path: &str) -> Option<i64> {
    std::fs::read_to_string(path).ok()?.trim().parse::<i64>().ok()
}

fn parse_request(bytes: &[u8]) -> Option<(String, String, String)> {
    let value = parse_strict(bytes)?;
    let obj = value.as_object()?;
    if obj.len() != 3 {
        return None;
    }
    let token = obj.get("token")?.as_str()?.to_owned();
    let action = obj.get("action")?.as_str()?.to_owned();
    let camera = obj.get("camera")?.as_str()?.to_owned();
    Some((token, action, camera))
}

fn json_response(status: StatusCode, body: impl Into<String>) -> Response {
    let body: String = body.into();
    let mut response = (status, body).into_response();
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
}

async fn check(
    State(state): State<Arc<AppState>>,
    request: axum::http::Request<axum::body::Body>,
) -> Response {
    let body = match to_bytes(request.into_body(), 1_048_576).await {
        Ok(bytes) => bytes,
        Err(_) => return json_response(StatusCode::BAD_REQUEST, "{}"),
    };

    let (token, action, camera) = match parse_request(body.as_ref()) {
        Some(parts) => parts,
        None => return json_response(StatusCode::BAD_REQUEST, "{}"),
    };

    let now = match read_clock(&state.clock_file) {
        Some(now) => now,
        None => return json_response(StatusCode::SERVICE_UNAVAILABLE, "{}"),
    };

    {
        let guard = state.keys.read().unwrap_or_else(|e| e.into_inner());
        if !fresh(&guard) {
            return json_response(StatusCode::SERVICE_UNAVAILABLE, "{}");
        }
    }

    let info = match parse_token(&token, now as f64, &state.issuer, &state.audience) {
        Some(info) => info,
        None => return json_response(StatusCode::UNAUTHORIZED, "{}"),
    };

    let entry = match lookup_key(&state, &info.kid).await {
        KeyLookup::Found(entry) => entry,
        KeyLookup::Missing => return json_response(StatusCode::UNAUTHORIZED, "{}"),
        KeyLookup::Unavailable => return json_response(StatusCode::SERVICE_UNAVAILABLE, "{}"),
    };

    if !verify_signature(&entry, &info.alg, &info.signing_input, &info.signature) {
        return json_response(StatusCode::UNAUTHORIZED, "{}");
    }

    if grant_allows(&info.grants, &action, &camera) {
        let body = serde_json::json!({ "sub": info.sub }).to_string();
        json_response(StatusCode::OK, body)
    } else {
        json_response(StatusCode::FORBIDDEN, "{}")
    }
}

#[tokio::main]
async fn main() {
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(8080);
    let issuer = std::env::var("ISSUER").unwrap_or_default();
    let audience = std::env::var("AUDIENCE").unwrap_or_default();
    let jwks_url = std::env::var("JWKS_URL").unwrap_or_default();
    let clock_file = std::env::var("CLOCK_FILE").unwrap_or_default();

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .build()
        .expect("build http client");

    let (fetch_tx, fetch_rx) = mpsc::unbounded_channel();
    let state = Arc::new(AppState {
        keys: RwLock::new(KeyState {
            keys: HashMap::new(),
            last_good: None,
        }),
        issuer,
        audience,
        clock_file,
        jwks_url,
        client,
        fetch_tx,
    });

    tokio::spawn(scheduler(state.clone(), fetch_rx));

    let app = Router::new().route("/check", post(check)).with_state(state);
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .expect("bind listener");
    axum::serve(listener, app).await.expect("serve");
}
