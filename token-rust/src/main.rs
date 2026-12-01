use std::collections::HashMap;
use std::env;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use ed25519_dalek::Signature as Ed25519Signature;
use ed25519_dalek::VerifyingKey as Ed25519VerifyingKey;
use p256::ecdsa::Signature as P256Signature;
use p256::ecdsa::VerifyingKey as P256VerifyingKey;
use rsa::pkcs1v15::Signature as RsaSignature;
use rsa::pkcs1v15::VerifyingKey as RsaVerifyingKey;
use rsa::signature::Verifier;
use rsa::{BigUint, RsaPublicKey};
use sha2::Sha256;

const MAX_TOKEN_LEN: usize = 8192;
const MAX_JWKS_BYTES: usize = 256 * 1024;
const MAX_BODY_BYTES: usize = 1_048_576;
const MAX_HEADER_BYTES: usize = 65_536;
const MAX_JSON_DEPTH: usize = 256;

fn main() {
    let port: u16 = env::var("PORT")
        .expect("PORT must be set")
        .parse()
        .expect("PORT must be a number");
    let issuer = env::var("ISSUER").expect("ISSUER must be set");
    let audience = env::var("AUDIENCE").expect("AUDIENCE must be set");
    let jwks_url = env::var("JWKS_URL").expect("JWKS_URL must be set");
    let clock_file = env::var("CLOCK_FILE").expect("CLOCK_FILE must be set");

    let store = Arc::new(KeyStore::new());
    let listener = TcpListener::bind(("127.0.0.1", port)).expect("failed to bind");

    {
        let store = store.clone();
        let jwks_url = jwks_url.clone();
        thread::spawn(move || key_manager(store, jwks_url));
    }

    let app = Arc::new(App {
        issuer,
        audience,
        jwks_url,
        clock_file,
        store,
    });

    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let app = app.clone();
                thread::spawn(move || handle_connection(stream, app));
            }
            Err(_) => {}
        }
    }
}

struct App {
    issuer: String,
    audience: String,
    jwks_url: String,
    clock_file: String,
    store: Arc<KeyStore>,
}

fn key_manager(store: Arc<KeyStore>, url: String) {
    let mut first = true;
    loop {
        let started = Instant::now();
        let ok = store.fetch_scheduled(&url);
        if first {
            store.mark_initial_done();
            first = false;
        }
        if ok {
            let next = started + Duration::from_secs(5);
            let now = Instant::now();
            if next > now {
                thread::sleep(next - now);
            }
        } else {
            thread::sleep(Duration::from_secs(1));
        }
    }
}

struct KeyStore {
    inner: Mutex<Inner>,
    cv: Condvar,
    fetch_lock: Mutex<()>,
}

struct Inner {
    keys: Arc<KeySet>,
    last_good: Option<Instant>,
    initial_done: bool,
    fetching: bool,
    last_unknown: Option<Instant>,
}

impl KeyStore {
    fn new() -> Self {
        KeyStore {
            inner: Mutex::new(Inner {
                keys: Arc::new(KeySet {
                    map: HashMap::new(),
                }),
                last_good: None,
                initial_done: false,
                fetching: false,
                last_unknown: None,
            }),
            cv: Condvar::new(),
            fetch_lock: Mutex::new(()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn has_last_good(&self) -> bool {
        self.lock().last_good.is_some()
    }

    fn snapshot(&self) -> (Arc<KeySet>, bool) {
        let st = self.lock();
        let fresh = match st.last_good {
            Some(t) => t.elapsed() < Duration::from_secs(20),
            None => false,
        };
        (st.keys.clone(), fresh)
    }

    fn ensure_initial(&self, max: Duration) {
        let deadline = Instant::now() + max;
        let mut st = self.lock();
        while !st.initial_done && st.last_good.is_none() {
            let wait = deadline.saturating_duration_since(Instant::now());
            if wait.is_zero() {
                break;
            }
            let (guard, _) = self
                .cv
                .wait_timeout(st, wait)
                .unwrap_or_else(|e| e.into_inner());
            st = guard;
        }
    }

    fn mark_initial_done(&self) {
        let mut st = self.lock();
        st.initial_done = true;
        self.cv.notify_all();
    }

    fn fetch_scheduled(&self, url: &str) -> bool {
        let _guard = self.fetch_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.do_fetch(url)
    }

    fn fetch_for_unknown(&self, kid: &str, url: &str) {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            // Wait until the rate limit would allow a fetch. Do not reserve the slot
            // yet: the fetch may be delayed behind another fetch, and the next slot
            // must be measured from the actual fetch, not from this check.
            let window_left = {
                let st = self.lock();
                match st.last_unknown {
                    Some(t) => {
                        let elapsed = t.elapsed();
                        if elapsed >= Duration::from_secs(1) {
                            Duration::from_millis(0)
                        } else {
                            Duration::from_secs(1) - elapsed
                        }
                    }
                    None => Duration::from_millis(0),
                }
            };

            if !window_left.is_zero() {
                let now = Instant::now();
                if now >= deadline {
                    return;
                }
                let wait = window_left.min(deadline.saturating_duration_since(now));
                let started = Instant::now();
                self.wait_for_fetch(wait);
                let elapsed = started.elapsed();
                if elapsed < wait {
                    thread::sleep(wait - elapsed);
                }
                {
                    let st = self.lock();
                    if st.keys.contains_kid(kid) {
                        return;
                    }
                }
                if Instant::now() >= deadline {
                    return;
                }
                continue;
            }

            // The rate limit allows a fetch. Serialize with the scheduled fetches.
            let guard = self.fetch_lock.lock().unwrap_or_else(|e| e.into_inner());
            {
                let st = self.lock();
                if st.keys.contains_kid(kid) {
                    return;
                }
            }

            // Another unknown-kid check may have fetched while we waited for the
            // lock. Measure the one-second window from the actual fetch time.
            let allowed = {
                let mut st = self.lock();
                match st.last_unknown {
                    Some(t) if t.elapsed() < Duration::from_secs(1) => false,
                    _ => {
                        st.last_unknown = Some(Instant::now());
                        true
                    }
                }
            };

            if allowed {
                self.do_fetch(url);
                return;
            }

            drop(guard);
            if Instant::now() >= deadline {
                return;
            }
        }
    }

    fn wait_for_fetch(&self, max: Duration) {
        let deadline = Instant::now() + max;
        let mut st = self.lock();
        while st.fetching {
            let wait = deadline.saturating_duration_since(Instant::now());
            if wait.is_zero() {
                break;
            }
            let (guard, _) = self
                .cv
                .wait_timeout(st, wait)
                .unwrap_or_else(|e| e.into_inner());
            st = guard;
        }
    }

    // Caller holds fetch_lock.
    fn do_fetch(&self, url: &str) -> bool {
        {
            let mut st = self.lock();
            st.fetching = true;
        }

        let result = fetch_jwks(url);
        let now = Instant::now();
        let ok = result.is_ok();

        {
            let mut st = self.lock();
            st.fetching = false;
            if let Ok(keys) = result {
                st.keys = Arc::new(keys);
                st.last_good = Some(now);
            }
            self.cv.notify_all();
        }

        ok
    }
}

struct KeySet {
    map: HashMap<String, KeyEntry>,
}

enum KeyEntry {
    Usable(Arc<ParsedKey>),
    Unusable,
}

#[derive(Clone)]
struct ParsedKey {
    alg: Option<String>,
    kind: KeyKind,
}

#[derive(Clone)]
enum KeyKind {
    Rsa { n: Vec<u8>, e: Vec<u8> },
    EcP256 { x: [u8; 32], y: [u8; 32] },
    Ed25519 { x: [u8; 32] },
}

impl KeySet {
    fn contains_kid(&self, kid: &str) -> bool {
        self.map.contains_key(kid)
    }

    fn usable_for(&self, kid: &str, alg: Alg) -> Option<Arc<ParsedKey>> {
        match self.map.get(kid) {
            Some(KeyEntry::Usable(key)) => {
                if let Some(ref stated) = key.alg {
                    if stated.as_str() != alg.as_str() {
                        return None;
                    }
                }
                if !key.kind.matches(alg) {
                    return None;
                }
                Some(Arc::clone(key))
            }
            _ => None,
        }
    }
}

impl KeyKind {
    fn matches(&self, alg: Alg) -> bool {
        match self {
            KeyKind::Rsa { .. } => alg == Alg::RS256,
            KeyKind::EcP256 { .. } => alg == Alg::ES256,
            KeyKind::Ed25519 { .. } => alg == Alg::EdDSA,
        }
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum Alg {
    RS256,
    ES256,
    EdDSA,
}

impl Alg {
    fn as_str(self) -> &'static str {
        match self {
            Alg::RS256 => "RS256",
            Alg::ES256 => "ES256",
            Alg::EdDSA => "EdDSA",
        }
    }
}

fn fetch_jwks(url: &str) -> Result<KeySet, ()> {
    let agent = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(Duration::from_secs(2))
        .build();
    let response = agent.get(url).call().map_err(|_| ())?;
    if response.status() != 200 {
        return Err(());
    }

    let mut body = Vec::new();
    let mut reader = response
        .into_reader()
        .take((MAX_JWKS_BYTES as u64) + 1);
    reader.read_to_end(&mut body).map_err(|_| ())?;
    if body.len() > MAX_JWKS_BYTES {
        return Err(());
    }

    let text = std::str::from_utf8(&body).map_err(|_| ())?;
    parse_jwks(text).ok_or(())
}

fn parse_jwks(s: &str) -> Option<KeySet> {
    let value = parse_json(s).ok()?;
    let object = match value {
        Json::Object(o) => o,
        _ => return None,
    };
    let keys = match get(&object, "keys")? {
        Json::Array(a) => a,
        _ => return None,
    };

    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut parsed: HashMap<String, Vec<Arc<ParsedKey>>> = HashMap::new();

    for item in keys {
        if let Json::Object(o) = item {
            let kid = match get(o, "kid") {
                Some(Json::String(s)) => s.clone(),
                _ => continue,
            };
            *counts.entry(kid.clone()).or_insert(0) += 1;
            if let Some(key) = parse_jwk(o) {
                parsed.entry(kid).or_default().push(Arc::new(key));
            }
        }
    }

    let mut map = HashMap::new();
    for (kid, count) in counts {
        if count == 1 {
            match parsed.remove(&kid) {
                Some(mut v) if v.len() == 1 => {
                    map.insert(kid, KeyEntry::Usable(v.pop().unwrap()));
                }
                _ => {
                    map.insert(kid, KeyEntry::Unusable);
                }
            }
        } else {
            map.insert(kid, KeyEntry::Unusable);
        }
    }

    Some(KeySet { map })
}

fn parse_jwk(o: &[(String, Json)]) -> Option<ParsedKey> {
    let alg = match get(o, "alg") {
        None => None,
        Some(Json::String(s)) => Some(s.clone()),
        Some(_) => return None,
    };

    if let Some(use_value) = get(o, "use") {
        match use_value {
            Json::String(s) if s.as_str() == "sig" => {}
            _ => return None,
        }
    }

    let kty = match get(o, "kty")? {
        Json::String(s) => s.as_str(),
        _ => return None,
    };

    let kind = match kty {
        "RSA" => {
            let n = b64url_field(o, "n")?;
            let e = b64url_field(o, "e")?;
            let n_big = BigUint::from_bytes_be(&n);
            if n_big.bits() < 2048 {
                return None;
            }
            let e_big = BigUint::from_bytes_be(&e);
            if e_big.bits() == 0 {
                return None;
            }
            KeyKind::Rsa { n, e }
        }
        "EC" => {
            let crv = match get(o, "crv")? {
                Json::String(s) => s.as_str(),
                _ => return None,
            };
            if crv != "P-256" {
                return None;
            }
            let x = b64url_field(o, "x")?;
            let y = b64url_field(o, "y")?;
            if x.len() != 32 || y.len() != 32 {
                return None;
            }
            let mut xa = [0u8; 32];
            let mut ya = [0u8; 32];
            xa.copy_from_slice(&x);
            ya.copy_from_slice(&y);
            KeyKind::EcP256 { x: xa, y: ya }
        }
        "OKP" => {
            let crv = match get(o, "crv")? {
                Json::String(s) => s.as_str(),
                _ => return None,
            };
            if crv != "Ed25519" {
                return None;
            }
            let x = b64url_field(o, "x")?;
            if x.len() != 32 {
                return None;
            }
            let mut xa = [0u8; 32];
            xa.copy_from_slice(&x);
            KeyKind::Ed25519 { x: xa }
        }
        _ => return None,
    };

    Some(ParsedKey { alg, kind })
}

fn b64url_field(o: &[(String, Json)], name: &str) -> Option<Vec<u8>> {
    match get(o, name)? {
        Json::String(s) => b64url_decode(s),
        _ => None,
    }
}

struct Header {
    alg: Alg,
    kid: String,
}

struct ParsedToken {
    header: Header,
    payload: Json,
    signing_input: String,
    signature: Vec<u8>,
}

fn parse_token(token: &str) -> Option<ParsedToken> {
    if token.len() > MAX_TOKEN_LEN {
        return None;
    }

    let mut parts = token.split('.');
    let h = parts.next()?;
    let p = parts.next()?;
    let s = parts.next()?;
    if parts.next().is_some() {
        return None;
    }

    let header_bytes = b64url_decode(h)?;
    let payload_bytes = b64url_decode(p)?;
    let signature = b64url_decode(s)?;

    let header_text = std::str::from_utf8(&header_bytes).ok()?;
    let payload_text = std::str::from_utf8(&payload_bytes).ok()?;

    let header_value = parse_json(header_text).ok()?;
    let payload_value = parse_json(payload_text).ok()?;

    match (&header_value, &payload_value) {
        (Json::Object(_), Json::Object(_)) => {}
        _ => return None,
    }

    let header = parse_header(&header_value)?;

    Some(ParsedToken {
        header,
        payload: payload_value,
        signing_input: format!("{}.{}", h, p),
        signature,
    })
}

fn parse_header(value: &Json) -> Option<Header> {
    let object = match value {
        Json::Object(o) => o,
        _ => return None,
    };

    if object.iter().any(|(k, _)| k.as_str() == "crit") {
        return None;
    }

    let alg_text = match get(object, "alg")? {
        Json::String(s) => s.as_str(),
        _ => return None,
    };
    let alg = match alg_text {
        "RS256" => Alg::RS256,
        "ES256" => Alg::ES256,
        "EdDSA" => Alg::EdDSA,
        _ => return None,
    };

    let typ = match get(object, "typ")? {
        Json::String(s) => s.as_str(),
        _ => return None,
    };
    if !typ.eq_ignore_ascii_case("at+jwt") {
        return None;
    }

    let kid = match get(object, "kid")? {
        Json::String(s) if !s.is_empty() => s.clone(),
        _ => return None,
    };

    Some(Header { alg, kid })
}

struct Claims {
    sub: String,
    grants: Vec<(String, String)>,
}

fn validate_claims(
    payload: &Json,
    issuer: &str,
    audience: &str,
    now: f64,
) -> Option<Claims> {
    let object = match payload {
        Json::Object(o) => o,
        _ => return None,
    };

    let iss = match get(object, "iss")? {
        Json::String(s) => s.as_str(),
        _ => return None,
    };
    if iss != issuer {
        return None;
    }

    if !aud_matches(get(object, "aud")?, audience) {
        return None;
    }

    let sub = match get(object, "sub")? {
        Json::String(s) if !s.is_empty() => s.clone(),
        _ => return None,
    };

    let exp = as_time(get(object, "exp")?)?;
    let iat = as_time(get(object, "iat")?)?;
    let nbf = match get(object, "nbf") {
        Some(v) => Some(as_time(v)?),
        None => None,
    };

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

    let grants_array = match get(object, "grants")? {
        Json::Array(a) => a,
        _ => return None,
    };

    let mut grants = Vec::with_capacity(grants_array.len());
    for grant in grants_array {
        let gobject = match grant {
            Json::Object(o) => o,
            _ => return None,
        };
        if gobject.len() != 2 {
            return None;
        }
        let action = match get(gobject, "action") {
            Some(Json::String(s)) => s.clone(),
            _ => return None,
        };
        let camera = match get(gobject, "camera") {
            Some(Json::String(s)) => s.clone(),
            _ => return None,
        };
        grants.push((action, camera));
    }

    Some(Claims { sub, grants })
}

fn aud_matches(value: &Json, audience: &str) -> bool {
    match value {
        Json::String(s) => s.as_str() == audience,
        Json::Array(items) => {
            let mut found = false;
            for item in items {
                match item {
                    Json::String(s) => {
                        if s.as_str() == audience {
                            found = true;
                        }
                    }
                    _ => return false,
                }
            }
            found
        }
        _ => false,
    }
}

fn as_time(value: &Json) -> Option<f64> {
    match value {
        Json::Number(s) => {
            let n: f64 = s.parse().ok()?;
            if n.is_finite() && n >= 0.0 {
                Some(n)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn verify_signature(key: &ParsedKey, alg: Alg, message: &[u8], signature: &[u8]) -> bool {
    if let Some(stated) = &key.alg {
        if stated.as_str() != alg.as_str() {
            return false;
        }
    }
    match alg {
        Alg::RS256 => verify_rsa(key, message, signature),
        Alg::ES256 => verify_es256(key, message, signature),
        Alg::EdDSA => verify_eddsa(key, message, signature),
    }
}

fn verify_rsa(key: &ParsedKey, message: &[u8], signature: &[u8]) -> bool {
    let (n, e) = match &key.kind {
        KeyKind::Rsa { n, e } => (n, e),
        _ => return false,
    };
    let n = BigUint::from_bytes_be(n);
    let e = BigUint::from_bytes_be(e);
    let public_key = match RsaPublicKey::new(n, e) {
        Ok(k) => k,
        Err(_) => return false,
    };
    let verifying_key = RsaVerifyingKey::<Sha256>::new(public_key);
    let signature = match RsaSignature::try_from(signature) {
        Ok(s) => s,
        Err(_) => return false,
    };
    verifying_key.verify(message, &signature).is_ok()
}

fn verify_es256(key: &ParsedKey, message: &[u8], signature: &[u8]) -> bool {
    let (x, y) = match &key.kind {
        KeyKind::EcP256 { x, y } => (x, y),
        _ => return false,
    };
    let mut point = [0u8; 65];
    point[0] = 4;
    point[1..33].copy_from_slice(x);
    point[33..65].copy_from_slice(y);

    let verifying_key = match P256VerifyingKey::from_sec1_bytes(&point) {
        Ok(k) => k,
        Err(_) => return false,
    };
    let signature = match P256Signature::from_slice(signature) {
        Ok(s) => s,
        Err(_) => return false,
    };
    verifying_key.verify(message, &signature).is_ok()
}

fn verify_eddsa(key: &ParsedKey, message: &[u8], signature: &[u8]) -> bool {
    let x = match &key.kind {
        KeyKind::Ed25519 { x } => x,
        _ => return false,
    };
    let verifying_key = match Ed25519VerifyingKey::from_bytes(x) {
        Ok(k) => k,
        Err(_) => return false,
    };
    let signature = match Ed25519Signature::from_slice(signature) {
        Ok(s) => s,
        Err(_) => return false,
    };
    verifying_key.verify(message, &signature).is_ok()
}

fn read_clock(path: &str) -> Option<i64> {
    let text = std::fs::read_to_string(path).ok()?;
    text.trim().parse::<i64>().ok()
}

struct CheckRequest {
    token: String,
    action: String,
    camera: String,
}

fn check_request(app: &App, req: &CheckRequest) -> (u16, String) {
    let now = match read_clock(&app.clock_file) {
        Some(t) => t,
        None => return (503, "{}".to_string()),
    };

    if !app.store.has_last_good() {
        app.store.ensure_initial(Duration::from_secs(3));
    }

    let (mut keys, fresh) = app.store.snapshot();
    if !fresh {
        return (503, "{}".to_string());
    }

    let token = match parse_token(&req.token) {
        Some(t) => t,
        None => return (401, "{}".to_string()),
    };

    let mut key = keys.usable_for(&token.header.kid, token.header.alg);
    if key.is_none() && !keys.contains_kid(&token.header.kid) {
        app.store
            .fetch_for_unknown(&token.header.kid, &app.jwks_url);
        let (new_keys, still_fresh) = app.store.snapshot();
        if !still_fresh {
            return (503, "{}".to_string());
        }
        keys = new_keys;
        key = keys.usable_for(&token.header.kid, token.header.alg);
    }

    let key = match key {
        Some(k) => k,
        None => return (401, "{}".to_string()),
    };

    if !verify_signature(
        key.as_ref(),
        token.header.alg,
        token.signing_input.as_bytes(),
        &token.signature,
    ) {
        return (401, "{}".to_string());
    }

    let claims = match validate_claims(
        &token.payload,
        &app.issuer,
        &app.audience,
        now as f64,
    ) {
        Some(c) => c,
        None => return (401, "{}".to_string()),
    };

    let allowed = claims.grants.iter().any(|(action, camera)| {
        action.as_str() == req.action.as_str()
            && (camera.as_str() == req.camera.as_str() || camera.as_str() == "*")
    });

    if allowed {
        (200, format!("{{\"sub\":\"{}\"}}", json_escape(&claims.sub)))
    } else {
        (403, "{}".to_string())
    }
}

fn handle_connection(mut stream: TcpStream, app: Arc<App>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_nodelay(true);

    let mut reader = match stream.try_clone() {
        Ok(s) => BufReader::new(s),
        Err(_) => return,
    };

    let mut request_line = String::new();
    match reader.read_line(&mut request_line) {
        Ok(0) => return,
        Ok(_) => {}
        Err(_) => return,
    }

    let mut total = request_line.len();
    let mut headers: Vec<(String, String)> = Vec::new();
    loop {
        let mut line = String::new();
        let n = match reader.read_line(&mut line) {
            Ok(n) => n,
            Err(_) => return,
        };
        if n == 0 {
            break;
        }
        total += n;
        if total > MAX_HEADER_BYTES {
            write_response(&mut stream, 400);
            return;
        }
        let trimmed = line.trim_end_matches(|c| c == '\r' || c == '\n');
        if trimmed.is_empty() {
            break;
        }
        match trimmed.split_once(':') {
            Some((name, value)) => {
                headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
            }
            None => {
                write_response(&mut stream, 400);
                return;
            }
        }
    }

    let mut parts = request_line
        .trim_end_matches(|c| c == '\r' || c == '\n')
        .split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    if method.is_empty()
        || target.is_empty()
        || version.is_empty()
        || parts.next().is_some()
    {
        write_response(&mut stream, 400);
        return;
    }

    let path = target.split('?').next().unwrap_or(target);
    if path != "/check" {
        write_response(&mut stream, 404);
        return;
    }
    if method != "POST" {
        write_response(&mut stream, 405);
        return;
    }

    let mut content_length: Option<usize> = None;
    let mut transfer_encoding: Vec<String> = Vec::new();
    let mut expect_continue = false;
    let mut bad_headers = false;
    for (name, value) in &headers {
        if name.as_str() == "content-length" {
            let length = match value.parse::<usize>() {
                Ok(v) => v,
                Err(_) => {
                    bad_headers = true;
                    0
                }
            };
            if content_length.is_some() && content_length != Some(length) {
                bad_headers = true;
            }
            content_length = Some(length);
        } else if name.as_str() == "transfer-encoding" {
            transfer_encoding.push(value.to_string());
        } else if name.as_str() == "expect" && value.eq_ignore_ascii_case("100-continue") {
            expect_continue = true;
        }
    }

    let mut chunked = false;
    for value in &transfer_encoding {
        for token in value.split(',') {
            let token = token.trim();
            if token.is_empty() {
                continue;
            }
            if token.eq_ignore_ascii_case("chunked") {
                chunked = true;
            } else if !token.eq_ignore_ascii_case("identity") {
                bad_headers = true;
            }
        }
    }
    if chunked && content_length.is_some() {
        bad_headers = true;
    }

    if bad_headers {
        write_response(&mut stream, 400);
        return;
    }

    let body_len = content_length.unwrap_or(0);
    if !chunked && body_len > MAX_BODY_BYTES {
        write_response(&mut stream, 400);
        return;
    }

    if expect_continue {
        let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
        let _ = stream.flush();
    }

    let body = if chunked {
        match read_chunked_body(&mut reader) {
            Some(body) => body,
            None => {
                write_response(&mut stream, 400);
                return;
            }
        }
    } else {
        let mut body = vec![0u8; body_len];
        if body_len > 0 && reader.read_exact(&mut body).is_err() {
            return;
        }
        body
    };

    let req = match parse_check_body(&body) {
        Some(r) => r,
        None => {
            write_response(&mut stream, 400);
            return;
        }
    };

    let (status, response_body) = check_request(app.as_ref(), &req);
    write_response_with_body(&mut stream, status, &response_body);
}

fn read_chunked_body<R: BufRead>(reader: &mut R) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).ok()?;
        if n == 0 || line.len() > 4096 {
            return None;
        }
        let size_text = line.trim_end_matches(|c| c == '\r' || c == '\n');
        let size_text = size_text.split(';').next().unwrap_or("").trim();
        if size_text.is_empty() {
            return None;
        }
        let size = usize::from_str_radix(size_text, 16).ok()?;
        if size == 0 {
            loop {
                let mut trailer = String::new();
                let tn = reader.read_line(&mut trailer).ok()?;
                if tn == 0 || trailer.len() > MAX_HEADER_BYTES {
                    break;
                }
                let trailer = trailer.trim_end_matches(|c| c == '\r' || c == '\n');
                if trailer.is_empty() {
                    break;
                }
            }
            return Some(body);
        }
        if size > MAX_BODY_BYTES - body.len() {
            return None;
        }
        let mut chunk = vec![0u8; size];
        reader.read_exact(&mut chunk).ok()?;
        body.extend_from_slice(&chunk);
        let mut crlf = String::new();
        let cn = reader.read_line(&mut crlf).ok()?;
        if cn == 0 || crlf.len() > 4096 {
            return None;
        }
        if !crlf.trim_end_matches(|c| c == '\r' || c == '\n').is_empty() {
            return None;
        }
    }
}

fn parse_check_body(body: &[u8]) -> Option<CheckRequest> {
    let text = std::str::from_utf8(body).ok()?;
    let value = parse_json(text).ok()?;
    let object = match value {
        Json::Object(o) => o,
        _ => return None,
    };
    if object.len() != 3 {
        return None;
    }

    let mut token = None;
    let mut action = None;
    let mut camera = None;
    for (key, value) in object {
        match key.as_str() {
            "token" => match value {
                Json::String(s) => token = Some(s),
                _ => return None,
            },
            "action" => match value {
                Json::String(s) => action = Some(s),
                _ => return None,
            },
            "camera" => match value {
                Json::String(s) => camera = Some(s),
                _ => return None,
            },
            _ => return None,
        }
    }

    Some(CheckRequest {
        token: token?,
        action: action?,
        camera: camera?,
    })
}

fn write_response(stream: &mut TcpStream, status: u16) {
    write_response_with_body(stream, status, "{}");
}

fn write_response_with_body(stream: &mut TcpStream, status: u16, body: &str) {
    let reason = status_reason(status);
    let response = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status,
        reason,
        body.len(),
        body
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

#[derive(Clone)]
enum Json {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

fn get<'a>(object: &'a [(String, Json)], name: &str) -> Option<&'a Json> {
    for (key, value) in object {
        if key.as_str() == name {
            return Some(value);
        }
    }
    None
}

fn parse_json(s: &str) -> Result<Json, ()> {
    let mut parser = JsonParser {
        s,
        pos: 0,
        depth: 0,
    };
    parser.skip_ws();
    let value = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != s.len() {
        return Err(());
    }
    Ok(value)
}

struct JsonParser<'a> {
    s: &'a str,
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn peek(&self) -> Option<u8> {
        self.s.as_bytes().get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(c) = self.peek() {
            if c == b' ' || c == b'\t' || c == b'\n' || c == b'\r' {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self) -> Result<Json, ()> {
        if self.depth > MAX_JSON_DEPTH {
            return Err(());
        }
        match self.peek().ok_or(())? {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => Ok(Json::String(self.parse_string()?)),
            b't' => {
                self.expect_literal("true")?;
                Ok(Json::Bool(true))
            }
            b'f' => {
                self.expect_literal("false")?;
                Ok(Json::Bool(false))
            }
            b'n' => {
                self.expect_literal("null")?;
                Ok(Json::Null)
            }
            b'-' | b'0'..=b'9' => Ok(Json::Number(self.parse_number()?)),
            _ => Err(()),
        }
    }

    fn parse_object(&mut self) -> Result<Json, ()> {
        self.pos += 1;
        self.depth += 1;
        let mut object: Vec<(String, Json)> = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(Json::Object(object));
        }

        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(());
            }
            let key = self.parse_string()?;
            if object
                .iter()
                .any(|(existing, _)| existing.as_str() == key.as_str())
            {
                return Err(());
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(());
            }
            self.pos += 1;
            self.skip_ws();
            let value = self.parse_value()?;
            object.push((key, value));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(()),
            }
        }

        self.depth -= 1;
        Ok(Json::Object(object))
    }

    fn parse_array(&mut self) -> Result<Json, ()> {
        self.pos += 1;
        self.depth += 1;
        let mut array: Vec<Json> = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(Json::Array(array));
        }

        loop {
            self.skip_ws();
            let value = self.parse_value()?;
            array.push(value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(()),
            }
        }

        self.depth -= 1;
        Ok(Json::Array(array))
    }

    fn parse_string(&mut self) -> Result<String, ()> {
        if self.peek() != Some(b'"') {
            return Err(());
        }
        self.pos += 1;
        let mut out = String::new();

        loop {
            let byte = self.peek().ok_or(())?;
            if byte == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if byte == b'\\' {
                self.pos += 1;
                let escape = self.peek().ok_or(())?;
                match escape {
                    b'"' => {
                        out.push('"');
                        self.pos += 1;
                    }
                    b'\\' => {
                        out.push('\\');
                        self.pos += 1;
                    }
                    b'/' => {
                        out.push('/');
                        self.pos += 1;
                    }
                    b'b' => {
                        out.push('\u{08}');
                        self.pos += 1;
                    }
                    b'f' => {
                        out.push('\u{0C}');
                        self.pos += 1;
                    }
                    b'n' => {
                        out.push('\n');
                        self.pos += 1;
                    }
                    b'r' => {
                        out.push('\r');
                        self.pos += 1;
                    }
                    b't' => {
                        out.push('\t');
                        self.pos += 1;
                    }
                    b'u' => {
                        self.pos += 1;
                        let cp = self.read_hex4()?;
                        if (0xD800..=0xDBFF).contains(&cp) {
                            if self.peek() != Some(b'\\') {
                                return Err(());
                            }
                            self.pos += 1;
                            if self.peek() != Some(b'u') {
                                return Err(());
                            }
                            self.pos += 1;
                            let low = self.read_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(());
                            }
                            let scalar =
                                0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                            out.push(char::from_u32(scalar).ok_or(())?);
                        } else if (0xDC00..=0xDFFF).contains(&cp) {
                            return Err(());
                        } else {
                            out.push(char::from_u32(cp).ok_or(())?);
                        }
                    }
                    _ => return Err(()),
                }
            } else {
                let ch = self.s[self.pos..].chars().next().ok_or(())?;
                if (ch as u32) < 0x20 {
                    return Err(());
                }
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
    }

    fn read_hex4(&mut self) -> Result<u32, ()> {
        let bytes = self.s.as_bytes();
        if self.pos + 4 > bytes.len() {
            return Err(());
        }
        let mut value = 0u32;
        for i in 0..4 {
            let digit = match bytes[self.pos + i] {
                b'0'..=b'9' => (bytes[self.pos + i] - b'0') as u32,
                b'a'..=b'f' => (bytes[self.pos + i] - b'a' + 10) as u32,
                b'A'..=b'F' => (bytes[self.pos + i] - b'A' + 10) as u32,
                _ => return Err(()),
            };
            value = (value << 4) | digit;
        }
        self.pos += 4;
        Ok(value)
    }

    fn parse_number(&mut self) -> Result<String, ()> {
        let start = self.pos;

        if self.peek() == Some(b'-') {
            self.pos += 1;
        }

        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(());
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(()),
        }

        if self.peek() == Some(b'.') {
            self.pos += 1;
            let mut digits = 0;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
                digits += 1;
            }
            if digits == 0 {
                return Err(());
            }
        }

        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                self.pos += 1;
            }
            let mut digits = 0;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
                digits += 1;
            }
            if digits == 0 {
                return Err(());
            }
        }

        Ok(self.s[start..self.pos].to_string())
    }

    fn expect_literal(&mut self, literal: &str) -> Result<(), ()> {
        if self.s[self.pos..].starts_with(literal) {
            self.pos += literal.len();
            Ok(())
        } else {
            Err(())
        }
    }
}

fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }

    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut nbits: u32 = 0;

    for &byte in bytes {
        let value = match byte {
            b'A'..=b'Z' => (byte - b'A') as u32,
            b'a'..=b'z' => (byte - b'a' + 26) as u32,
            b'0'..=b'9' => (byte - b'0' + 52) as u32,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };

        acc = (acc << 6) | value;
        nbits += 6;
        if nbits >= 8 {
            nbits -= 8;
            out.push((acc >> nbits) as u8);
            if nbits > 0 {
                acc &= (1u32 << nbits) - 1;
            } else {
                acc = 0;
            }
        }
    }

    if nbits > 0 && acc != 0 {
        return None;
    }

    Some(out)
}
