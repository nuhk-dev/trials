use std::collections::{HashMap, HashSet};
use std::env;
use std::fmt;
use std::io::{self, BufRead, BufReader, Cursor, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ring::signature::{
    RsaPublicKeyComponents, UnparsedPublicKey, ECDSA_P256_SHA256_FIXED, ED25519,
    RSA_PKCS1_2048_8192_SHA256,
};
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

const MAX_TOKEN: usize = 8192;
const MAX_BODY: usize = 1024 * 1024;
const MAX_HEADER: usize = 16 * 1024;
const MAX_JWKS: usize = 256 * 1024;
const GOOD_FRESH: Duration = Duration::from_secs(20);
const FETCH_PERIOD: Duration = Duration::from_secs(5);
const RETRY_PERIOD: Duration = Duration::from_secs(1);
const UNKNOWN_FETCH_MIN: Duration = Duration::from_secs(1);
const FETCH_WAIT: Duration = Duration::from_millis(2500);

fn main() {
    let port: u16 = env::var("PORT")
        .expect("PORT must be set")
        .parse()
        .expect("PORT must be a number");
    let issuer = env::var("ISSUER").unwrap_or_default();
    let audience = env::var("AUDIENCE").unwrap_or_default();
    let jwks_url = env::var("JWKS_URL").expect("JWKS_URL must be set");
    let clock_file = env::var("CLOCK_FILE").expect("CLOCK_FILE must be set");

    let listener = TcpListener::bind(("127.0.0.1", port)).expect("bind 127.0.0.1:$PORT");
    let config = Arc::new(Config {
        issuer,
        audience,
        clock_file,
    });
    let keys = KeyManager::new(jwks_url);
    KeyManager::start(&keys);

    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                let config = Arc::clone(&config);
                let keys = Arc::clone(&keys);
                thread::spawn(move || handle_connection(stream, config, keys));
            }
            Err(_) => continue,
        }
    }
}

struct Config {
    issuer: String,
    audience: String,
    clock_file: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Alg {
    Rs256,
    Es256,
    EdDsa,
}

impl Alg {
    fn parse(value: &str) -> Option<Alg> {
        match value {
            "RS256" => Some(Alg::Rs256),
            "ES256" => Some(Alg::Es256),
            "EdDSA" => Some(Alg::EdDsa),
            _ => None,
        }
    }
}

#[derive(Clone)]
struct KeyMaterial {
    alg: Option<Alg>,
    kind: KeyKind,
}

#[derive(Clone)]
enum KeyKind {
    Rsa { n: Vec<u8>, e: Vec<u8> },
    EcP256 { point: Vec<u8> },
    Ed25519 { x: Vec<u8> },
}

struct KeyState {
    keys: HashMap<String, KeyMaterial>,
    last_good: Option<Instant>,
    next_fetch: Instant,
    fetch_requested: bool,
    fetch_in_progress: bool,
    fetch_finished: u64,
    last_unknown_fetch: Option<Instant>,
}

struct KeyManager {
    url: String,
    state: Mutex<KeyState>,
    cv: Condvar,
}

impl KeyManager {
    fn new(url: String) -> Arc<Self> {
        Arc::new(KeyManager {
            url,
            state: Mutex::new(KeyState {
                keys: HashMap::new(),
                last_good: None,
                next_fetch: Instant::now(),
                fetch_requested: false,
                fetch_in_progress: false,
                fetch_finished: 0,
                last_unknown_fetch: None,
            }),
            cv: Condvar::new(),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, KeyState> {
        match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn start(manager: &Arc<Self>) {
        let manager = Arc::clone(manager);
        thread::spawn(move || manager.worker());
    }

    fn worker(&self) {
        loop {
            let mut state = self.lock();
            loop {
                if state.fetch_requested {
                    state.fetch_requested = false;
                    break;
                }
                let now = Instant::now();
                if now >= state.next_fetch {
                    break;
                }
                let wait = state.next_fetch.duration_since(now);
                let (next, _) = self
                    .cv
                    .wait_timeout(state, wait)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                state = next;
            }
            state.fetch_in_progress = true;
            drop(state);

            let started = Instant::now();
            let url = self.url.clone();
            let result = std::panic::catch_unwind(move || fetch_jwks(&url))
                .ok()
                .flatten();

            let mut state = self.lock();
            match result {
                Some(keys) => {
                    state.keys = keys;
                    state.last_good = Some(Instant::now());
                    state.next_fetch = started + FETCH_PERIOD;
                    if state.next_fetch <= Instant::now() {
                        state.next_fetch = Instant::now();
                    }
                }
                None => {
                    state.next_fetch = Instant::now() + RETRY_PERIOD;
                }
            }
            state.fetch_in_progress = false;
            state.fetch_finished = state.fetch_finished.wrapping_add(1);
            self.cv.notify_all();
        }
    }

    fn request_fetch_and_wait(&self) {
        let deadline = Instant::now() + FETCH_WAIT;
        let mut state = self.lock();
        let now = Instant::now();
        let can_trigger = match state.last_unknown_fetch {
            None => true,
            Some(previous) => now.saturating_duration_since(previous) >= UNKNOWN_FETCH_MIN,
        };
        if can_trigger {
            state.last_unknown_fetch = Some(now);
            state.fetch_requested = true;
            self.cv.notify_all();
        }
        let waiting = can_trigger || state.fetch_requested || state.fetch_in_progress;
        if !waiting {
            return;
        }
        let start_finished = state.fetch_finished;
        while state.fetch_finished == start_finished
            || state.fetch_requested
            || state.fetch_in_progress
        {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let wait = deadline.saturating_duration_since(now);
            let (next, _) = self
                .cv
                .wait_timeout(state, wait)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state = next;
        }
    }
}

enum KeyLookup {
    Unavailable,
    Unknown,
    Key(KeyMaterial),
}

fn keys_fresh(state: &KeyState) -> bool {
    match state.last_good {
        Some(t) => Instant::now().saturating_duration_since(t) < GOOD_FRESH,
        None => false,
    }
}

fn lookup_key(manager: &KeyManager, kid: &str) -> KeyLookup {
    {
        let state = manager.lock();
        if !keys_fresh(&state) {
            return KeyLookup::Unavailable;
        }
        if let Some(key) = state.keys.get(kid) {
            return KeyLookup::Key(key.clone());
        }
    }

    manager.request_fetch_and_wait();

    let state = manager.lock();
    if !keys_fresh(&state) {
        return KeyLookup::Unavailable;
    }
    match state.keys.get(kid) {
        Some(key) => KeyLookup::Key(key.clone()),
        None => KeyLookup::Unknown,
    }
}

fn fetch_jwks(url: &str) -> Option<HashMap<String, KeyMaterial>> {
    let url = url.to_owned();
    let (sender, receiver) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let _ = sender.send(fetch_jwks_inner(&url));
    });
    receiver
        .recv_timeout(Duration::from_secs(2))
        .ok()
        .flatten()
}

fn fetch_jwks_inner(url: &str) -> Option<HashMap<String, KeyMaterial>> {
    let agent = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(Duration::from_secs(2))
        .build();
    let response = agent.get(url).call().ok()?;
    if response.status() != 200 {
        return None;
    }
    let mut body = Vec::new();
    response
        .into_reader()
        .take((MAX_JWKS + 1) as u64)
        .read_to_end(&mut body)
        .ok()?;
    if body.len() > MAX_JWKS {
        return None;
    }
    parse_jwks(&body)
}

fn parse_jwks(body: &[u8]) -> Option<HashMap<String, KeyMaterial>> {
    let parsed: Value = serde_json::from_slice(body).ok()?;
    let root = parsed.as_object()?;
    let keys = root.get("keys")?.as_array()?;

    let mut counts: HashMap<String, usize> = HashMap::new();
    for key in keys {
        if let Some(object) = key.as_object() {
            if let Some(Value::String(kid)) = object.get("kid") {
                if !kid.is_empty() {
                    *counts.entry(kid.clone()).or_insert(0) += 1;
                }
            }
        }
    }

    let mut result = HashMap::new();
    for key in keys {
        if let Some((kid, material)) = parse_jwk(key) {
            if counts.get(&kid).copied().unwrap_or(0) == 1 {
                result.insert(kid, material);
            }
        }
    }
    Some(result)
}

fn parse_jwk(value: &Value) -> Option<(String, KeyMaterial)> {
    let object = value.as_object()?;
    let kid = match object.get("kid")? {
        Value::String(s) if !s.is_empty() => s.clone(),
        _ => return None,
    };
    let kty = object.get("kty")?.as_str()?;

    match object.get("use") {
        None => {}
        Some(Value::String(s)) if s.as_str() == "sig" => {}
        Some(_) => return None,
    }

    let alg = match object.get("alg") {
        None => None,
        Some(Value::String(s)) => Some(Alg::parse(s.as_str())?),
        Some(_) => return None,
    };

    match kty {
        "RSA" => {
            if let Some(a) = alg {
                if a != Alg::Rs256 {
                    return None;
                }
            }
            let n = decode_b64(object.get("n")?.as_str()?)?;
            let e = decode_b64(object.get("e")?.as_str()?)?;
            let n = strip_leading_zeros(&n);
            let e = strip_leading_zeros(&e);
            let bits = rsa_bits(n);
            if e.is_empty() || bits < 2048 || bits > 8192 {
                return None;
            }
            Some((
                kid,
                KeyMaterial {
                    alg,
                    kind: KeyKind::Rsa {
                        n: n.to_vec(),
                        e: e.to_vec(),
                    },
                },
            ))
        }
        "EC" => {
            if let Some(a) = alg {
                if a != Alg::Es256 {
                    return None;
                }
            }
            if object.get("crv")?.as_str()? != "P-256" {
                return None;
            }
            let x = decode_b64(object.get("x")?.as_str()?)?;
            let y = decode_b64(object.get("y")?.as_str()?)?;
            if x.len() != 32 || y.len() != 32 {
                return None;
            }
            let mut point = Vec::with_capacity(65);
            point.push(4);
            point.extend_from_slice(&x);
            point.extend_from_slice(&y);
            Some((
                kid,
                KeyMaterial {
                    alg,
                    kind: KeyKind::EcP256 { point },
                },
            ))
        }
        "OKP" => {
            if let Some(a) = alg {
                if a != Alg::EdDsa {
                    return None;
                }
            }
            if object.get("crv")?.as_str()? != "Ed25519" {
                return None;
            }
            let x = decode_b64(object.get("x")?.as_str()?)?;
            if x.len() != 32 {
                return None;
            }
            Some((
                kid,
                KeyMaterial {
                    alg,
                    kind: KeyKind::Ed25519 { x },
                },
            ))
        }
        _ => None,
    }
}

fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let mut start = 0;
    while start < bytes.len() && bytes[start] == 0 {
        start += 1;
    }
    &bytes[start..]
}

fn rsa_bits(bytes: &[u8]) -> usize {
    let mut start = 0;
    while start < bytes.len() && bytes[start] == 0 {
        start += 1;
    }
    if start == bytes.len() {
        return 0;
    }
    (bytes.len() - start - 1) * 8 + (8 - bytes[start].leading_zeros() as usize)
}

fn verify_signature(key: &KeyMaterial, alg: Alg, message: &[u8], signature: &[u8]) -> bool {
    if let Some(key_alg) = key.alg {
        if key_alg != alg {
            return false;
        }
    }
    match (&key.kind, alg) {
        (KeyKind::Rsa { n, e }, Alg::Rs256) => {
            let components = RsaPublicKeyComponents {
                n: n.as_slice(),
                e: e.as_slice(),
            };
            components
                .verify(&RSA_PKCS1_2048_8192_SHA256, message, signature)
                .is_ok()
        }
        (KeyKind::EcP256 { point }, Alg::Es256) => {
            let public_key = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point.as_slice());
            public_key.verify(message, signature).is_ok()
        }
        (KeyKind::Ed25519 { x }, Alg::EdDsa) => {
            let public_key = UnparsedPublicKey::new(&ED25519, x.as_slice());
            public_key.verify(message, signature).is_ok()
        }
        _ => false,
    }
}

struct ParsedToken {
    alg: Alg,
    kid: String,
    signing_input: String,
    signature: Vec<u8>,
    payload: Map<String, Value>,
}

fn parse_token(token: &str) -> Option<ParsedToken> {
    if token.len() > MAX_TOKEN {
        return None;
    }
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return None;
    }

    let header_bytes = decode_b64(parts[0])?;
    let payload_bytes = decode_b64(parts[1])?;
    let signature = decode_b64(parts[2])?;
    if signature.is_empty() {
        return None;
    }

    let header_value: StrictValue = serde_json::from_slice(&header_bytes).ok()?;
    let payload_value: StrictValue = serde_json::from_slice(&payload_bytes).ok()?;

    let header = match header_value.0 {
        Value::Object(object) => object,
        _ => return None,
    };
    let payload = match payload_value.0 {
        Value::Object(object) => object,
        _ => return None,
    };

    let alg = Alg::parse(header.get("alg")?.as_str()?)?;
    let typ = header.get("typ")?.as_str()?;
    if !typ.eq_ignore_ascii_case("at+jwt") {
        return None;
    }
    let kid = match header.get("kid")? {
        Value::String(s) if !s.is_empty() => s.clone(),
        _ => return None,
    };
    if header.contains_key("crit") {
        return None;
    }

    let signing_input = format!("{}.{}", parts[0], parts[1]);
    Some(ParsedToken {
        alg,
        kid,
        signing_input,
        signature,
        payload,
    })
}

struct Grant {
    action: String,
    camera: String,
}

struct Claims {
    sub: String,
    grants: Vec<Grant>,
}

fn check_claims(
    payload: &Map<String, Value>,
    issuer: &str,
    audience: &str,
    now: f64,
) -> Option<Claims> {
    if payload.get("iss")?.as_str()? != issuer {
        return None;
    }

    let aud_ok = match payload.get("aud")? {
        Value::String(s) => s.as_str() == audience,
        Value::Array(items) => {
            let mut found = false;
            for item in items {
                match item.as_str() {
                    Some(s) => {
                        if s == audience {
                            found = true;
                        }
                    }
                    None => return None,
                }
            }
            found
        }
        _ => false,
    };
    if !aud_ok {
        return None;
    }

    let sub = match payload.get("sub")? {
        Value::String(s) if !s.is_empty() => s.clone(),
        _ => return None,
    };

    let exp = json_number(payload.get("exp")?)?;
    let iat = json_number(payload.get("iat")?)?;
    let nbf = match payload.get("nbf") {
        None => None,
        Some(value) => Some(json_number(value)?),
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

    let grants_value = payload.get("grants")?;
    let grants_array = grants_value.as_array()?;
    let mut grants = Vec::with_capacity(grants_array.len());
    for grant in grants_array {
        let object = grant.as_object()?;
        if object.len() != 2 {
            return None;
        }
        let action = match object.get("action")? {
            Value::String(s) => s.clone(),
            _ => return None,
        };
        let camera = match object.get("camera")? {
            Value::String(s) => s.clone(),
            _ => return None,
        };
        grants.push(Grant { action, camera });
    }

    Some(Claims { sub, grants })
}

fn json_number(value: &Value) -> Option<f64> {
    if !value.is_number() {
        return None;
    }
    let number = value.as_f64()?;
    if !number.is_finite() || number < 0.0 {
        return None;
    }
    Some(number)
}

fn read_clock(path: &str) -> Option<i128> {
    let content = std::fs::read_to_string(path).ok()?;
    content.trim().parse::<i128>().ok()
}

fn decode_b64(value: &str) -> Option<Vec<u8>> {
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    if value.len() % 4 == 1 {
        return None;
    }
    let decoded = URL_SAFE_NO_PAD.decode(value).ok()?;
    if URL_SAFE_NO_PAD.encode(&decoded) != value {
        return None;
    }
    Some(decoded)
}

struct CheckBody {
    token: String,
    action: String,
    camera: String,
}

fn parse_check_body(body: &[u8]) -> Option<CheckBody> {
    let value: StrictValue = serde_json::from_slice(body).ok()?;
    let object = match value.0 {
        Value::Object(object) => object,
        _ => return None,
    };
    if object.len() != 3 {
        return None;
    }
    let token = match object.get("token")? {
        Value::String(s) => s.clone(),
        _ => return None,
    };
    let action = match object.get("action")? {
        Value::String(s) => s.clone(),
        _ => return None,
    };
    let camera = match object.get("camera")? {
        Value::String(s) => s.clone(),
        _ => return None,
    };
    Some(CheckBody {
        token,
        action,
        camera,
    })
}

struct HttpRequest {
    method: String,
    path: String,
    body: Vec<u8>,
}

fn handle_connection(mut stream: TcpStream, config: Arc<Config>, keys: Arc<KeyManager>) {
    let request = match read_request(&mut stream) {
        Ok(request) => request,
        Err(()) => {
            let _ = write_response(&mut stream, 400, b"{}");
            return;
        }
    };

    if request.path != "/check" {
        let _ = write_response(&mut stream, 404, b"{}");
        return;
    }
    if request.method != "POST" {
        let _ = write_response(&mut stream, 405, b"{}");
        return;
    }

    let body = match parse_check_body(&request.body) {
        Some(body) => body,
        None => {
            let _ = write_response(&mut stream, 400, b"{}");
            return;
        }
    };

    {
        let state = keys.lock();
        if !keys_fresh(&state) {
            let _ = write_response(&mut stream, 503, b"{}");
            return;
        }
    }

    let now = match read_clock(&config.clock_file) {
        Some(value) => value as f64,
        None => {
            let _ = write_response(&mut stream, 503, b"{}");
            return;
        }
    };

    let parsed = match parse_token(&body.token) {
        Some(token) => token,
        None => {
            let _ = write_response(&mut stream, 401, b"{}");
            return;
        }
    };

    let key = match lookup_key(&keys, &parsed.kid) {
        KeyLookup::Unavailable => {
            let _ = write_response(&mut stream, 503, b"{}");
            return;
        }
        KeyLookup::Unknown => {
            let _ = write_response(&mut stream, 401, b"{}");
            return;
        }
        KeyLookup::Key(key) => key,
    };

    if !verify_signature(
        &key,
        parsed.alg,
        parsed.signing_input.as_bytes(),
        &parsed.signature,
    ) {
        let _ = write_response(&mut stream, 401, b"{}");
        return;
    }

    let claims = match check_claims(&parsed.payload, &config.issuer, &config.audience, now) {
        Some(claims) => claims,
        None => {
            let _ = write_response(&mut stream, 401, b"{}");
            return;
        }
    };

    let allowed = claims
        .grants
        .iter()
        .any(|grant| grant.action == body.action && (grant.camera == body.camera || grant.camera == "*"));
    if !allowed {
        let _ = write_response(&mut stream, 403, b"{}");
        return;
    }

    let response_body = match serde_json::to_vec(&serde_json::json!({ "sub": claims.sub })) {
        Ok(body) => body,
        Err(_) => {
            let _ = write_response(&mut stream, 500, b"{}");
            return;
        }
    };
    let _ = write_response(&mut stream, 200, &response_body);
}

fn read_request(stream: &mut TcpStream) -> Result<HttpRequest, ()> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(end) = find_header_end(&buffer) {
            break end;
        }
        if buffer.len() > MAX_HEADER {
            return Err(());
        }
        let read = stream.read(&mut chunk).map_err(|_| ())?;
        if read == 0 {
            return Err(());
        }
        buffer.extend_from_slice(&chunk[..read]);
    };
    if header_end > MAX_HEADER {
        return Err(());
    }

    let header_text = std::str::from_utf8(&buffer[..header_end - 4]).map_err(|_| ())?;
    let body_prefix = buffer[header_end..].to_vec();

    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().ok_or(())?;
    let mut request_parts = request_line.split_whitespace();
    let method = request_parts.next().ok_or(())?.to_owned();
    let target = request_parts.next().ok_or(())?;
    let version = request_parts.next().ok_or(())?;
    if request_parts.next().is_some() || !version.starts_with("HTTP/") {
        return Err(());
    }
    let path = target.split('?').next().unwrap_or(target).to_owned();

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut expect_continue = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line.split_once(':').ok_or(())?;
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            let length: usize = value.parse().map_err(|_| ())?;
            if let Some(previous) = content_length {
                if previous != length {
                    return Err(());
                }
            }
            content_length = Some(length);
        } else if name.eq_ignore_ascii_case("transfer-encoding")
            && value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
        {
            chunked = true;
        } else if name.eq_ignore_ascii_case("expect")
            && value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("100-continue"))
        {
            expect_continue = true;
        }
    }

    if let Some(length) = content_length {
        if length > MAX_BODY {
            return Err(());
        }
    }
    if expect_continue && (chunked || content_length.unwrap_or(0) > 0) {
        stream
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .map_err(|_| ())?;
        stream.flush().map_err(|_| ())?;
    }

    let body = {
        let mut reader = BufReader::new(Cursor::new(body_prefix).chain(&mut *stream));
        if chunked {
            read_chunked(&mut reader).map_err(|_| ())?
        } else if let Some(length) = content_length {
            let mut body = Vec::with_capacity(length.min(MAX_BODY));
            let read = reader
                .by_ref()
                .take(length as u64)
                .read_to_end(&mut body)
                .map_err(|_| ())?;
            if read != length {
                return Err(());
            }
            body
        } else {
            Vec::new()
        }
    };

    Ok(HttpRequest {
        method,
        path,
        body,
    })
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|position| position + 4)
}

fn read_chunked<R: BufRead>(reader: &mut R) -> io::Result<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let line = match read_line_limited(reader, 1024)? {
            Some(line) => line,
            None => return Err(invalid_data()),
        };
        if !line.ends_with('\n') {
            return Err(invalid_data());
        }
        let line = line.trim_end_matches(|c| c == '\r' || c == '\n');
        let size_text = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16).map_err(|_| invalid_data())?;
        if size == 0 {
            let mut trailers = 0usize;
            loop {
                if trailers > 1024 {
                    return Err(invalid_data());
                }
                let trailer = match read_line_limited(reader, 1024)? {
                    Some(trailer) => trailer,
                    None => return Err(invalid_data()),
                };
                if !trailer.ends_with('\n') {
                    return Err(invalid_data());
                }
                if trailer.trim_end_matches(|c| c == '\r' || c == '\n').is_empty() {
                    break;
                }
                trailers += 1;
            }
            break;
        }
        if body
            .len()
            .checked_add(size)
            .map_or(true, |total| total > MAX_BODY)
        {
            return Err(invalid_data());
        }
        let mut chunk = vec![0u8; size];
        reader.read_exact(&mut chunk)?;
        body.extend_from_slice(&chunk);
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf)?;
        if &crlf != b"\r\n" {
            return Err(invalid_data());
        }
    }
    Ok(body)
}

fn read_line_limited<R: BufRead>(reader: &mut R, max: usize) -> io::Result<Option<String>> {
    let mut line = Vec::new();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if line.is_empty() {
                return Ok(None);
            }
            return String::from_utf8(line)
                .map(Some)
                .map_err(|_| invalid_data());
        }
        if let Some(position) = available.iter().position(|&byte| byte == b'\n') {
            if line.len() + position + 1 > max {
                return Err(invalid_data());
            }
            line.extend_from_slice(&available[..=position]);
            reader.consume(position + 1);
            return String::from_utf8(line)
                .map(Some)
                .map_err(|_| invalid_data());
        }
        if line.len() + available.len() > max {
            return Err(invalid_data());
        }
        line.extend_from_slice(available);
        let consumed = available.len();
        reader.consume(consumed);
    }
}

fn invalid_data() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP body")
}

fn write_response(stream: &mut TcpStream, status: u16, body: &[u8]) -> io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n",
        status,
        reason,
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

struct StrictValue(Value);

impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(StrictVisitor)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = StrictValue;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("any JSON value")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(StrictValue(Value::Bool(value)))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(StrictValue(Value::Number(Number::from(value))))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(StrictValue(Value::Number(Number::from(value))))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        match Number::from_f64(value) {
            Some(number) => Ok(StrictValue(Value::Number(number))),
            None => Err(de::Error::custom("non-finite JSON number")),
        }
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(StrictValue(Value::String(value.to_owned())))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(StrictValue(Value::String(value)))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(StrictValue(Value::Null))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(StrictValue(Value::Null))
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        StrictValue::deserialize(deserializer)
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element::<StrictValue>()? {
            values.push(value.0);
        }
        Ok(StrictValue(Value::Array(values)))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut object = Map::new();
        let mut seen: HashSet<String> = HashSet::new();
        while let Some(name) = map.next_key::<String>()? {
            if !seen.insert(name.clone()) {
                return Err(de::Error::custom("duplicate JSON object name"));
            }
            let value = map.next_value::<StrictValue>()?;
            object.insert(name, value.0);
        }
        Ok(StrictValue(Value::Object(object)))
    }
}
