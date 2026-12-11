//! End-to-end tests: run the real binary against a fake key server, a real
//! clock file and real ES256/EdDSA/RS256 tokens signed in-process.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use app::b64::encode as b64u;

const ISS: &str = "test-iss";
const AUD: &str = "test-aud";
const NOW: &str = "1000500";

// ---------------------------------------------------------------- keys

struct RsaMat {
    sk: rsa::RsaPrivateKey,
    n: String,
    e: String,
}

struct Keys {
    ec: p256::ecdsa::SigningKey,
    ecx: String,
    ecy: String,
    ed: ed25519_dalek::SigningKey,
    edx: String,
    rsa: RsaMat,
}

struct DetRng(u64);
impl rand_core::RngCore for DetRng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0
    }
    fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let mut i = 0;
        while i < dest.len() {
            let v = self.next_u64().to_le_bytes();
            for b in v {
                if i < dest.len() {
                    dest[i] = b;
                    i += 1;
                }
            }
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}
impl rand_core::CryptoRng for DetRng {}

fn keys() -> &'static Keys {
    static K: OnceLock<Keys> = OnceLock::new();
    K.get_or_init(|| {
        use rsa::traits::PublicKeyParts;
        let ec = p256::ecdsa::SigningKey::from_slice(&[0x42u8; 32]).unwrap();
        let ep = ec.verifying_key().to_encoded_point(false);
        let b = ep.as_bytes();
        let ed = ed25519_dalek::SigningKey::from_bytes(&[0x11u8; 32]);
        let mut rng = DetRng(0x2468ACEF);
        let sk = rsa::RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let pk = sk.to_public_key();
        let rsa = RsaMat {
            n: b64u(&pk.n().to_bytes_be()),
            e: b64u(&pk.e().to_bytes_be()),
            sk,
        };
        Keys {
            ecx: b64u(&b[1..33]),
            ecy: b64u(&b[33..65]),
            ec,
            edx: b64u(&ed.verifying_key().to_bytes()),
            ed,
            rsa,
        }
    })
}

fn ec_sign(msg: &str) -> Vec<u8> {
    use signature::Signer;
    let s: p256::ecdsa::Signature = keys().ec.sign(msg.as_bytes());
    let v = s.to_bytes().to_vec();
    assert_eq!(v.len(), 64, "ES256 signature must be fixed-width r||s");
    v
}
fn ed_sign(msg: &str) -> Vec<u8> {
    use ed25519_dalek::Signer;
    let v = keys().ed.sign(msg.as_bytes()).to_bytes().to_vec();
    assert_eq!(v.len(), 64);
    v
}
fn rsa_sign(msg: &str) -> Vec<u8> {
    use signature::{SignatureEncoding, Signer};
    let v = rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(keys().rsa.sk.clone())
        .sign(msg.as_bytes())
        .to_vec();
    assert_eq!(v.len(), 256, "RS256 signature must be the raw EMSA block");
    v
}

// ------------------------------------------------------------- tokens

type SignFn = fn(&str) -> Vec<u8>;

/// JWS compact: the signature covers `b64url(header) + "." + b64url(payload)`.
fn make_tok(alg: &str, kid: &str, payload: &str, sign: SignFn) -> String {
    let p0 = b64u(format!(r#"{{"alg":"{alg}","typ":"at+jwt","kid":"{kid}"}}"#).as_bytes());
    let p1 = b64u(payload.as_bytes());
    let sig = sign(&format!("{p0}.{p1}"));
    format!("{p0}.{p1}.{}", b64u(&sig))
}
/// Same shape but with arbitrary signature bytes (never valid).
fn make_raw_tok(alg: &str, kid: &str, payload: &str, sig: &[u8]) -> String {
    let p0 = b64u(format!(r#"{{"alg":"{alg}","typ":"at+jwt","kid":"{kid}"}}"#).as_bytes());
    format!("{}.{}.{}", p0, b64u(payload.as_bytes()), b64u(sig))
}
/// JWS with an arbitrary header object; the signature covers header.payload.
fn make_tok_header(header: &str, payload: &str, sign: &dyn Fn(&str) -> Vec<u8>) -> String {
    let p0 = b64u(header.as_bytes());
    let p1 = b64u(payload.as_bytes());
    let sig = sign(&format!("{p0}.{p1}"));
    format!("{p0}.{p1}.{}", b64u(&sig))
}
fn tok_ec(payload: &str) -> String {
    make_tok("ES256", "ec-kid", payload, ec_sign)
}
fn tok_ed(payload: &str) -> String {
    make_tok("EdDSA", "ed-kid", payload, ed_sign)
}
fn tok_rsa(payload: &str) -> String {
    make_tok("RS256", "rsa-kid", payload, rsa_sign)
}

fn pay(iss: &str, aud_json: &str, sub: &str, exp: i64, iat: i64, nbf: Option<i64>, grants: &str) -> String {
    let n = match nbf {
        Some(n) => format!(r#","nbf":{n}"#),
        None => String::new(),
    };
    format!(
        r#"{{"iss":"{iss}","aud":{aud_json},"sub":"{sub}","exp":{exp},"iat":{iat}{n},"grants":[{grants}]}}"#
    )
}
fn pay_ok() -> String {
    pay(ISS, &format!(r#""{AUD}""#), "alice", 1001000, 1000000, None, r#"{"action":"view","camera":"cam1"}"#)
}

// ----------------------------------------------------------- jwks srv

#[derive(Clone)]
struct Serve {
    code: u16,
    body: String,
    hang: bool,
}

struct JwksSrv {
    port: u16,
    serve: Arc<Mutex<Serve>>,
    hits: Arc<AtomicUsize>,
    /// request-target of every request line seen, e.g. "/jwks"
    paths: Arc<Mutex<Vec<String>>>,
}

fn k_ec() -> String {
    let k = keys();
    format!(r#"{{"kty":"EC","crv":"P-256","kid":"ec-kid","x":"{}","y":"{}"}}"#, k.ecx, k.ecy)
}
fn k_ed() -> String {
    format!(r#"{{"kty":"OKP","crv":"Ed25519","kid":"ed-kid","x":"{}"}}"#, keys().edx)
}
fn k_rsa() -> String {
    let k = keys();
    format!(r#"{{"kty":"RSA","kid":"rsa-kid","n":"{}","e":"{}"}}"#, k.rsa.n, k.rsa.e)
}
fn jwks_full() -> String {
    format!(r#"{{"keys":[{},{},{}]}}"#, k_ec(), k_ed(), k_rsa())
}
fn jwks_empty() -> String {
    r#"{"keys":[]}"#.to_string()
}

impl JwksSrv {
    fn start(code: u16, body: String) -> JwksSrv {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let serve = Arc::new(Mutex::new(Serve { code, body, hang: false }));
        let hits = Arc::new(AtomicUsize::new(0));
        let paths = Arc::new(Mutex::new(Vec::new()));
        let (s2, h2, p2) = (serve.clone(), hits.clone(), paths.clone());
        thread::spawn(move || {
            for c in listener.incoming().flatten() {
                let (s, h, p) = (s2.clone(), h2.clone(), p2.clone());
                thread::spawn(move || handle_conn(c, s, h, p));
            }
        });
        JwksSrv { port, serve, hits, paths }
    }
    fn set(&self, code: u16, body: String) {
        *self.serve.lock().unwrap() = Serve { code, body, hang: false };
    }
    fn set_hang(&self) {
        self.serve.lock().unwrap().hang = true;
    }
    fn hits(&self) -> usize {
        self.hits.load(Ordering::Relaxed)
    }
    /// every path the server was asked for
    fn paths(&self) -> Vec<String> {
        self.paths.lock().unwrap().clone()
    }
}

fn handle_conn(
    mut c: TcpStream,
    serve: Arc<Mutex<Serve>>,
    hits: Arc<AtomicUsize>,
    paths: Arc<Mutex<Vec<String>>>,
) {
    c.set_read_timeout(Some(Duration::from_secs(30))).ok();
    let mut v = Vec::new();
    let mut tmp = [0u8; 512];
    while !v.windows(4).any(|w| w == b"\r\n\r\n") {
        match c.read(&mut tmp) {
            Ok(0) | Err(_) => break,
            Ok(n) => v.extend_from_slice(&tmp[..n]),
        }
    }
    hits.fetch_add(1, Ordering::Relaxed);
    // record the request-target from the request line, e.g. "GET /jwks HTTP/1.1"
    if let Some(line) = String::from_utf8_lossy(&v).lines().next() {
        let target = line.split_whitespace().nth(1).unwrap_or("?").to_string();
        paths.lock().unwrap().push(target);
    }
    let (code, body, hang) = {
        let g = serve.lock().unwrap();
        (g.code, g.body.clone(), g.hang)
    };
    if hang {
        // accept the connection and never answer: exercises fetch timeouts
        thread::sleep(Duration::from_secs(60));
        return;
    }
    let reason = match code {
        200 => "OK",
        404 => "Not Found",
        _ => "Service Unavailable",
    };
    let head = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = c.write_all(head.as_bytes());
    let _ = c.write_all(body.as_bytes());
    let _ = c.flush();
}

// --------------------------------------------------------------- app

struct App {
    child: Child,
    port: u16,
    clock: PathBuf,
}

impl Drop for App {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.clock);
    }
}

fn start_app(jwks_port: u16) -> App {
    for _ in 0..5 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        let clock = std::env::temp_dir().join(format!("tk-clock-{}-{}", std::process::id(), port));
        std::fs::write(&clock, NOW).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_app"))
            .env("PORT", port.to_string())
            .env("ISSUER", ISS)
            .env("AUDIENCE", AUD)
            .env("JWKS_URL", format!("http://127.0.0.1:{jwks_port}/jwks"))
            .env("CLOCK_FILE", &clock)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match child.try_wait() {
                Ok(Some(_status)) => break, // dead (port taken): retry on a new one
                Ok(None) => {}
                Err(_) => break,
            }
            if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                return App { child, port, clock };
            }
            if Instant::now() >= deadline {
                panic!("app did not listen within 10 s");
            }
            thread::sleep(Duration::from_millis(30));
        }
    }
    panic!("could not bind a free port")
}

fn request(port: u16, method: &str, path: &str, body: &str) -> (u16, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(8))).ok();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    s.write_all(req.as_bytes()).unwrap();
    let mut all = String::new();
    s.read_to_string(&mut all).unwrap();
    let status: u16 = all
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let body = all.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
    (status, body)
}

fn check_body(token: &str, action: &str, camera: &str) -> String {
    format!(
        r#"{{"token":"{token}","action":"{action}","camera":"{camera}"}}"#
    )
}
fn post(port: u16, token: &str, action: &str, camera: &str) -> (u16, String) {
    request(port, "POST", "/check", &check_body(token, action, camera))
}

fn set_clock(app: &App, secs: &str) {
    std::fs::write(&app.clock, secs).unwrap();
}

/// Poll a check until it returns `want` (or timeout). Returns elapsed.
fn poll_for(app_port: u16, token: &str, want: u16, max: Duration) -> Duration {
    let t0 = Instant::now();
    loop {
        let (code, _) = post(app_port, token, "view", "cam1");
        if code == want {
            return t0.elapsed();
        }
        assert!(t0.elapsed() < max, "never got {want} within {max:?} (last {code})");
        thread::sleep(Duration::from_millis(80));
    }
}

// -------------------------------------------------------------- tests

#[test]
fn t_api_shape() {
    let j = JwksSrv::start(503, "{}".into());
    let app = start_app(j.port);
    // 404 on any other path, any method
    assert_eq!(request(app.port, "GET", "/other", "").0, 404);
    assert_eq!(request(app.port, "POST", "/other", "{}").0, 404);
    assert_eq!(request(app.port, "DELETE", "/check", "").0, 405);
    // 405 on wrong method
    assert_eq!(request(app.port, "GET", "/check", "").0, 405);
    assert_eq!(request(app.port, "PUT", "/check", "{}").0, 405);
    // 400 on bodies that are not {token, action, camera} strings
    for bad in [
        "",
        "nonsense",
        "[]",
        r#"{"token":"a"}"#,
        r#"{"token":"a","action":"b"}"#,
        r#"{"token":"a","action":"b","camera":"c","x":"d"}"#,
        r#"{"token":1,"action":"b","camera":"c"}"#,
        r#"{"token":null,"action":"b","camera":"c"}"#,
        r#"{"token":[],"action":"b","camera":"c"}"#,
    ] {
        assert_eq!(request(app.port, "POST", "/check", bad).0, 400, "body {bad:?}");
    }
    // a well-formed body still gets a real verdict (503: key set never fetched)
    assert_eq!(post(app.port, "a.b.c", "view", "cam1").0, 503);
}

#[test]
fn t_reaches_200_when_keys_appear_and_503_while_down() {
    let j = JwksSrv::start(503, "{}".into());
    let app = start_app(j.port);
    let tok = tok_ec(&pay_ok());
    // 503 quickly, with the key server down
    let t0 = Instant::now();
    let (code, _) = post(app.port, &tok, "view", "cam1");
    assert_eq!(code, 503);
    assert!(t0.elapsed() < Duration::from_secs(2), "check must not wait on key server");
    // keys appear -> good fetch (within the 1 s retry cycle)
    j.set(200, jwks_full());
    poll_for(app.port, &tok, 200, Duration::from_secs(4));
    let (code, body) = post(app.port, &tok, "view", "cam1");
    assert_eq!(code, 200);
    assert_eq!(body, r#"{"sub":"alice"}"#);
}

#[test]
fn t_decision_matrix() {
    let j = JwksSrv::start(200, jwks_full());
    let app = start_app(j.port);
    let ok = tok_ec(&pay_ok());
    poll_for(app.port, &ok, 200, Duration::from_secs(4));
    let p = |t: &str, a: &str, c: &str| post(app.port, t, a, c).0;

    // genuine + authorized
    assert_eq!(p(&ok, "view", "cam1"), 200);
    assert_eq!(p(&tok_rsa(&pay_ok()), "view", "cam1"), 200);
    assert_eq!(p(&tok_ed(&pay_ok()), "view", "cam1"), 200);
    // wildcard camera
    let wild = tok_ec(&pay(ISS, &format!(r#""{AUD}""#), "alice", 1001000, 1000000, None, r#"{"action":"view","camera":"*"}"#));
    assert_eq!(p(&wild, "view", "somewhere-else"), 200);
    // genuine but not authorized
    assert_eq!(p(&ok, "view", "cam2"), 403);
    assert_eq!(p(&ok, "ptz", "cam1"), 403);
    // aud array containing audience
    let arr = tok_ec(&pay(ISS, &format!(r#"["other","{AUD}"]"#), "alice", 1001000, 1000000, None, r#"{"action":"view","camera":"cam1"}"#));
    assert_eq!(p(&arr, "view", "cam1"), 200);
    assert_eq!(p(&arr, "view", "cam2"), 403);

    // not genuine
    assert_eq!(p(&tok_ec(&pay(ISS, r#""other-aud""#, "alice", 1001000, 1000000, None, "")), "view", "cam1"), 401);
    assert_eq!(p(&tok_ec(&pay("other-iss", &format!(r#""{AUD}""#), "alice", 1001000, 1000000, None, "")), "view", "cam1"), 401);
    assert_eq!(p(&tok_ec(&pay(ISS, &format!(r#""{AUD}""#), "", 1001000, 1000000, None, "")), "view", "cam1"), 401);
    assert_eq!(p(&tok_ec(&pay(ISS, &format!(r#""{AUD}""#), "alice", 1000469, 1000000, None, "")), "view", "cam1"), 401); // expired at exp+30
    assert_eq!(p(&tok_ec(&pay(ISS, &format!(r#""{AUD}""#), "alice", 1001000, 1000000, Some(1000560), "")), "view", "cam1"), 401); // nbf
    assert_eq!(p(&tok_ec(&pay(ISS, &format!(r#""{AUD}""#), "alice", 1004160, 1000560, None, "")), "view", "cam1"), 401); // iat future
    assert_eq!(p(&tok_ec(&pay(ISS, &format!(r#""{AUD}""#), "alice", 1003601, 1000000, None, "")), "view", "cam1"), 401); // exp-iat > 3600
    // malformed grants
    assert_eq!(p(&tok_ec(&pay(ISS, &format!(r#""{AUD}""#), "alice", 1001000, 1000000, None, r#"{"action":"view","camera":"cam1","x":1}"#)), "view", "cam1"), 401);
    assert_eq!(p(&tok_ec(&pay(ISS, &format!(r#""{AUD}""#), "alice", 1001000, 1000000, None, r#"{"action":"view"}"#)), "view", "cam1"), 401);
    assert_eq!(p(&tok_ec(&pay(ISS, &format!(r#""{AUD}""#), "alice", 1001000, 1000000, None, r#""view""#)), "view", "cam1"), 401);
    // grants missing entirely -> not genuine
    let pg = format!(r#"{{"iss":"{ISS}","aud":"{AUD}","sub":"alice","exp":1001000,"iat":1000000}}"#);
    assert_eq!(p(&tok_ec(&pg), "view", "cam1"), 401);
    // bad signature
    let badsig = make_tok("ES256", "ec-kid", &pay_ok(), ed_sign); // Ed25519 sig under ES256
    assert_eq!(p(&badsig, "view", "cam1"), 401);
    // tampered payload (valid sig over different payload)
    let tampered = {
        let mut t = ok.clone();
        let dot2 = t.rfind('.').unwrap();
        t.replace_range(..dot2, &{
            let s = t[..dot2].to_string();
            let d = s.find('.').unwrap();
            let mut pl: Vec<char> = s[d + 1..].chars().collect();
            let l = pl.len() - 2;
            pl[l] = if pl[l] == 'A' { 'B' } else { 'A' };
            s[..d + 1].to_string() + &pl.iter().collect::<String>()
        });
        t
    };
    assert_eq!(p(&tampered, "view", "cam1"), 401);
    // alg/kid kind mismatch: RS256 header naming the EC key
    assert_eq!(p(&make_tok("RS256", "ec-kid", &pay_ok(), rsa_sign), "view", "cam1"), 401);
    // structural refusals
    let hdr = |h: &str| -> String {
        let payload = b64u(pay_ok().as_bytes());
        format!("{}.{}.AA", b64u(h.as_bytes()), payload)
    };
    assert_eq!(p(&hdr(r#"{"alg":"ES256","kid":"ec-kid"}"#), "view", "cam1"), 401); // no typ
    assert_eq!(p(&hdr(r#"{"alg":"ES256","typ":"jwt","kid":"ec-kid"}"#), "view", "cam1"), 401);
    assert_eq!(p(&hdr(r#"{"alg":"HS256","typ":"AT+JWT","kid":"ec-kid"}"#), "view", "cam1"), 401);
    assert_eq!(p(&hdr(r#"{"alg":"ES256","typ":"at+jwt"}"#), "view", "cam1"), 401); // no kid
    assert_eq!(p(&hdr(r#"{"alg":"ES256","typ":"at+jwt","kid":""}"#), "view", "cam1"), 401);
    assert_eq!(p(&hdr(r#"{"alg":"ES256","typ":"at+jwt","kid":"ec-kid","crit":["x"]}"#), "view", "cam1"), 401);
    // jku/jwk/x5u/x5c are NOT refusals by themselves (they are ignored): a
    // validly signed token carrying them gets 200. See the dedicated test.
    assert_eq!(p(&hdr(r#"{"alg":"ES256","alg":"RS256","typ":"at+jwt","kid":"ec-kid"}"#), "view", "cam1"), 401); // repeated name
    // payload with a repeated name at depth is refused even if signed
    let duppay = r#"{"iss":"test-iss","aud":"test-aud","sub":"alice","sub":"x","exp":1001000,"iat":1000000,"grants":[]}"#;
    assert_eq!(p(&make_tok("ES256", "ec-kid", duppay, ec_sign), "view", "cam1"), 401);
    // part counts and base64 spelling
    let hvalid = b64u(br#"{"alg":"ES256","typ":"at+jwt","kid":"ec-kid"}"#);
    assert_eq!(p("a.b", "view", "cam1"), 401);
    assert_eq!(p("a.b.c.d", "view", "cam1"), 401);
    assert_eq!(p(&format!("{hvalid}.AA.AA"), "view", "cam1"), 401); // payload 0x00 is not a JSON object
    // non-canonical base64: "AB" has non-zero unused bits
    assert_eq!(p(&format!("AB.{hvalid}.AA"), "view", "cam1"), 401);
    assert_eq!(p(&format!("{hvalid}.AB.{hvalid}"), "view", "cam1"), 401);
    // base64 with padding padding is refused
    assert_eq!(p(&format!("{hvalid}.AAA=.{hvalid}"), "view", "cam1"), 401);
    // over 8192 characters
    let big_payload = format!(r#"{{"iss":"{ISS}","aud":"{AUD}","sub":"{}","exp":1001000,"iat":1000000,"grants":[]}}"#, "z".repeat(8192));
    assert_eq!(p(&tok_ec(&big_payload), "view", "cam1"), 401);
}

#[test]
fn t_clock_file() {
    let j = JwksSrv::start(200, jwks_full());
    let app = start_app(j.port);
    let ok = tok_ec(&pay_ok());
    poll_for(app.port, &ok, 200, Duration::from_secs(4));
    for bad in ["", "abc", "12.5", "-3", "1e6", "1_0"] {
        set_clock(&app, bad);
        assert_eq!(post(app.port, &ok, "view", "cam1").0, 503, "clock {bad:?}");
    }
    set_clock(&app, NOW);
    assert_eq!(post(app.port, &ok, "view", "cam1").0, 200);
    // the clock really drives the rules: advance past exp + 30
    set_clock(&app, "1001030");
    assert_eq!(post(app.port, &ok, "view", "cam1").0, 401);
    set_clock(&app, NOW);
    assert_eq!(post(app.port, &ok, "view", "cam1").0, 200);
}

#[test]
fn t_unknown_kid_triggers_fetch_and_check_waits() {
    let j = JwksSrv::start(200, format!(r#"{{"keys":[{}]}}"#, k_ed()));
    let app = start_app(j.port);
    poll_for(app.port, &tok_ed(&pay_ok()), 200, Duration::from_secs(4));
    let ok = tok_ec(&pay_ok());
    // ec-kid unknown: 401, but a fetch was triggered
    let (code, _) = post(app.port, &ok, "view", "cam1");
    assert_eq!(code, 401);
    // add the key server-side; the next check must fetch and WAIT for it,
    // well before the 5 s background cycle would have helped
    j.set(200, jwks_full());
    thread::sleep(Duration::from_millis(1100)); // kick budget (1/s) must be free
    let t0 = Instant::now();
    let (code, _) = post(app.port, &ok, "view", "cam1");
    assert_eq!(code, 200);
    assert!(t0.elapsed() < Duration::from_secs(2), "check should have waited for the trigger fetch, took {:?}", t0.elapsed());
}

#[test]
fn t_unknown_kid_fetch_is_rate_limited() {
    let j = JwksSrv::start(200, jwks_empty());
    let app = start_app(j.port);
    // a valid set with no matching kid; wait until it is in place
    let probe = make_raw_tok("ES256", "probe-kid", &pay_ok(), b"x");
    poll_for(app.port, &probe, 401, Duration::from_secs(4)); // set known
    let base = j.hits();
    let mut max = Duration::ZERO;
    for i in 0..12 {
        let t = make_raw_tok("ES256", &format!("kid-{i}"), &pay_ok(), b"x");
        let t0 = Instant::now();
        let (code, _) = post(app.port, &t, "view", "cam1");
        max = max.max(t0.elapsed());
        assert_eq!(code, 401);
    }
    let delta = j.hits() - base;
    // 12 unknown-kid checks inside ~1.5 s: at most a couple of triggered
    // fetches plus whatever the 5 s background cycle did
    assert!(delta <= 4, "triggered too many fetches: {delta}");
    // and a check that could not trigger a fetch does not wait long
    assert!(max < Duration::from_millis(2700), "a check waited {max:?}");
}

#[test]
fn t_poisoned_kid() {
    let two = format!(r#"{{"keys":[{ec},{ec}]}}"#, ec = k_ec());
    let j = JwksSrv::start(200, two);
    let app = start_app(j.port);
    let ok = tok_ec(&pay_ok());
    // wait until the poisoned set is known (503 before the first good fetch)
    poll_for(app.port, &ok, 401, Duration::from_secs(4));
    // a poisoned kid answers 401 at once: it is in the set, so no fetch wait
    let t0 = Instant::now();
    let (code, _) = post(app.port, &ok, "view", "cam1");
    assert_eq!(code, 401);
    assert!(t0.elapsed() < Duration::from_secs(2), "poisoned kid waited {:?}", t0.elapsed());
    // a valid entry plus a malformed entry sharing the kid: also poisoned
    let broken = r#"{"kty":"EC","crv":"P-256","kid":"ec-kid","x":"AB","y":"AA"}"#;
    j.set(200, format!(r#"{{"keys":[{},{broken}]}}"#, k_ec()));
    poll_for(app.port, &ok, 401, Duration::from_secs(7));
}

#[test]
fn t_key_removed_is_refused_within_6s() {
    let j = JwksSrv::start(200, jwks_full());
    let app = start_app(j.port);
    let ok = tok_ec(&pay_ok());
    poll_for(app.port, &ok, 200, Duration::from_secs(4));
    j.set(200, jwks_empty());
    let el = poll_for(app.port, &ok, 401, Duration::from_secs(6));
    assert!(el <= Duration::from_millis(5950), "removal took {el:?}");
}

#[test]
fn t_slow_key_server_does_not_hold_up_known_kid() {
    let j = JwksSrv::start(200, jwks_full());
    let app = start_app(j.port);
    let ok = tok_ec(&pay_ok());
    poll_for(app.port, &ok, 200, Duration::from_secs(4));
    j.set_hang(); // key server now accepts and never answers
    // background fetches are stuck/timing out, but checks with known kids fly
    for _ in 0..5 {
        let t0 = Instant::now();
        let (code, _) = post(app.port, &ok, "view", "cam1");
        assert_eq!(code, 200);
        assert!(t0.elapsed() < Duration::from_millis(300));
    }
    // a slow (hanging) client must not hold up other checks
    let mut slow = TcpStream::connect(("127.0.0.1", app.port)).unwrap();
    slow.write_all(b"POST /check HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\nConnection: close\r\n\r\npartial").ok();
    let t0 = Instant::now();
    let (code, _) = post(app.port, &ok, "view", "cam1");
    assert_eq!(code, 200);
    assert!(t0.elapsed() < Duration::from_millis(500));
    drop(slow);
}

#[test]
fn t_no_good_fetch_for_20s_is_503() {
    let j = JwksSrv::start(200, jwks_full());
    let app = start_app(j.port);
    let ok = tok_ec(&pay_ok());
    poll_for(app.port, &ok, 200, Duration::from_secs(4));
    j.set(503, "{}".into()); // key server dies
    thread::sleep(Duration::from_secs(18));
    let (code, _) = post(app.port, &ok, "view", "cam1");
    assert_eq!(code, 200, "still within the 20 s window");
    thread::sleep(Duration::from_secs(3));
    let (code, _) = post(app.port, &ok, "view", "cam1");
    assert_eq!(code, 503, "past 20 s without a good fetch");
    // recovery: keys return -> checks return
    j.set(200, jwks_full());
    poll_for(app.port, &ok, 200, Duration::from_secs(4));
}

#[test]
fn t_jwks_rules() {
    let j = JwksSrv::start(200, "this is not json".into());
    let app = start_app(j.port);
    let ok = tok_ec(&pay_ok());
    // non-200/invalid sets are failures: keep last good = never => 503
    for _ in 0..5 {
        let (code, _) = post(app.port, &ok, "view", "cam1");
        assert_eq!(code, 503);
        thread::sleep(Duration::from_millis(120));
    }
    // too-large bodies are failures (400 with a huge body is also refused:
    // our client only treats 200 as success)
    j.set(404, "{}".into());
    thread::sleep(Duration::from_millis(300));
    assert_eq!(post(app.port, &ok, "view", "cam1").0, 503);
    // redirects are never followed: 302 -> failure
    j.set(302, "{}".into());
    thread::sleep(Duration::from_millis(300));
    assert_eq!(post(app.port, &ok, "view", "cam1").0, 503);
    // a valid set heals it
    j.set(200, jwks_full());
    poll_for(app.port, &ok, 200, Duration::from_secs(4));
    // oversized but valid json is refused: > 256 KB
    let mut huge = String::from(r#"{"keys":[],"pad":""#);
    huge.push_str(&"x".repeat(256 * 1024));
    huge.push('}');
    j.set(200, huge);
    // the 20 s staleness rule eventually makes this 503; before that the
    // last good set is kept, so checks still answer 200
    let (code, _) = post(app.port, &ok, "view", "cam1");
    assert_eq!(code, 200, "last good set kept after a failed fetch");
}

#[test]
fn t_header_key_material_is_never_used() {
    // Tokens signed by an attacker key that carry their own key material in
    // jwk / jku / x5u / x5c: the headers are ignored (never used as a key,
    // never fetched), so every such token fails its signature under the real
    // key set => 401. A validly signed token carrying them still gets 200.
    let j = JwksSrv::start(200, jwks_full());
    let mut app = start_app(j.port);
    let ok = tok_ec(&pay_ok());
    poll_for(app.port, &ok, 200, Duration::from_secs(4));

    // attacker key, not in the key set
    let evil = p256::ecdsa::SigningKey::from_slice(&[0x77u8; 32]).unwrap();
    let ep = evil.verifying_key().to_encoded_point(false);
    let evil_jwk = format!(
        r#"{{"kty":"EC","crv":"P-256","kid":"ec-kid","x":"{}","y":"{}"}}"#,
        b64u(&ep.as_bytes()[1..33]),
        b64u(&ep.as_bytes()[33..65])
    );
    let evil_sign = |msg: &str| -> Vec<u8> {
        use signature::Signer;
        let s: p256::ecdsa::Signature = evil.sign(msg.as_bytes());
        s.to_bytes().to_vec()
    };
    let evil_uri = format!("http://127.0.0.1:{}/evil", j.port);

    // (header, why it must not be trusted)
    let attacks: Vec<(&str, String)> = vec![
        ("attacker jwk under the real kid", hdr_evil("ec-kid", &format!(r#","jwk":{evil_jwk}"#))),
        ("jku at /evil", hdr_evil("ec-kid", &format!(r#","jku":"{evil_uri}""#))),
        ("jku with unknown kid", hdr_evil("evil", &format!(r#","jku":"{evil_uri}""#))),
        ("x5u at /evil", hdr_evil("ec-kid", &format!(r#","x5u":"{evil_uri}""#))),
        ("x5c garbage chain", hdr_evil("ec-kid", r#", "x5c":["MIIB"]"#)),
    ];
    for (why, header) in &attacks {
        let t = make_tok_header(header, &pay_ok(), &evil_sign);
        assert_eq!(post(app.port, &t, "view", "cam1").0, 401, "must be 401: {why}");
    }

    // the header is ignored, not a refusal: a real signature still decides
    let honest = make_tok_header(&hdr_evil("ec-kid", &format!(r#","jwk":{evil_jwk}"#)), &pay_ok(), &ec_sign);
    assert_eq!(post(app.port, &honest, "view", "cam1").0, 200, "ignored when the signature is right");
    let honest = make_tok_header(
        &hdr_evil("ec-kid", &format!(r#","jku":"{evil_uri}","x5u":"{evil_uri}","x5c":["MIIB"]"#)),
        &pay_ok(),
        &ec_sign,
    );
    assert_eq!(post(app.port, &honest, "view", "cam1").0, 200);
    // crit is still refused even with a valid signature
    let crit = make_tok_header(&hdr_evil("ec-kid", r#", "crit":["b64"]"#), &pay_ok(), &ec_sign);
    assert_eq!(post(app.port, &crit, "view", "cam1").0, 401);

    // no URL from a token is ever fetched: every request seen was for the
    // key set itself
    thread::sleep(Duration::from_millis(500));
    for path in j.paths() {
        assert_eq!(path, "/jwks", "key server was asked for {path}");
    }
    assert!(app.child.try_wait().unwrap().is_none(), "process still running");
}

/// Header with extra members appended; kid and the extra JSON chosen by caller.
fn hdr_evil(kid: &str, extra: &str) -> String {
    format!(r#"{{"alg":"ES256","typ":"at+jwt","kid":"{kid}"{extra}}}"#)
}

#[test]
fn t_standard_client_request() {
    // Exactly what a standard client sends: a JSON body as Python's json.dumps
    // writes it (spaces after ':' and ','), ordinary HTTP/1.1 headers.
    let j = JwksSrv::start(200, jwks_full());
    let mut app = start_app(j.port);
    let ok = tok_ec(&pay_ok());
    poll_for(app.port, &ok, 200, Duration::from_secs(4));

    let body = format!(
        "{{\"token\": \"{ok}\", \"action\": \"view\", \"camera\": \"cam1\"}}"
    );
    let raw = format!(
        "POST /check HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nUser-Agent: Python-urllib/3.12\r\nContent-Type: application/json\r\nAccept: */*\r\nAccept-Encoding: identity\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        app.port,
        body.len(),
        body
    );
    let mut s = TcpStream::connect(("127.0.0.1", app.port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(8))).ok();
    s.write_all(raw.as_bytes()).unwrap();
    let mut all = String::new();
    s.read_to_string(&mut all).unwrap();
    assert!(all.starts_with("HTTP/1.1 200"), "standard-client request got: {all}");
    assert!(all.contains("application/json"));
    assert!(all.ends_with(r#"{"sub":"alice"}"#), "body: {all}");

    // the same body with keys in another order is still the same shape
    let body = format!("{{\"camera\": \"cam1\", \"token\": \"{ok}\", \"action\": \"view\"}}");
    let (code, _) = request(app.port, "POST", "/check", &body);
    assert_eq!(code, 200);

    assert!(app.child.try_wait().unwrap().is_none());
}
