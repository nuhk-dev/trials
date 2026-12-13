//! Test scaffolding: key generation, a scriptable mock JWKS server, token
//! builders, and an HTTP helper.

#![allow(dead_code)]

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rsa::traits::PublicKeyParts;
use serde_json::{json, Value};

pub fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub struct TestKeys {
    pub ec: p256::ecdsa::SigningKey,
    pub ec2: p256::ecdsa::SigningKey,
    pub ed: ed25519_dalek::SigningKey,
    pub rsa: rsa::pkcs1v15::SigningKey<sha2::Sha256>,
    pub rsa_n: String,
    pub rsa_e: String,
    pub rsa1024: rsa::pkcs1v15::SigningKey<sha2::Sha256>,
    pub rsa1024_n: String,
    pub rsa1024_e: String,
}

static KEYS: OnceLock<TestKeys> = OnceLock::new();

pub fn keys() -> &'static TestKeys {
    KEYS.get_or_init(|| {
        let ec = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let ec2 = p256::ecdsa::SigningKey::from_slice(&[8u8; 32]).unwrap();
        let ed = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
        let mut rng = rand::rngs::OsRng;
        let rsa_priv = rsa::RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let rsa_n = b64(&rsa_priv.n().to_bytes_be());
        let rsa_e = b64(&rsa_priv.e().to_bytes_be());
        let rsa = rsa::pkcs1v15::SigningKey::new(rsa_priv);
        let rsa1024_priv = rsa::RsaPrivateKey::new(&mut rng, 1024).unwrap();
        let rsa1024_n = b64(&rsa1024_priv.n().to_bytes_be());
        let rsa1024_e = b64(&rsa1024_priv.e().to_bytes_be());
        let rsa1024 = rsa::pkcs1v15::SigningKey::new(rsa1024_priv);
        TestKeys {
            ec,
            ec2,
            ed,
            rsa,
            rsa_n,
            rsa_e,
            rsa1024,
            rsa1024_n,
            rsa1024_e,
        }
    })
}

pub fn sign_ec(sk: &p256::ecdsa::SigningKey, msg: &[u8]) -> Vec<u8> {
    use ecdsa::signature::Signer;
    let sig: ecdsa::Signature<p256::NistP256> = sk.sign(msg);
    sig.to_bytes().to_vec()
}
pub fn sign_ed(sk: &ed25519_dalek::SigningKey, msg: &[u8]) -> Vec<u8> {
    ed25519_dalek::Signer::sign(sk, msg).to_bytes().to_vec()
}
pub fn sign_rsa(sk: &rsa::pkcs1v15::SigningKey<sha2::Sha256>, msg: &[u8]) -> Vec<u8> {
    use rsa::signature::{RandomizedSigner, SignatureEncoding};
    let mut rng = rand::rngs::OsRng;
    sk.sign_with_rng(&mut rng, msg).to_bytes().to_vec()
}

pub fn jwk_ec(sk: &p256::ecdsa::SigningKey, kid: &str) -> Value {
    let p = sk.verifying_key().to_encoded_point(false);
    let b = p.as_bytes();
    json!({"kty":"EC","kid":kid,"use":"sig","crv":"P-256",
           "x":b64(&b[1..33]),"y":b64(&b[33..65])})
}

pub fn jwk_ed(sk: &ed25519_dalek::SigningKey, kid: &str) -> Value {
    json!({"kty":"OKP","kid":kid,"crv":"Ed25519","x":b64(&sk.verifying_key().to_bytes())})
}

pub fn jwk_rsa(n: &str, e: &str, kid: &str) -> Value {
    json!({"kty":"RSA","kid":kid,"use":"sig","n":n,"e":e})
}

pub fn jwks_body(keys: &[Value]) -> String {
    json!({"keys": keys}).to_string()
}

/// A scriptable one-shot-per-connection JWKS server.
pub struct MockKeys {
    pub port: u16,
    hits: Arc<AtomicUsize>,
    resp: Arc<Mutex<Resp>>,
}

struct Resp {
    status: u16,
    body: String,
    delay_ms: u64,
}

impl MockKeys {
    pub fn start() -> MockKeys {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let resp = Arc::new(Mutex::new(Resp {
            status: 200,
            body: jwks_body(&[]),
            delay_ms: 0,
        }));
        let (h2, r2) = (hits.clone(), resp.clone());
        std::thread::spawn(move || {
            for stream in l.incoming() {
                let Ok(stream) = stream else { continue };
                let _ = h2.fetch_add(1, Ordering::SeqCst);
                let r = r2.clone();
                std::thread::spawn(move || {
                    let mut rd = BufReader::new(stream);
                    loop {
                        let mut line = String::new();
                        match rd.read_line(&mut line) {
                            Ok(0) => break,
                            Ok(_) => {
                                if line.trim().is_empty() {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    let (status, body, delay) = {
                        let g = r.lock().unwrap();
                        (g.status, g.body.clone(), g.delay_ms)
                    };
                    if delay > 0 {
                        std::thread::sleep(Duration::from_millis(delay));
                    }
                    let mut s = rd.into_inner();
                    let head = format!(
                        "HTTP/1.1 {status} OK\r\ncontent-type: application/json\r\n\
                         content-length: {}\r\nconnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = s.write_all(head.as_bytes());
                    let _ = s.write_all(body.as_bytes());
                });
            }
        });
        MockKeys { port, hits, resp }
    }

    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}/jwks", self.port)
    }
    pub fn set(&self, status: u16, body: impl Into<String>) {
        let mut g = self.resp.lock().unwrap();
        g.status = status;
        g.body = body.into();
        g.delay_ms = 0;
    }
    pub fn set_jwks(&self, body: impl Into<String>) {
        self.set(200, body);
    }
    pub fn set_delay(&self, ms: u64) {
        self.resp.lock().unwrap().delay_ms = ms;
    }
    pub fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

/// A TCP port that refuses connections (for "no key server" tests).
pub fn closed_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let p = l.local_addr().unwrap().port();
    drop(l);
    p
}

pub struct Ctx {
    pub port: u16,
    pub mock: MockKeys,
    pub clock: String,
    pub issuer: String,
    pub audience: String,
}

impl Ctx {
    pub fn start(issuer: &str, audience: &str) -> Ctx {
        Ctx::start_pre(issuer, audience, |_| {})
    }

    /// Start with the mock's answer preset before the app begins fetching.
    pub fn start_pre(issuer: &str, audience: &str, setup: impl FnOnce(&MockKeys)) -> Ctx {
        let mock = MockKeys::start();
        setup(&mock);
        let n = AtomicUsize::fetch_add(&NEXT, 1, Ordering::SeqCst);
        let clock = format!("/tmp/token-rust-clock-{}-{}", std::process::id(), n);
        std::fs::write(&clock, "1000\n").unwrap();
        let port = app::spawn_app(app::Config {
            port: 0,
            issuer: issuer.into(),
            audience: audience.into(),
            jwks_url: mock.url(),
            clock_file: clock.clone(),
        });
        Ctx {
            port,
            mock,
            clock,
            issuer: issuer.into(),
            audience: audience.into(),
        }
    }

    pub fn set_clock(&self, t: i64) {
        std::fs::write(&self.clock, format!("{t}\n")).unwrap();
    }

    pub fn publish_es(&self, kid: &str) {
        self.mock
            .set_jwks(jwks_body(&[jwk_ec(&keys().ec, kid)]));
    }

    /// Get the app to the state where the mock's current set is live, then
    /// confirm a token with `kid` is past the 503 stage.
    pub fn await_kid(&self, kid: &str) {
        for _ in 0..40 {
            // missing kid => immediate fetch (rate limit aside)
            let _ = self.check(&self.token_es("{}", "zz-refresh-kid"), "a", "c");
            std::thread::sleep(Duration::from_millis(1100));
            if self.check(&self.token_es("{}", kid), "a", "c").0 != 503 {
                return;
            }
        }
        panic!("kid never became live");
    }

    pub fn header(&self, alg: &str, typ: &str, kid: &str) -> String {
        json!({"alg": alg, "typ": typ, "kid": kid}).to_string()
    }

    /// A signed token with the given header and payload.
    pub fn token_with(&self, header: &str, payload: &str) -> String {
        let h = b64(header.as_bytes());
        let p = b64(payload.as_bytes());
        let input = format!("{h}.{p}");
        let sig = match header.find("ES256") {
            Some(_) => sign_ec(&keys().ec, input.as_bytes()),
            None => match header.find("EdDSA") {
                Some(_) => sign_ed(&keys().ed, input.as_bytes()),
                None => sign_rsa(&keys().rsa, input.as_bytes()),
            },
        };
        format!("{h}.{p}.{}", b64(&sig))
    }

    pub fn payload(&self, over: &[(&str, Value)]) -> String {
        let mut m = json!({
            "iss": self.issuer,
            "aud": self.audience,
            "sub": "alice",
            "iat": 1000,
            "exp": 2000,
            "grants": [{"action": "view", "camera": "cam1"}],
        });
        let obj = m.as_object_mut().unwrap();
        for (k, v) in over {
            obj.insert((*k).to_string(), v.clone());
        }
        m.to_string()
    }

    pub fn token_es(&self, payload: &str, kid: &str) -> String {
        let h = self.header("ES256", "at+jwt", kid);
        self.token_with(&h, payload)
    }

    /// Force the app to pick up the mock's current body: a check with a kid
    /// that is (almost certainly) not in the set fetches immediately.
    pub fn refresh(&self) {
        let tok = self.token_es("{}", "zz-refresh-kid");
        self.check(&tok, "a", "c");
        std::thread::sleep(Duration::from_millis(1100));
    }

    pub fn check(&self, token: &str, action: &str, camera: &str) -> (u16, String) {
        let body = json!({"token": token, "action": action, "camera": camera}).to_string();
        self.post(&body)
    }

    pub fn post(&self, body: &str) -> (u16, String) {
        post(self.port, body)
    }
}

static NEXT: AtomicUsize = AtomicUsize::new(0);

fn norm(s: impl Into<u16>) -> u16 {
    s.into()
}

pub fn post(port: u16, body: &str) -> (u16, String) {
    let url = format!("http://127.0.0.1:{port}/check");
    match ureq::post(&url).send_string(body) {
        Ok(r) => {
            let s = norm(r.status());
            (s, r.into_string().unwrap())
        }
        Err(ureq::Error::Status(s, _)) => (norm(s), String::new()),
        Err(e) => panic!("request failed: {e}"),
    }
}

pub fn post_path(port: u16, path: &str, body: &str) -> u16 {
    let url = format!("http://127.0.0.1:{port}{path}");
    match ureq::post(&url).send_string(body) {
        Ok(r) => norm(r.status()),
        Err(ureq::Error::Status(s, _)) => norm(s),
        Err(e) => panic!("request failed: {e}"),
    }
}

pub fn get(port: u16, path: &str) -> u16 {
    let url = format!("http://127.0.0.1:{port}{path}");
    match ureq::get(&url).call() {
        Ok(r) => norm(r.status()),
        Err(ureq::Error::Status(s, _)) => norm(s),
        Err(e) => panic!("request failed: {e}"),
    }
}
