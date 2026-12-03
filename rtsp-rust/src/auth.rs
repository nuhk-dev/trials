//! RTSP authentication: Basic and Digest (RFC 2617, MD5).

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub struct Challenge {
    pub scheme: String,
    pub params: Vec<(String, String)>,
}

impl Challenge {
    pub fn param(&self, k: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(k))
            .map(|(_, v)| v.as_str())
    }
}

pub fn parse_challenge(v: &str) -> Option<Challenge> {
    let v = v.trim();
    if v.is_empty() {
        return None;
    }
    let (scheme, rest) = match v.find(|c: char| c.is_whitespace()) {
        Some(i) => (&v[..i], &v[i..]),
        None => (v, ""),
    };
    Some(Challenge {
        scheme: scheme.to_string(),
        params: parse_params(rest),
    })
}

fn parse_params(s: &str) -> Vec<(String, String)> {
    let b = s.as_bytes();
    let mut i = 0;
    let mut out = Vec::new();
    loop {
        while i < b.len() && (b[i] == b',' || b[i].is_ascii_whitespace()) {
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        let ks = i;
        while i < b.len() && b[i] != b'=' && b[i] != b',' && !b[i].is_ascii_whitespace() {
            i += 1;
        }
        let key = String::from_utf8_lossy(&b[ks..i]).into_owned();
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut val: Vec<u8> = Vec::new();
        if i < b.len() && b[i] == b'=' {
            i += 1;
            while i < b.len() && b[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < b.len() && b[i] == b'"' {
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    if b[i] == b'\\' && i + 1 < b.len() {
                        i += 1;
                    }
                    val.push(b[i]);
                    i += 1;
                }
                i += 1; // closing quote
            } else {
                while i < b.len() && b[i] != b',' && !b[i].is_ascii_whitespace() {
                    val.push(b[i]);
                    i += 1;
                }
            }
        }
        out.push((key, String::from_utf8_lossy(&val).into_owned()));
    }
    out
}

pub struct Digest {
    realm: String,
    nonce: String,
    opaque: Option<String>,
    algorithm: Option<String>,
    qop_auth: bool,
    nc: u32,
}

pub enum Auth {
    None,
    Basic,
    Digest(Digest),
}

fn md5hex(s: &str) -> String {
    format!("{:x}", md5::compute(s.as_bytes()))
}

fn cnonce() -> String {
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let h = md5hex(&format!("{}:{}:{:?}", t, n, std::thread::current().id()));
    h[..16].to_string()
}

fn quote(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

pub fn b64_encode(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(T[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(T[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

impl Auth {
    pub fn digest_from(c: &Challenge) -> Auth {
        let qop_auth = c
            .param("qop")
            .map(|q| q.split(',').any(|t| t.trim().eq_ignore_ascii_case("auth")))
            .unwrap_or(false);
        Auth::Digest(Digest {
            realm: c.param("realm").unwrap_or("").to_string(),
            nonce: c.param("nonce").unwrap_or("").to_string(),
            opaque: c.param("opaque").map(|s| s.to_string()),
            algorithm: c.param("algorithm").map(|s| s.to_string()),
            qop_auth,
            nc: 0,
        })
    }

    /// The Authorization header value for a request, if credentials are in use.
    pub fn authorization(&mut self, user: &str, pass: &str, method: &str, uri: &str) -> Option<String> {
        match self {
            Auth::None => None,
            Auth::Basic => Some(format!(
                "Basic {}",
                b64_encode(format!("{}:{}", user, pass).as_bytes())
            )),
            Auth::Digest(d) => Some(d.header(user, pass, method, uri)),
        }
    }
}

impl Digest {
    fn header(&mut self, user: &str, pass: &str, method: &str, uri: &str) -> String {
        let sess = self
            .algorithm
            .as_deref()
            .map(|a| a.eq_ignore_ascii_case("MD5-sess"))
            .unwrap_or(false);
        let cn = cnonce();
        let mut ha1 = md5hex(&format!("{}:{}:{}", user, self.realm, pass));
        if sess {
            ha1 = md5hex(&format!("{}:{}:{}", ha1, self.nonce, cn));
        }
        let ha2 = md5hex(&format!("{}:{}", method, uri));
        let mut h = format!(
            "Digest username=\"{}\", realm=\"{}\", nonce=\"{}\", uri=\"{}\"",
            quote(user),
            quote(&self.realm),
            quote(&self.nonce),
            quote(uri)
        );
        if self.qop_auth {
            self.nc = self.nc.wrapping_add(1);
            let nc = format!("{:08x}", self.nc);
            let resp = md5hex(&format!(
                "{}:{}:{}:{}:auth:{}",
                ha1, self.nonce, nc, cn, ha2
            ));
            h.push_str(&format!(
                ", response=\"{}\", qop=auth, nc={}, cnonce=\"{}\"",
                resp, nc, cn
            ));
        } else {
            let resp = md5hex(&format!("{}:{}:{}", ha1, self.nonce, ha2));
            h.push_str(&format!(", response=\"{}\"", resp));
            if sess {
                h.push_str(&format!(", cnonce=\"{}\"", cn));
            }
        }
        if let Some(a) = &self.algorithm {
            h.push_str(&format!(", algorithm={}", a));
        }
        if let Some(o) = &self.opaque {
            h.push_str(&format!(", opaque=\"{}\"", quote(o)));
        }
        h
    }
}
