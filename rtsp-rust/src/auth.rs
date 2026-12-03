use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

pub struct Challenge {
    pub scheme: String,
    pub params: HashMap<String, String>,
}

/// Parses one WWW-Authenticate header value, which may hold several challenges.
pub fn parse_challenges(s: &str, out: &mut Vec<Challenge>) {
    let b = s.as_bytes();
    let mut i = 0usize;
    let mut cur: Option<Challenge> = None;
    loop {
        while i < b.len() && (b[i] == b' ' || b[i] == b'\t' || b[i] == b',') {
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        let st = i;
        while i < b.len() && !matches!(b[i], b' ' | b'\t' | b',' | b'=') {
            i += 1;
        }
        let tok = &s[st..i];
        if tok.is_empty() {
            // stray '='
            i += 1;
            continue;
        }
        let mut j = i;
        while j < b.len() && (b[j] == b' ' || b[j] == b'\t') {
            j += 1;
        }
        if j < b.len() && b[j] == b'=' {
            i = j + 1;
            while i < b.len() && (b[i] == b' ' || b[i] == b'\t') {
                i += 1;
            }
            let val: String;
            if i < b.len() && b[i] == b'"' {
                i += 1;
                let mut v: Vec<u8> = Vec::new();
                while i < b.len() && b[i] != b'"' {
                    if b[i] == b'\\' && i + 1 < b.len() {
                        i += 1;
                    }
                    v.push(b[i]);
                    i += 1;
                }
                if i < b.len() {
                    i += 1; // closing quote
                }
                val = String::from_utf8_lossy(&v).into_owned();
            } else {
                let st2 = i;
                while i < b.len() && b[i] != b',' {
                    i += 1;
                }
                val = s[st2..i].trim().to_string();
            }
            if let Some(c) = cur.as_mut() {
                c.params.insert(tok.to_ascii_lowercase(), val);
            }
        } else {
            if let Some(c) = cur.take() {
                out.push(c);
            }
            cur = Some(Challenge {
                scheme: tok.to_ascii_lowercase(),
                params: HashMap::new(),
            });
            i = j;
        }
    }
    if let Some(c) = cur {
        out.push(c);
    }
}

pub fn is_stale(chs: &[Challenge]) -> bool {
    chs.iter().any(|c| {
        c.scheme == "digest"
            && c
                .params
                .get("stale")
                .map_or(false, |v| v.trim().eq_ignore_ascii_case("true"))
    })
}

pub enum Auth {
    Basic(String),
    Digest {
        user: String,
        pass: String,
        realm: String,
        nonce: String,
        opaque: Option<String>,
        algorithm: Option<String>,
        qop: bool,
        nc: u32,
    },
}

fn md5hex(s: &str) -> String {
    format!("{:x}", md5::compute(s.as_bytes()))
}

static CNONCE_COUNTER: AtomicU64 = AtomicU64::new(0);

fn make_cnonce() -> String {
    let n = CNONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let h = md5hex(&format!("{}:{}", t, n));
    h[..16].to_string()
}

impl Auth {
    /// Picks Digest when offered (MD5 preferred), else Basic.
    pub fn choose(chs: &[Challenge], user: &str, pass: &str) -> Option<Auth> {
        let digests: Vec<&Challenge> = chs.iter().filter(|c| c.scheme == "digest").collect();
        let pick = digests
            .iter()
            .find(|c| {
                c.params
                    .get("algorithm")
                    .map_or(true, |a| a.trim().eq_ignore_ascii_case("md5"))
            })
            .or(digests.first());
        if let Some(c) = pick {
            let qop = c.params.get("qop").map_or(false, |q| {
                q.split(',').any(|t| t.trim().eq_ignore_ascii_case("auth"))
            });
            return Some(Auth::Digest {
                user: user.to_string(),
                pass: pass.to_string(),
                realm: c.params.get("realm").cloned().unwrap_or_default(),
                nonce: c.params.get("nonce").cloned().unwrap_or_default(),
                opaque: c.params.get("opaque").cloned(),
                algorithm: c.params.get("algorithm").cloned(),
                qop,
                nc: 0,
            });
        }
        if chs.iter().any(|c| c.scheme == "basic") {
            let token = b64encode(format!("{}:{}", user, pass).as_bytes());
            return Some(Auth::Basic(format!("Basic {}", token)));
        }
        None
    }

    /// The Authorization header value for one request.
    pub fn header(&mut self, method: &str, uri: &str) -> String {
        match self {
            Auth::Basic(h) => h.clone(),
            Auth::Digest {
                user,
                pass,
                realm,
                nonce,
                opaque,
                algorithm,
                qop,
                nc,
            } => {
                let ha1 = md5hex(&format!("{}:{}:{}", user, realm, pass));
                let ha2 = md5hex(&format!("{}:{}", method, uri));
                let mut h = format!(
                    "Digest username=\"{}\", realm=\"{}\", nonce=\"{}\", uri=\"{}\"",
                    user, realm, nonce, uri
                );
                if *qop {
                    *nc += 1;
                    let ncs = format!("{:08x}", *nc);
                    let cnonce = make_cnonce();
                    let resp = md5hex(&format!(
                        "{}:{}:{}:{}:auth:{}",
                        ha1, nonce, ncs, cnonce, ha2
                    ));
                    h.push_str(&format!(
                        ", response=\"{}\", qop=auth, nc={}, cnonce=\"{}\"",
                        resp, ncs, cnonce
                    ));
                } else {
                    let resp = md5hex(&format!("{}:{}:{}", ha1, nonce, ha2));
                    h.push_str(&format!(", response=\"{}\"", resp));
                }
                if let Some(o) = opaque {
                    h.push_str(&format!(", opaque=\"{}\"", o));
                }
                if let Some(a) = algorithm {
                    h.push_str(&format!(", algorithm={}", a));
                }
                h
            }
        }
    }
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn b64encode(d: &[u8]) -> String {
    let mut out = String::with_capacity((d.len() + 2) / 3 * 4);
    for chunk in d.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64[((n >> 18) & 63) as usize] as char);
        out.push(B64[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub fn b64decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4 + 3);
    let mut acc: u32 = 0;
    let mut nbits: u32 = 0;
    for c in s.bytes() {
        let v: u8 = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' | b' ' | b'\t' | b'\r' | b'\n' => continue,
            _ => return None,
        };
        acc = (acc << 6) | v as u32;
        nbits += 6;
        if nbits >= 8 {
            nbits -= 8;
            out.push((acc >> nbits) as u8);
            acc &= (1u32 << nbits) - 1;
        }
    }
    Some(out)
}
