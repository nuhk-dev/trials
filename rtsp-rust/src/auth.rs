//! HTTP auth (RFC 2617) for RTSP: Basic and Digest (MD5, optional qop=auth).

use base64::prelude::*;
use std::hash::{Hash, Hasher};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scheme {
    Basic,
    Digest,
}

#[derive(Debug, Clone)]
pub struct Challenge {
    pub scheme: Scheme,
    pub realm: String,
    pub nonce: String,
    pub opaque: Option<String>,
    pub stale: bool,
    pub qop_auth: bool,
}

/// A `WWW-Authenticate` header value may offer several schemes, comma separated.
pub fn parse_challenges(header: &str) -> Vec<Challenge> {
    let mut out = Vec::new();
    let mut starts: Vec<(usize, Scheme, usize)> = Vec::new();
    let mut i = 0usize;
    while i < header.len() {
        let at_boundary = i == 0 || header[..i].trim_end().ends_with(',');
        if at_boundary {
            let rest = &header[i..];
            if rest.len() >= 6 && rest[..6].eq_ignore_ascii_case("Digest") {
                if word_end(rest, 6) {
                    starts.push((i, Scheme::Digest, 6));
                    i += 6;
                    continue;
                }
            }
            if rest.len() >= 5 && rest[..5].eq_ignore_ascii_case("Basic") {
                if word_end(rest, 5) {
                    starts.push((i, Scheme::Basic, 5));
                    i += 5;
                    continue;
                }
            }
        }
        i += 1;
    }
    for (n, (pos, scheme, wlen)) in starts.iter().enumerate() {
        let seg_end = starts.get(n + 1).map(|(p, _, _)| *p).unwrap_or(header.len());
        let seg = header[*pos + *wlen..seg_end].trim();
        let mut realm = String::new();
        let mut nonce = String::new();
        let mut opaque = None;
        let mut stale = false;
        let mut qop_auth = false;
        let mut bad_alg = false;
        for (k, v) in split_params(seg) {
            match k.as_str() {
                "realm" => realm = v,
                "nonce" => nonce = v,
                "opaque" => opaque = Some(v),
                "stale" => stale = v.eq_ignore_ascii_case("true"),
                "qop" => {
                    qop_auth = v.split(',').any(|q| q.trim() == "auth");
                }
                "algorithm" => {
                    // Only MD5 is supported.
                    bad_alg = !v.is_empty() && !v.eq_ignore_ascii_case("md5");
                }
                _ => {}
            }
        }
        if bad_alg {
            continue;
        }
        out.push(Challenge {
            scheme: scheme.clone(),
            realm,
            nonce,
            opaque,
            stale,
            qop_auth,
        });
    }
    out
}

fn word_end(s: &str, n: usize) -> bool {
    match s[n..].chars().next() {
        None => true,
        Some(c) => c == ' ' || c == '\t' || c == ',',
    }
}

/// Split `key=value` pairs on commas outside quotes; returns (lowercase key, unquoted value).
fn split_params(s: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_q = false;
    for c in s.chars() {
        match c {
            '"' => {
                in_q = !in_q;
                cur.push(c);
            }
            ',' if !in_q => {
                out.push(cur.clone());
                cur.clear();
            }
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out.iter()
        .filter_map(|p| {
            let p = p.trim();
            if p.is_empty() {
                return None;
            }
            let (k, v) = p.split_once('=')?;
            let k = k.trim().to_lowercase();
            let mut v = v.trim().to_string();
            if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
                v = v[1..v.len() - 1].to_string();
            }
            Some((k, v))
        })
        .collect()
}

/// Pick the scheme to use: Digest is preferred when offered.
pub fn pick(challenges: &[Challenge]) -> Option<Challenge> {
    challenges
        .iter()
        .find(|c| c.scheme == Scheme::Digest)
        .or_else(|| challenges.first())
        .cloned()
}

fn md5hex(s: &str) -> String {
    format!("{:x}", md5::compute(s.as_bytes()))
}

pub struct Auth {
    pub username: String,
    pub password: String,
    nc: u32,
}

impl Auth {
    pub fn new(username: &str, password: &str) -> Self {
        Auth {
            username: username.to_string(),
            password: password.to_string(),
            nc: 0,
        }
    }

    pub fn usable(&self) -> bool {
        !(self.username.is_empty() && self.password.is_empty())
    }

    /// Value of the `Authorization` header for a request.
    pub fn header(&mut self, ch: &Challenge, method: &str, uri: &str) -> String {
        self.nc += 1;
        let cnonce = make_cnonce(method, uri, self.nc, &self.username);
        self.header_with(ch, method, uri, self.nc, &cnonce)
    }

    pub fn header_with(
        &self,
        ch: &Challenge,
        method: &str,
        uri: &str,
        nc: u32,
        cnonce: &str,
    ) -> String {
        match ch.scheme {
            Scheme::Basic => {
                let cred = format!("{}:{}", self.username, self.password);
                format!("Basic {}", BASE64_STANDARD.encode(cred))
            }
            Scheme::Digest => {
                let ha1 = md5hex(&format!("{}:{}:{}", self.username, ch.realm, self.password));
                let ha2 = md5hex(&format!("{}:{}", method, uri));
                let response = if ch.qop_auth {
                    md5hex(&format!(
                        "{}:{}:{:08x}:{}:auth:{}",
                        ha1, ch.nonce, nc, cnonce, ha2
                    ))
                } else {
                    md5hex(&format!("{}:{}:{}", ha1, ch.nonce, ha2))
                };
                let mut p = format!(
                    "Digest username=\"{}\", realm=\"{}\", nonce=\"{}\", uri=\"{}\"",
                    self.username, ch.realm, ch.nonce, uri
                );
                if ch.qop_auth {
                    p.push_str(&format!(
                        ", qop=auth, nc={:08x}, cnonce=\"{}\"",
                        nc, cnonce
                    ));
                }
                if let Some(op) = &ch.opaque {
                    p.push_str(&format!(", opaque=\"{}\"", op));
                }
                p.push_str(&format!(", response=\"{}\"", response));
                p
            }
        }
    }
}

fn make_cnonce(method: &str, uri: &str, nc: u32, user: &str) -> String {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    method.hash(&mut h);
    uri.hash(&mut h);
    nc.hash(&mut h);
    user.hash(&mut h);
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    t.hash(&mut h);
    let a = h.finish();
    let mut h2 = std::collections::hash_map::DefaultHasher::new();
    a.hash(&mut h2);
    t.wrapping_mul(0x9E3779B97F4A7C15).hash(&mut h2);
    format!("{:016x}{:016x}", a, h2.finish())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc2617_digest_vector() {
        let hdr = r#"Digest realm="testrealm@host.com", qop="auth,auth-int", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", opaque="5ccc069c403ebaf9f0171e9517f40e41""#;
        let chs = parse_challenges(hdr);
        assert_eq!(chs.len(), 1);
        assert_eq!(chs[0].scheme, Scheme::Digest);
        assert!(chs[0].qop_auth);
        assert_eq!(chs[0].realm, "testrealm@host.com");
        let ch = pick(&chs).unwrap();
        let a = Auth::new("Mufasa", "Circle Of Life");
        let h = a.header_with(&ch, "GET", "/dir/index.html", 1, "0a4f113b");
        assert!(
            h.contains("response=\"6629fae49393a05397450978507c4ef1\""),
            "got: {}",
            h
        );
        assert!(h.contains("opaque=\"5ccc069c403ebaf9f0171e9517f40e41\""));
        assert!(h.contains("qop=auth"));
        assert!(h.contains("nc=00000001"));
    }

    #[test]
    fn digest_without_qop() {
        let ch = Challenge {
            scheme: Scheme::Digest,
            realm: "testrealm@host.com".into(),
            nonce: "dcd98b7102dd2f0e8b11d0f600bfb0c093".into(),
            opaque: None,
            stale: false,
            qop_auth: false,
        };
        let a = Auth::new("Mufasa", "Circle Of Life");
        let h = a.header_with(&ch, "GET", "/dir/index.html", 0, "x");
        // RFC 2617 example without qop:
        // HA1 = 939e7578ed9e3c518a452acee763bce9, HA2 = 39aff3a2bab6126f332b942af96d3366
        // response = MD5(HA1:nonce:HA2) = 6629fae49393a05397450978507c4ef1? compute independently:
        let ha1 = md5hex("Mufasa:testrealm@host.com:Circle Of Life");
        let ha2 = md5hex("GET:/dir/index.html");
        let want = md5hex(&format!("{}:{}:{}", ha1, ch.nonce, ha2));
        assert!(h.contains(&format!("response=\"{}\"", want)));
        assert!(!h.contains("qop"));
    }

    #[test]
    fn basic_and_preference() {
        let hdr = "Basic realm=\"cam\", Digest realm=\"x\", nonce=\"n\"";
        let chs = parse_challenges(hdr);
        assert_eq!(chs.len(), 2);
        let c = pick(&chs).unwrap();
        assert_eq!(c.scheme, Scheme::Digest);
        assert_eq!(c.nonce, "n");
        let a = Auth::new("u", "p");
        let basic = a.header_with(
            &Challenge {
                scheme: Scheme::Basic,
                realm: "r".into(),
                nonce: String::new(),
                opaque: None,
                stale: false,
                qop_auth: false,
            },
            "DESCRIBE",
            "rtsp://h/p",
            0,
            "",
        );
        assert_eq!(
            basic,
            format!("Basic {}", BASE64_STANDARD.encode("u:p"))
        );
    }

    #[test]
    fn stale_detection() {
        let hdr = "Digest realm=\"r\", nonce=\"n2\", stale=\"TRUE\"";
        let chs = parse_challenges(hdr);
        assert!(chs[0].stale);
    }
}
