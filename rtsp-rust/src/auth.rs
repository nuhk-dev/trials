use base64::Engine as _;

fn md5hex(s: &str) -> String {
    format!("{:x}", md5::compute(s.as_bytes()))
}

/// Split a header value on top-level commas, respecting quoted strings.
fn split_commas(s: &str) -> Vec<String> {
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
                out.push(std::mem::take(&mut cur));
            }
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out
}

fn unquote(v: &str) -> String {
    let v = v.trim();
    if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
        v[1..v.len() - 1].to_string()
    } else {
        v.to_string()
    }
}

fn parse_params(text: &str) -> Vec<(String, String)> {
    let mut ps = Vec::new();
    for tok in split_commas(text) {
        let tok = tok.trim();
        if tok.is_empty() {
            continue;
        }
        if let Some((k, v)) = tok.split_once('=') {
            ps.push((k.trim().to_ascii_lowercase(), unquote(v)));
        }
    }
    ps
}

#[derive(Debug, Clone, Default)]
pub struct DigestChallenge {
    pub realm: String,
    pub nonce: String,
    pub qop: Option<String>,
    pub opaque: Option<String>,
    pub stale: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Challenge {
    pub digest: Option<DigestChallenge>,
    pub basic_realm: Option<String>,
}

/// Parse a WWW-Authenticate header value; it may offer Digest, Basic, both,
/// in any order, with parameters interleaved.
pub fn parse_challenge(value: &str) -> Challenge {
    let mut ch = Challenge::default();
    let mut cur_scheme = String::new(); // "", "digest", "basic"
    let mut cur_text = String::new();
    let mut flush = |scheme: String, text: String, ch: &mut Challenge| {
        let params = parse_params(&text);
        match scheme.as_str() {
            "digest" => {
                let mut d = DigestChallenge::default();
                for (k, v) in params {
                    match k.as_str() {
                        "realm" => d.realm = v,
                        "nonce" => d.nonce = v,
                        "qop" => d.qop = Some(v),
                        "opaque" => d.opaque = Some(v),
                        "stale" => d.stale = v.eq_ignore_ascii_case("true"),
                        _ => {}
                    }
                }
                if !d.nonce.is_empty() {
                    ch.digest = Some(d);
                }
            }
            "basic" => {
                for (k, v) in params {
                    if k == "realm" {
                        ch.basic_realm = Some(v);
                    }
                }
            }
            _ => {}
        }
    };
    for tok in split_commas(value) {
        let t = tok.trim();
        let word: String = t.chars().take_while(|c| !c.is_whitespace() && *c != '=').collect();
        let lw = word.to_ascii_lowercase();
        if lw == "digest" || lw == "basic" {
            if !cur_scheme.is_empty() {
                flush(cur_scheme.clone(), std::mem::take(&mut cur_text), &mut ch);
            }
            cur_scheme = lw;
            // remainder of the token is parameters
            cur_text = t[word.len()..].to_string();
        } else if !cur_scheme.is_empty() {
            cur_text.push(',');
            cur_text.push_str(t);
        }
    }
    if !cur_scheme.is_empty() {
        flush(cur_scheme, cur_text, &mut ch);
    }
    ch
}

#[derive(Debug, Clone, PartialEq)]
pub enum Mode {
    Basic,
    Digest,
}

/// Mutable auth state for one connection.
#[derive(Debug, Clone)]
pub struct Auth {
    pub mode: Mode,
    user: String,
    pass: String,
    realm: String,
    nonce: String,
    qop: Option<String>,
    opaque: Option<String>,
    nc: u32,
}

/// Build an Auth from a 401 challenge, preferring Digest when offered.
pub fn auth_for(ch: &Challenge, user: &str, pass: &str) -> Option<Auth> {
    if user.is_empty() && pass.is_empty() {
        return None; // no credentials to offer
    }
    if let Some(d) = &ch.digest {
        let qop = d.qop.as_ref().and_then(|q| {
            q.split(',')
                .map(|s| s.trim())
                .find(|s| *s == "auth")
                .map(|s| s.to_string())
        });
        return Some(Auth {
            mode: Mode::Digest,
            user: user.to_string(),
            pass: pass.to_string(),
            realm: d.realm.clone(),
            nonce: d.nonce.clone(),
            qop,
            opaque: d.opaque.clone(),
            nc: 0,
        });
    }
    if let Some(realm) = &ch.basic_realm {
        return Some(Auth {
            mode: Mode::Basic,
            user: user.to_string(),
            pass: pass.to_string(),
            realm: realm.clone(),
            nonce: String::new(),
            qop: None,
            opaque: None,
            nc: 0,
        });
    }
    None
}

impl Auth {
    /// Update the digest state from a fresh (stale) challenge.
    pub fn apply_fresh(&mut self, d: &DigestChallenge) {
        self.realm = d.realm.clone();
        self.nonce = d.nonce.clone();
        self.qop = d.qop.as_ref().and_then(|q| {
            q.split(',')
                .map(|s| s.trim())
                .find(|s| *s == "auth")
                .map(|s| s.to_string())
        });
        self.opaque = d.opaque.clone();
    }

    /// Value of the Authorization header for a request with this method+uri.
    pub fn header(&mut self, method: &str, uri: &str) -> String {
        match self.mode {
            Mode::Basic => {
                let cred = format!("{}:{}", self.user, self.pass);
                format!(
                    "Basic {}",
                    base64::engine::general_purpose::STANDARD.encode(cred)
                )
            }
            Mode::Digest => {
                self.nc += 1;
                let ha1 = md5hex(&format!("{}:{}:{}", self.user, self.realm, self.pass));
                let ha2 = md5hex(&format!("{}:{}", method, uri));
                let cnonce = format!("{:08x}{:08x}", std::process::id(), self.nc);
                let (response, qop_fields) = if let Some(qop) = &self.qop {
                    let r = md5hex(&format!(
                        "{}:{}:{:08x}:{}:{}:{}",
                        ha1, self.nonce, self.nc, cnonce, qop, ha2
                    ));
                    (
                        r,
                        format!(
                            ",qop={},nc={:08x},cnonce=\"{}\"",
                            qop, self.nc, cnonce
                        ),
                    )
                } else {
                    (md5hex(&format!("{}:{}:{}", ha1, self.nonce, ha2)), String::new())
                };
                let mut h = format!(
                    "Digest username=\"{}\",realm=\"{}\",nonce=\"{}\",uri=\"{}\",response=\"{}\"",
                    self.user, self.realm, self.nonce, uri, response
                );
                h.push_str(&qop_fields);
                if let Some(op) = &self.opaque {
                    h.push_str(&format!(",opaque=\"{}\"", op));
                }
                h
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn challenge_both_schemes() {
        let ch = parse_challenge(
            "Digest realm=\"cam\",nonce=\"abc123\",qop=\"auth\",algorithm=MD5, Basic realm=\"cam\"",
        );
        assert!(ch.digest.is_some());
        assert_eq!(ch.basic_realm.as_deref(), Some("cam"));
        let d = ch.digest.as_ref().unwrap();
        assert_eq!(d.nonce, "abc123");
        assert_eq!(d.qop.as_deref(), Some("auth"));
    }

    #[test]
    fn challenge_basic_only() {
        let ch = parse_challenge("Basic realm=\"ZZ\"");
        assert!(ch.digest.is_none());
        assert_eq!(ch.basic_realm.as_deref(), Some("ZZ"));
    }

    #[test]
    fn challenge_stale() {
        let ch = parse_challenge("Digest realm=\"r\",nonce=\"n2\",stale=TRUE");
        assert!(ch.digest.as_ref().unwrap().stale);
    }

    #[test]
    fn digest_matches_rfc2617_example() {
        // RFC 2617 section 3.5 worked example.
        let mut a = Auth {
            mode: Mode::Digest,
            user: "Mufasa".into(),
            pass: "Circle Of Life".into(),
            realm: "testrealm@host.com".into(),
            nonce: "dcd98b7102dd2f0e8b11d0f600bfb0c093".into(),
            qop: Some("auth".into()),
            opaque: Some("5ccc069c403ebaf9f0171e9517f40e41".into()),
            nc: 0,
        };
        // The RFC example uses cnonce "0a4f113b"; recompute the expected
        // response with our cnonce so the formula itself is checked.
        let h = a.header("GET", "/dir/index.html");
        let ha1 = md5hex("Mufasa:testrealm@host.com:Circle Of Life");
        assert_eq!(ha1, "939e7578ed9e3c518a452acee763bce9");
        let ha2 = md5hex("GET:/dir/index.html");
        assert_eq!(ha2, "39aff3a2bab6126f332b942af96d3366");
        let cnonce = format!("{:08x}{:08x}", std::process::id(), 1u32);
        let want = md5hex(&format!(
            "{}:{}:{:08x}:{}:{}:{}",
            ha1, a.nonce, 1u32, cnonce, "auth", ha2
        ));
        assert!(h.contains(&format!("response=\"{}\"", want)));
        assert!(h.contains("qop=auth"));
        assert!(h.contains("nc=00000001"));
        assert!(h.contains("opaque=\"5ccc069c403ebaf9f0171e9517f40e41\""));
    }

    #[test]
    fn digest_without_qop() {
        let a = Auth {
            mode: Mode::Digest,
            user: "Mufasa".into(),
            pass: "Circle Of Life".into(),
            realm: "realm".into(),
            nonce: "13".into(),
            qop: None,
            opaque: None,
            nc: 0,
        };
        // RFC 2069 example: HA1:nonce:HA2
        let mut b = a.clone();
        let h = b.header("GET", "/uri-test/index.html");
        let want = md5hex(&format!(
            "{}:{}:{}",
            md5hex("Mufasa:realm:Circle Of Life"),
            "13",
            md5hex("GET:/uri-test/index.html")
        ));
        assert!(h.contains(&format!("response=\"{}\"", want)));
        assert!(!h.contains("qop"));
    }

    #[test]
    fn basic_header() {
        let mut a = Auth {
            mode: Mode::Basic,
            user: "u".into(),
            pass: "p".into(),
            realm: String::new(),
            nonce: String::new(),
            qop: None,
            opaque: None,
            nc: 0,
        };
        assert_eq!(a.header("DESCRIBE", "rtsp://x/"), format!("Basic {}",
            base64::engine::general_purpose::STANDARD.encode("u:p")));
    }

    #[test]
    fn prefers_digest() {
        let ch = parse_challenge("Basic realm=\"r\", Digest realm=\"r\",nonce=\"n\"");
        let a = auth_for(&ch, "u", "p").unwrap();
        assert_eq!(a.mode, Mode::Digest);
        // no credentials -> cannot answer
        assert!(auth_for(&ch, "", "").is_none());
    }
}
