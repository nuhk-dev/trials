//! Small helpers: base64, URL handling (RFC 3986), SDP and auth-challenge parsing.

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn b64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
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

pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4 + 3);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for c in s.bytes() {
        let v: u8 = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => break,
            b' ' | b'\t' | b'\r' | b'\n' => continue,
            _ => return None,
        };
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
            acc &= (1u32 << bits) - 1;
        }
    }
    Some(out)
}

/// Host and port of an `rtsp://host:port/path` URL (port defaults to 554).
pub fn host_port(url: &str) -> Option<(String, u16)> {
    let i = url.find("://")?;
    let rest = &url[i + 3..];
    let end = rest
        .find(|c: char| c == '/' || c == '?' || c == '#')
        .unwrap_or(rest.len());
    let mut auth = &rest[..end];
    if let Some(at) = auth.rfind('@') {
        auth = &auth[at + 1..];
    }
    if auth.starts_with('[') {
        let close = auth.find(']')?;
        let host = &auth[1..close];
        let port = match auth[close + 1..].strip_prefix(':') {
            Some(p) if !p.is_empty() => p.parse().ok()?,
            _ => 554,
        };
        if host.is_empty() {
            return None;
        }
        return Some((host.to_string(), port));
    }
    let (host, port) = match auth.rfind(':') {
        Some(c) => {
            let p = &auth[c + 1..];
            let port = if p.is_empty() { 554 } else { p.parse().ok()? };
            (&auth[..c], port)
        }
        None => (auth, 554),
    };
    if host.is_empty() {
        return None;
    }
    Some((host.to_string(), port))
}

struct UrlParts<'a> {
    scheme: Option<&'a str>,
    authority: Option<&'a str>,
    path: &'a str,
    query: Option<&'a str>,
    fragment: Option<&'a str>,
}

fn split_url(u: &str) -> UrlParts<'_> {
    let mut rest = u;
    let mut fragment = None;
    if let Some(i) = rest.find('#') {
        fragment = Some(&rest[i + 1..]);
        rest = &rest[..i];
    }
    let mut query = None;
    if let Some(i) = rest.find('?') {
        query = Some(&rest[i + 1..]);
        rest = &rest[..i];
    }
    let mut scheme = None;
    if let Some(i) = rest.find(':') {
        let s = &rest[..i];
        let mut chars = s.chars();
        if let Some(first) = chars.next() {
            if first.is_ascii_alphabetic()
                && chars.all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '-' || c == '.')
            {
                scheme = Some(s);
                rest = &rest[i + 1..];
            }
        }
    }
    let mut authority = None;
    if let Some(r) = rest.strip_prefix("//") {
        let end = r.find('/').unwrap_or(r.len());
        authority = Some(&r[..end]);
        rest = &r[end..];
    }
    UrlParts {
        scheme,
        authority,
        path: rest,
        query,
        fragment,
    }
}

fn pop_segment(out: &mut String) {
    match out.rfind('/') {
        Some(i) => out.truncate(i),
        None => out.clear(),
    }
}

/// RFC 3986 section 5.2.4.
fn remove_dots(path: &str) -> String {
    let mut input = path.to_string();
    let mut out = String::with_capacity(path.len());
    while !input.is_empty() {
        if input.starts_with("../") {
            input.drain(..3);
        } else if input.starts_with("./") {
            input.drain(..2);
        } else if input.starts_with("/./") {
            input.replace_range(..3, "/");
        } else if input == "/." {
            input = "/".to_string();
        } else if input.starts_with("/../") {
            input.replace_range(..4, "/");
            pop_segment(&mut out);
        } else if input == "/.." {
            input = "/".to_string();
            pop_segment(&mut out);
        } else if input == "." || input == ".." {
            input.clear();
        } else {
            let start = if input.starts_with('/') { 1 } else { 0 };
            let end = input[start..]
                .find('/')
                .map(|i| i + start)
                .unwrap_or(input.len());
            out.push_str(&input[..end]);
            input.drain(..end);
        }
    }
    out
}

/// Resolve `r` against `base` (RFC 3986 section 5.2). `*` means the base itself.
pub fn resolve(base: &str, r: &str) -> String {
    let r = r.trim();
    if r == "*" || r.is_empty() {
        return base.to_string();
    }
    let b = split_url(base);
    let rp = split_url(r);
    let scheme;
    let authority;
    let path: String;
    let query;
    if rp.scheme.is_some() {
        scheme = rp.scheme;
        authority = rp.authority;
        path = remove_dots(rp.path);
        query = rp.query;
    } else if rp.authority.is_some() {
        scheme = b.scheme;
        authority = rp.authority;
        path = remove_dots(rp.path);
        query = rp.query;
    } else if rp.path.is_empty() {
        scheme = b.scheme;
        authority = b.authority;
        path = b.path.to_string();
        query = if rp.query.is_some() { rp.query } else { b.query };
    } else if rp.path.starts_with('/') {
        scheme = b.scheme;
        authority = b.authority;
        path = remove_dots(rp.path);
        query = rp.query;
    } else {
        let merged = if b.authority.is_some() && b.path.is_empty() {
            format!("/{}", rp.path)
        } else {
            match b.path.rfind('/') {
                Some(i) => format!("{}{}", &b.path[..=i], rp.path),
                None => rp.path.to_string(),
            }
        };
        scheme = b.scheme;
        authority = b.authority;
        path = remove_dots(&merged);
        query = rp.query;
    }
    let mut out = String::new();
    if let Some(s) = scheme {
        out.push_str(s);
        out.push(':');
    }
    if let Some(a) = authority {
        out.push_str("//");
        out.push_str(a);
    }
    out.push_str(&path);
    if let Some(q) = query {
        out.push('?');
        out.push_str(q);
    }
    if let Some(f) = rp.fragment {
        out.push('#');
        out.push_str(f);
    }
    out
}

pub struct SdpMedia {
    pub pt: u8,
    pub control: Option<String>,
    pub sprop: Option<String>,
}

pub struct Sdp {
    pub session_control: Option<String>,
    pub media: Option<SdpMedia>,
}

struct MediaTmp {
    video: bool,
    pt: Option<u8>,
    control: Option<String>,
    fmtp: Vec<(u8, String)>,
}

fn finish_media(t: MediaTmp) -> Option<SdpMedia> {
    if !t.video {
        return None;
    }
    let pt = t.pt?;
    let sprop = t
        .fmtp
        .iter()
        .filter(|(p, _)| *p == pt)
        .flat_map(|(_, f)| f.split(';'))
        .filter_map(|kv| {
            let kv = kv.trim();
            let i = kv.find('=')?;
            if kv[..i].trim().eq_ignore_ascii_case("sprop-parameter-sets") {
                Some(kv[i + 1..].trim().to_string())
            } else {
                None
            }
        })
        .next();
    Some(SdpMedia {
        pt,
        control: t.control,
        sprop,
    })
}

/// Picks the first `video` media with `a=rtpmap:<pt> H264/90000`.
pub fn parse_sdp(text: &str) -> Sdp {
    let mut session_control: Option<String> = None;
    let mut cur: Option<MediaTmp> = None;
    let mut chosen: Option<SdpMedia> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if let Some(m) = line.strip_prefix("m=") {
            if let Some(t) = cur.take() {
                if chosen.is_none() {
                    chosen = finish_media(t);
                }
            }
            cur = Some(MediaTmp {
                video: m.split_whitespace().next() == Some("video"),
                pt: None,
                control: None,
                fmtp: Vec::new(),
            });
            continue;
        }
        let a = match line.strip_prefix("a=") {
            Some(a) => a,
            None => continue,
        };
        let (name, value) = match a.find(':') {
            Some(i) => (a[..i].trim(), a[i + 1..].trim()),
            None => (a.trim(), ""),
        };
        match cur.as_mut() {
            None => {
                if name.eq_ignore_ascii_case("control") && session_control.is_none() {
                    session_control = Some(value.to_string());
                }
            }
            Some(m) => {
                if name.eq_ignore_ascii_case("control") {
                    if m.control.is_none() {
                        m.control = Some(value.to_string());
                    }
                } else if name.eq_ignore_ascii_case("rtpmap") {
                    let mut it = value.splitn(2, char::is_whitespace);
                    let pt = it.next().and_then(|p| p.trim().parse::<u8>().ok());
                    let enc = it.next().unwrap_or("").trim();
                    if m.pt.is_none() && pt.is_some() && enc.eq_ignore_ascii_case("H264/90000") {
                        m.pt = pt;
                    }
                } else if name.eq_ignore_ascii_case("fmtp") {
                    let mut it = value.splitn(2, char::is_whitespace);
                    let pt = it.next().and_then(|p| p.trim().parse::<u8>().ok());
                    let rest = it.next().unwrap_or("").trim();
                    if let Some(pt) = pt {
                        m.fmtp.push((pt, rest.to_string()));
                    }
                }
            }
        }
    }
    if let Some(t) = cur.take() {
        if chosen.is_none() {
            chosen = finish_media(t);
        }
    }
    Sdp {
        session_control,
        media: chosen,
    }
}

pub struct Challenge {
    pub scheme: String,
    pub params: Vec<(String, String)>,
}

impl Challenge {
    pub fn get(&self, k: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.as_str())
    }
}

/// Parses one `WWW-Authenticate` value: scheme then `key=value` / `key="quoted"` pairs.
pub fn parse_challenge(v: &str) -> Option<Challenge> {
    let v = v.trim();
    let sp = v.find(|c: char| c.is_whitespace()).unwrap_or(v.len());
    let scheme = v[..sp].to_ascii_lowercase();
    if scheme.is_empty() {
        return None;
    }
    let b = v[sp..].as_bytes();
    let is_ws = |c: u8| c == b' ' || c == b'\t';
    let mut i = 0;
    let mut params = Vec::new();
    while i < b.len() {
        while i < b.len() && (is_ws(b[i]) || b[i] == b',') {
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        let ks = i;
        while i < b.len() && b[i] != b'=' && b[i] != b',' && !is_ws(b[i]) {
            i += 1;
        }
        let key = String::from_utf8_lossy(&b[ks..i]).to_ascii_lowercase();
        while i < b.len() && is_ws(b[i]) {
            i += 1;
        }
        if i >= b.len() || b[i] != b'=' {
            continue;
        }
        i += 1;
        while i < b.len() && is_ws(b[i]) {
            i += 1;
        }
        let mut val = Vec::new();
        if i < b.len() && b[i] == b'"' {
            i += 1;
            while i < b.len() && b[i] != b'"' {
                if b[i] == b'\\' && i + 1 < b.len() {
                    i += 1;
                }
                val.push(b[i]);
                i += 1;
            }
            i += 1;
        } else {
            while i < b.len() && b[i] != b',' && !is_ws(b[i]) {
                val.push(b[i]);
                i += 1;
            }
        }
        params.push((key, String::from_utf8_lossy(&val).into_owned()));
    }
    Some(Challenge { scheme, params })
}
