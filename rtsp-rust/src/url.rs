//! RFC 3986 reference resolution, enough for RTSP control URLs.

struct Parts {
    scheme: Option<String>,
    authority: Option<String>,
    path: String,
    query: Option<String>,
    fragment: Option<String>,
}

fn is_scheme(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || !b[0].is_ascii_alphabetic() {
        return false;
    }
    b.iter()
        .all(|c| c.is_ascii_alphanumeric() || *c == b'+' || *c == b'-' || *c == b'.')
}

fn split(s: &str) -> Parts {
    let mut rest = s;
    let mut fragment = None;
    if let Some(i) = rest.find('#') {
        fragment = Some(rest[i + 1..].to_string());
        rest = &rest[..i];
    }
    let mut query = None;
    if let Some(i) = rest.find('?') {
        query = Some(rest[i + 1..].to_string());
        rest = &rest[..i];
    }
    let mut scheme = None;
    if let Some(i) = rest.find(':') {
        let cand = &rest[..i];
        if is_scheme(cand) {
            scheme = Some(cand.to_string());
            rest = &rest[i + 1..];
        }
    }
    let mut authority = None;
    if let Some(r) = rest.strip_prefix("//") {
        let end = r.find('/').unwrap_or(r.len());
        authority = Some(r[..end].to_string());
        rest = &r[end..];
    }
    Parts {
        scheme,
        authority,
        path: rest.to_string(),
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

fn remove_dots(input: &str) -> String {
    let mut inp: String = input.to_string();
    let mut out = String::new();
    while !inp.is_empty() {
        if inp.starts_with("../") {
            inp = inp[3..].to_string();
        } else if inp.starts_with("./") {
            inp = inp[2..].to_string();
        } else if inp.starts_with("/./") {
            inp = inp[2..].to_string();
        } else if inp == "/." {
            inp = "/".to_string();
        } else if inp.starts_with("/../") {
            inp = inp[3..].to_string();
            pop_segment(&mut out);
        } else if inp == "/.." {
            inp = "/".to_string();
            pop_segment(&mut out);
        } else if inp == "." || inp == ".." {
            inp.clear();
        } else {
            let start = if inp.starts_with('/') { 1 } else { 0 };
            let end = match inp[start..].find('/') {
                Some(i) => i + start,
                None => inp.len(),
            };
            out.push_str(&inp[..end]);
            inp = inp[end..].to_string();
        }
    }
    out
}

fn merge(base: &Parts, rel: &str) -> String {
    if base.authority.is_some() && base.path.is_empty() {
        return format!("/{}", rel);
    }
    match base.path.rfind('/') {
        Some(i) => format!("{}{}", &base.path[..=i], rel),
        None => rel.to_string(),
    }
}

/// Resolve `reference` against `base` (RFC 3986 section 5.2).
pub fn resolve(base: &str, reference: &str) -> String {
    let r = split(reference);
    let b = split(base);
    let scheme;
    let authority;
    let path;
    let query;
    if r.scheme.is_some() {
        scheme = r.scheme.clone();
        authority = r.authority.clone();
        path = remove_dots(&r.path);
        query = r.query.clone();
    } else {
        if r.authority.is_some() {
            authority = r.authority.clone();
            path = remove_dots(&r.path);
            query = r.query.clone();
        } else {
            if r.path.is_empty() {
                path = b.path.clone();
                query = if r.query.is_some() {
                    r.query.clone()
                } else {
                    b.query.clone()
                };
            } else {
                if r.path.starts_with('/') {
                    path = remove_dots(&r.path);
                } else {
                    path = remove_dots(&merge(&b, &r.path));
                }
                query = r.query.clone();
            }
            authority = b.authority.clone();
        }
        scheme = b.scheme.clone();
    }
    let mut out = String::new();
    if let Some(s) = scheme {
        out.push_str(&s);
        out.push(':');
    }
    if let Some(a) = authority {
        out.push_str("//");
        out.push_str(&a);
    }
    out.push_str(&path);
    if let Some(q) = query {
        out.push('?');
        out.push_str(&q);
    }
    if let Some(f) = r.fragment {
        out.push('#');
        out.push_str(&f);
    }
    out
}

/// Host and port of an rtsp:// URL (default port 554).
pub fn host_port(u: &str) -> Option<(String, u16)> {
    let p = split(u);
    let auth = p.authority?;
    let hostport: &str = match auth.rfind('@') {
        Some(i) => &auth[i + 1..],
        None => &auth[..],
    };
    if hostport.starts_with('[') {
        let close = hostport.find(']')?;
        let host = hostport[1..close].to_string();
        let rest = &hostport[close + 1..];
        let port = match rest.strip_prefix(':') {
            Some(ps) if !ps.is_empty() => ps.parse::<u16>().ok()?,
            _ => 554,
        };
        Some((host, port))
    } else {
        match hostport.rfind(':') {
            Some(i) => {
                let ps = &hostport[i + 1..];
                let port = if ps.is_empty() {
                    554
                } else {
                    ps.parse::<u16>().ok()?
                };
                Some((hostport[..i].to_string(), port))
            }
            None => Some((hostport.to_string(), 554)),
        }
    }
}
