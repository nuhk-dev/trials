//! RFC 3986 reference resolution and host/port extraction.

struct Parts<'a> {
    scheme: Option<&'a str>,
    authority: Option<&'a str>,
    path: &'a str,
    query: Option<&'a str>,
    fragment: Option<&'a str>,
}

fn split(u: &str) -> Parts<'_> {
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
        let cand = &rest[..i];
        let ok = !cand.is_empty()
            && cand.as_bytes()[0].is_ascii_alphabetic()
            && cand
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'-' || c == b'.');
        if ok {
            scheme = Some(cand);
            rest = &rest[i + 1..];
        }
    }
    let mut authority = None;
    if let Some(r) = rest.strip_prefix("//") {
        let end = r.find('/').unwrap_or(r.len());
        authority = Some(&r[..end]);
        rest = &r[end..];
    }
    Parts {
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

fn remove_dot_segments(input: &str) -> String {
    let mut inp: String = input.to_string();
    let mut out = String::new();
    while !inp.is_empty() {
        if inp.starts_with("../") {
            inp = inp[3..].to_string();
        } else if inp.starts_with("./") {
            inp = inp[2..].to_string();
        } else if inp.starts_with("/./") {
            inp = format!("/{}", &inp[3..]);
        } else if inp == "/." {
            inp = "/".to_string();
        } else if inp.starts_with("/../") {
            inp = format!("/{}", &inp[4..]);
            pop_segment(&mut out);
        } else if inp == "/.." {
            inp = "/".to_string();
            pop_segment(&mut out);
        } else if inp == "." || inp == ".." {
            inp.clear();
        } else {
            let start = if inp.starts_with('/') { 1 } else { 0 };
            let end = match inp[start..].find('/') {
                Some(i) => start + i,
                None => inp.len(),
            };
            out.push_str(&inp[..end]);
            inp = inp[end..].to_string();
        }
    }
    out
}

fn merge(base: &Parts, rel_path: &str) -> String {
    if base.authority.is_some() && base.path.is_empty() {
        format!("/{}", rel_path)
    } else {
        match base.path.rfind('/') {
            Some(i) => format!("{}{}", &base.path[..i + 1], rel_path),
            None => rel_path.to_string(),
        }
    }
}

/// Resolves `reference` against `base` (RFC 3986 section 5.2).
pub fn resolve(base: &str, reference: &str) -> String {
    let r = split(reference);
    let b = split(base);
    let scheme: Option<&str>;
    let authority: Option<&str>;
    let path: String;
    let query: Option<&str>;
    if r.scheme.is_some() {
        scheme = r.scheme;
        authority = r.authority;
        path = remove_dot_segments(r.path);
        query = r.query;
    } else {
        if r.authority.is_some() {
            authority = r.authority;
            path = remove_dot_segments(r.path);
            query = r.query;
        } else {
            if r.path.is_empty() {
                path = b.path.to_string();
                query = if r.query.is_some() { r.query } else { b.query };
            } else {
                if r.path.starts_with('/') {
                    path = remove_dot_segments(r.path);
                } else {
                    path = remove_dot_segments(&merge(&b, r.path));
                }
                query = r.query;
            }
            authority = b.authority;
        }
        scheme = b.scheme;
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
    if let Some(f) = r.fragment {
        out.push('#');
        out.push_str(f);
    }
    out
}

/// Host and port (default 554) of an rtsp:// URL.
pub fn host_port(u: &str) -> Result<(String, u16), String> {
    let p = split(u);
    let auth = p.authority.ok_or_else(|| format!("no host in {}", u))?;
    let hp = match auth.rfind('@') {
        Some(i) => &auth[i + 1..],
        None => auth,
    };
    if let Some(rest) = hp.strip_prefix('[') {
        let end = rest.find(']').ok_or_else(|| format!("bad host in {}", u))?;
        let host = &rest[..end];
        let after = &rest[end + 1..];
        let port = match after.strip_prefix(':') {
            Some(ps) if !ps.is_empty() => ps
                .parse::<u16>()
                .map_err(|_| format!("bad port in {}", u))?,
            _ => 554,
        };
        return Ok((host.to_string(), port));
    }
    match hp.rsplit_once(':') {
        Some((h, ps)) if !ps.is_empty() => {
            let port = ps
                .parse::<u16>()
                .map_err(|_| format!("bad port in {}", u))?;
            Ok((h.to_string(), port))
        }
        Some((h, _)) => Ok((h.to_string(), 554)),
        None => Ok((hp.to_string(), 554)),
    }
}
