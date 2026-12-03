//! Just enough SDP to find the H.264 video media.

pub struct Sdp {
    pub session_control: Option<String>,
    pub media_control: Option<String>,
    pub pt: u8,
    pub sprops: Vec<Vec<u8>>,
}

pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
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
            out.push((acc >> bits) as u8);
            acc &= (1u32 << bits) - 1;
        }
    }
    Some(out)
}

fn attr_value<'a>(a: &'a str, name: &str) -> Option<&'a str> {
    let (k, v) = match a.find(':') {
        Some(i) => (&a[..i], &a[i + 1..]),
        None => (a, ""),
    };
    if k.trim().eq_ignore_ascii_case(name) {
        Some(v.trim())
    } else {
        None
    }
}

fn find_attr(attrs: &[String], name: &str) -> Option<String> {
    attrs
        .iter()
        .find_map(|a| attr_value(a, name))
        .map(|s| s.to_string())
}

pub fn parse(text: &str) -> Option<Sdp> {
    let mut session_attrs: Vec<String> = Vec::new();
    let mut medias: Vec<(String, Vec<String>)> = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix("m=") {
            let kind = rest.split_whitespace().next().unwrap_or("").to_string();
            medias.push((kind, Vec::new()));
        } else if let Some(rest) = line.strip_prefix("a=") {
            match medias.last_mut() {
                Some(m) => m.1.push(rest.to_string()),
                None => session_attrs.push(rest.to_string()),
            }
        }
    }
    let session_control = find_attr(&session_attrs, "control");

    for (kind, attrs) in &medias {
        if !kind.eq_ignore_ascii_case("video") {
            continue;
        }
        let mut pt: Option<u8> = None;
        for a in attrs {
            if let Some(v) = attr_value(a, "rtpmap") {
                let mut it = v.splitn(2, char::is_whitespace);
                let p = it.next().unwrap_or("").trim();
                let enc = it.next().unwrap_or("").trim();
                if enc.eq_ignore_ascii_case("H264/90000") {
                    if let Ok(n) = p.parse::<u8>() {
                        pt = Some(n);
                        break;
                    }
                }
            }
        }
        let pt = match pt {
            Some(p) => p,
            None => continue,
        };
        let media_control = find_attr(attrs, "control");
        let mut sprops = Vec::new();
        for a in attrs {
            if let Some(v) = attr_value(a, "fmtp") {
                let mut it = v.splitn(2, char::is_whitespace);
                let p = it.next().unwrap_or("").trim();
                if p.parse::<u8>().ok() != Some(pt) {
                    continue;
                }
                let params = it.next().unwrap_or("");
                for kv in params.split(';') {
                    let kv = kv.trim();
                    if let Some(eq) = kv.find('=') {
                        if kv[..eq].trim().eq_ignore_ascii_case("sprop-parameter-sets") {
                            for b in kv[eq + 1..].split(',') {
                                if let Some(d) = b64_decode(b.trim()) {
                                    if !d.is_empty() {
                                        sprops.push(d);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        return Some(Sdp {
            session_control,
            media_control,
            pt,
            sprops,
        });
    }
    None
}
