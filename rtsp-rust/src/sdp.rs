use crate::auth::b64decode;

pub struct VideoMedia {
    pub pt: u8,
    pub control: Option<String>,
    pub sprop: Vec<Vec<u8>>,
}

pub struct Sdp {
    pub session_control: Option<String>,
    pub video: Option<VideoMedia>,
}

struct Media {
    kind: String,
    rtpmaps: Vec<(u8, String)>,
    fmtps: Vec<(u8, String)>,
    control: Option<String>,
}

fn pt_and_rest(v: &str) -> Option<(u8, String)> {
    let v = v.trim();
    let (pt, rest) = match v.find(|c: char| c.is_ascii_whitespace()) {
        Some(i) => (&v[..i], v[i..].trim()),
        None => (v, ""),
    };
    let pt = pt.parse::<u8>().ok()?;
    Some((pt, rest.to_string()))
}

fn is_h264_90k(enc: &str) -> bool {
    let mut parts = enc.trim().split('/');
    let name = parts.next().unwrap_or("");
    let rate = parts.next().unwrap_or("");
    name.trim().eq_ignore_ascii_case("H264") && rate.trim() == "90000"
}

fn parse_sprop(fmtp: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for param in fmtp.split(';') {
        if let Some((k, v)) = param.split_once('=') {
            if k.trim().eq_ignore_ascii_case("sprop-parameter-sets") {
                for ps in v.trim().split(',') {
                    if let Some(d) = b64decode(ps.trim()) {
                        if !d.is_empty() {
                            out.push(d);
                        }
                    }
                }
            }
        }
    }
    out
}

pub fn parse(text: &str) -> Sdp {
    let mut session_control: Option<String> = None;
    let mut medias: Vec<Media> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("m=") {
            let kind = rest.split_whitespace().next().unwrap_or("").to_string();
            medias.push(Media {
                kind,
                rtpmaps: Vec::new(),
                fmtps: Vec::new(),
                control: None,
            });
            continue;
        }
        if let Some(a) = line.strip_prefix("a=") {
            let (name, val) = match a.find(':') {
                Some(i) => (&a[..i], &a[i + 1..]),
                None => (a, ""),
            };
            let name = name.trim().to_ascii_lowercase();
            match medias.last_mut() {
                None => {
                    if name == "control" {
                        session_control = Some(val.trim().to_string());
                    }
                }
                Some(m) => match name.as_str() {
                    "control" => m.control = Some(val.trim().to_string()),
                    "rtpmap" => {
                        if let Some(x) = pt_and_rest(val) {
                            m.rtpmaps.push(x);
                        }
                    }
                    "fmtp" => {
                        if let Some(x) = pt_and_rest(val) {
                            m.fmtps.push(x);
                        }
                    }
                    _ => {}
                },
            }
        }
    }
    let mut video = None;
    'outer: for m in &medias {
        if !m.kind.eq_ignore_ascii_case("video") {
            continue;
        }
        for (pt, enc) in &m.rtpmaps {
            if is_h264_90k(enc) {
                let mut sprop = Vec::new();
                for (fpt, f) in &m.fmtps {
                    if fpt == pt {
                        sprop.extend(parse_sprop(f));
                    }
                }
                video = Some(VideoMedia {
                    pt: *pt,
                    control: m.control.clone(),
                    sprop,
                });
                break 'outer;
            }
        }
    }
    Sdp {
        session_control,
        video,
    }
}
