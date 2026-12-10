//! SDP (RFC 4566 as used by RTSP) media selection and control-URL resolution.

use base64::prelude::*;

#[derive(Debug, Clone)]
pub struct MediaSel {
    pub pt: u8,
    pub control: Option<String>,
    pub sprop_sps: Option<Vec<u8>>,
    pub sprop_pps: Option<Vec<u8>>,
}

#[derive(Default)]
struct CurMedia {
    pts: Vec<u8>,
    h264_pt: Option<u8>,
    control: Option<String>,
    sprop_sps: Option<Vec<u8>>,
    sprop_pps: Option<Vec<u8>>,
}

/// Returns (session-level a=control, first video media carrying H264/90000).
pub fn parse_sdp(sdp: &[u8]) -> (Option<String>, Option<MediaSel>) {
    let text = String::from_utf8_lossy(sdp);
    let mut session_ctrl: Option<String> = None;
    let mut media: Option<MediaSel> = None;
    let mut cur: Option<CurMedia> = None;
    let mut in_media = false;

    for raw in text.lines() {
        let line = raw.trim_end_matches('\r');
        if let Some(rest) = line.strip_prefix("m=") {
            if let Some(sel) = cur.take().and_then(finish) {
                media = Some(sel);
                break;
            }
            in_media = true;
            let parts: Vec<&str> = rest.split_whitespace().collect();
            let is_video = parts.first().copied() == Some("video");
            if is_video {
                let pts = parts
                    .get(3..)
                    .map(|p| p.iter().filter_map(|s| s.parse::<u8>().ok()).collect())
                    .unwrap_or_default();
                cur = Some(CurMedia {
                    pts,
                    ..Default::default()
                });
            }
        } else if let Some(a) = line.strip_prefix("a=") {
            let a = a.trim();
            if let Some(rest) = a.strip_prefix("control:") {
                let v = rest.trim().to_string();
                if !v.is_empty() {
                    if in_media {
                        if let Some(cm) = cur.as_mut() {
                            cm.control = Some(v);
                        }
                    } else {
                        session_ctrl = Some(v);
                    }
                }
            } else if let Some(cm) = cur.as_mut() {
                if let Some(rest) = a.strip_prefix("rtpmap:") {
                    if let Some((pt_s, enc)) = rest.split_once(' ') {
                        let enc = enc.trim();
                        let ok = {
                            let mut it = enc.split('/');
                            matches!(it.next(), Some(n) if n.eq_ignore_ascii_case("H264"))
                                && it.next() == Some("90000")
                        };
                        if ok {
                            if let Ok(pt) = pt_s.trim().parse::<u8>() {
                                if cm.h264_pt.is_none() && cm.pts.contains(&pt) {
                                    cm.h264_pt = Some(pt);
                                }
                            }
                        }
                    }
                } else if let Some(rest) = a.strip_prefix("fmtp:") {
                    if let Some((pt_s, params)) = rest.split_once(' ') {
                        if let Ok(pt) = pt_s.trim().parse::<u8>() {
                            if Some(pt) == cm.h264_pt {
                                parse_sprop(params, cm);
                            }
                        }
                    }
                }
            }
        }
    }
    if media.is_none() {
        if let Some(sel) = cur.take().and_then(finish) {
            media = Some(sel);
        }
    }
    (session_ctrl, media)
}

fn finish(cm: CurMedia) -> Option<MediaSel> {
    let pt = cm.h264_pt?;
    Some(MediaSel {
        pt,
        control: cm.control,
        sprop_sps: cm.sprop_sps,
        sprop_pps: cm.sprop_pps,
    })
}

fn parse_sprop(params: &str, cm: &mut CurMedia) {
    for tok in params.split(';') {
        let tok = tok.trim();
        if let Some(v) = tok.strip_prefix("sprop-parameter-sets=") {
            let mut it = v.split(',');
            if let Some(sps) = it.next() {
                if !sps.trim().is_empty() {
                    cm.sprop_sps = BASE64_STANDARD.decode(sps.trim()).ok();
                }
            }
            if let Some(pps) = it.next() {
                if !pps.trim().is_empty() {
                    cm.sprop_pps = BASE64_STANDARD.decode(pps.trim()).ok();
                }
            }
        }
    }
}

/// Resolve an SDP control value against a base URL:
/// `None` or `*` mean the base; otherwise RFC 3986 resolution.
pub fn resolve_url(base: &str, control: Option<&str>) -> String {
    match control {
        None | Some("*") => base.to_string(),
        Some(c) => {
            if let Ok(b) = url::Url::parse(base) {
                if let Ok(u) = b.join(c) {
                    return u.as_str().to_string();
                }
            }
            c.to_string()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SDP: &str = "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=Cam\r\nt=0 0\r\na=control:*\r\n\
        m=audio 0 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=control:audio\r\n\
        m=video 0 RTP/AVP 96 97\r\na=rtpmap:96 H264/90000\r\n\
        a=fmtp:96 packetization-mode=1;sprop-parameter-sets=AQIDAAJZKgLbNg==,aQ7EKg==\r\n\
        a=control:trackID=1\r\n";

    #[test]
    fn selects_first_h264_video_media() {
        let (sess, media) = parse_sdp(SDP.as_bytes());
        assert_eq!(sess.as_deref(), Some("*"));
        let m = media.unwrap();
        assert_eq!(m.pt, 96);
        assert_eq!(m.control.as_deref(), Some("trackID=1"));
        assert_eq!(m.sprop_sps.as_deref().unwrap(), &[0x01, 0x02, 0x03, 0x00, 0x02, 0x59, 0x2a, 0x02, 0xdb, 0x36]);
        assert_eq!(m.sprop_pps.as_deref().unwrap(), &[0x69, 0x0e, 0xc4, 0x2a]);
    }

    #[test]
    fn skips_media_without_h264() {
        let sdp = "v=0\nt=0 0\nm=video 0 RTP/AVP 96\na=rtpmap:96 MP4V-ES/90000\n\
                   m=video 0 RTP/AVP 98\na=rtpmap:98 H264/90000\na=control:v\n";
        let (_, m) = parse_sdp(sdp.as_bytes());
        assert_eq!(m.unwrap().pt, 98);
    }

    #[test]
    fn resolution_rules() {
        let base = "rtsp://10.0.0.1:554/live/stream1";
        assert_eq!(resolve_url(base, None), base);
        assert_eq!(resolve_url(base, Some("*")), base);
        assert_eq!(
            resolve_url(base, Some("trackID=1")),
            "rtsp://10.0.0.1:554/live/trackID=1"
        );
        assert_eq!(
            resolve_url("rtsp://10.0.0.1:554/live/", Some("trackID=1")),
            "rtsp://10.0.0.1:554/live/trackID=1"
        );
        assert_eq!(
            resolve_url(base, Some("rtsp://other:8554/a")),
            "rtsp://other:8554/a"
        );
        // session control wins per caller; "*" resolves to base too
        assert_eq!(resolve_url("rtsp://h/", Some("*")), "rtsp://h/");
    }

    #[test]
    fn no_media() {
        let sdp = "v=0\nt=0 0\nm=audio 0 RTP/AVP 0\n";
        let (_, m) = parse_sdp(sdp.as_bytes());
        assert!(m.is_none());
    }
}
