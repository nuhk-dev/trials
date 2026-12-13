use base64::Engine as _;

#[derive(Debug, Clone, PartialEq)]
pub struct MediaSel {
    /// payload type of the H264/90000 encoding
    pub pt: u8,
    /// a=control of that media, if present
    pub control: Option<String>,
    /// sprop-parameter-sets from a=fmtp, decoded: (sps, pps)
    pub sprop_sps: Option<Vec<u8>>,
    pub sprop_pps: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SdpInfo {
    pub media: MediaSel,
    /// session-level a=control, if present (the aggregate control)
    pub aggregate_control: Option<String>,
}

fn attr<'a>(attrs: &'a [sdp::description::common::Attribute], key: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|a| a.key == key)
        .and_then(|a| a.value.as_deref())
}

fn b64(s: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .ok()
}

/// Parse an SDP document; find the first video media with an
/// `a=rtpmap:<pt> H264/90000` line.
pub fn parse(text: &str) -> Result<SdpInfo, String> {
    let mut reader = std::io::BufReader::new(text.as_bytes());
    let sdp = sdp::SessionDescription::unmarshal(&mut reader).map_err(|e| e.to_string())?;
    let mut media = Vec::new();
    for md in &sdp.media_descriptions {
        if !md.media_name.media.eq_ignore_ascii_case("video") {
            continue;
        }
        let mut sel_pt: Option<u8> = None;
        for a in &md.attributes {
            if a.key != "rtpmap" {
                continue;
            }
            let v: &str = match a.value.as_deref() {
                Some(v) => v,
                None => continue,
            };
            // "<pt> H264/90000[/params]"
            let mut it = v.split_whitespace();
            let pt: u8 = match it.next().and_then(|p| p.parse::<u8>().ok()) {
                Some(p) => p,
                None => continue,
            };
            let encoding = match it.next() {
                Some(e) => e,
                None => continue,
            };
            let mut enc = encoding.split('/');
            let name = enc.next().unwrap_or("");
            let clock = enc.next().unwrap_or("");
            if name.eq_ignore_ascii_case("H264") && clock == "90000" {
                sel_pt = Some(pt);
                break;
            }
        }
        let pt = match sel_pt {
            Some(p) => p,
            None => continue,
        };
        let mut sel = MediaSel {
            pt,
            control: attr(&md.attributes, "control").map(|s| s.to_string()),
            sprop_sps: None,
            sprop_pps: None,
        };
        if let Some(fmtp) = attr(&md.attributes, "fmtp") {
            // "<pt> key=value;key=value"
            let after = fmtp.split_whitespace().skip(1).collect::<Vec<_>>().join(" ");
            for pair in after.split(';') {
                if let Some((k, v)) = pair.split_once('=') {
                    if k.trim() == "sprop-parameter-sets" {
                        let mut parts = v.split(',');
                        if let Some(s) = parts.next().and_then(b64) {
                            sel.sprop_sps = Some(s);
                        }
                        for p in parts {
                            if let Some(pp) = b64(p) {
                                sel.sprop_pps = Some(pp); // last PPS wins
                            }
                        }
                    }
                }
            }
        }
        media.push(sel);
    }
    let m = media.into_iter().next().ok_or("no H264/90000 video media")?;
    Ok(SdpInfo {
        media: m,
        aggregate_control: attr(&sdp.attributes, "control").map(|s| s.to_string()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SDP: &str = "v=0\r\n\
o=- 0 0 IN IP4 127.0.0.1\r\n\
s=Test\r\n\
c=IN IP4 0.0.0.0\r\n\
t=0 0\r\n\
a=control:root\r\n\
m=audio 0 RTP/AVP 0\r\n\
a=control:audio\r\n\
m=video 0 RTP/AVP 98 97\r\n\
a=rtpmap:98 MP4V-ES/90000\r\n\
a=rtpmap:97 H264/90000\r\n\
a=fmtp:97 packetization-mode=1;sprop-parameter-sets=Z00AIA3NiI+MgAAAMAQDBoNDQAA=,aO48gA==\r\n\
a=control:trackID=1\r\n";

    #[test]
    fn picks_first_h264_video() {
        let s = parse(SDP).unwrap();
        assert_eq!(s.media.pt, 97);
        assert_eq!(s.media.control.as_deref(), Some("trackID=1"));
        assert_eq!(s.aggregate_control.as_deref(), Some("root"));
        assert!(s.media.sprop_sps.is_some());
        let sps = s.media.sprop_sps.clone().unwrap();
        assert_eq!(sps[0], 0x67); // NAL header for SPS
        let pps = s.media.sprop_pps.clone().unwrap();
        assert_eq!(pps[0], 0x68);
    }

    #[test]
    fn no_h264_fails() {
        let sdp = "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=x\r\nt=0 0\r\n\
m=audio 0 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n";
        assert!(parse(sdp).is_err());
    }
}
