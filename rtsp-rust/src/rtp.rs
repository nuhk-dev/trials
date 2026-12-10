//! RTP (RFC 3550) and RTCP sender-report parsing.

#[derive(Debug, PartialEq)]
pub struct Rtp<'a> {
    pub pt: u8,
    pub seq: u16,
    pub ts: u32,
    pub ssrc: u32,
    pub marker: bool,
    pub payload: &'a [u8],
}

/// Parse an RTP packet. Returns None for malformed packets or version != 2.
pub fn parse_rtp(p: &[u8]) -> Option<Rtp<'_>> {
    if p.len() < 12 || p[0] >> 6 != 2 {
        return None;
    }
    let cc = (p[0] & 0x0F) as usize;
    let ext = (p[0] >> 4) & 1 == 1;
    let pad = (p[0] >> 5) & 1 == 1;
    let marker = p[1] >> 7 == 1;
    let pt = p[1] & 0x7F;
    let seq = u16::from_be_bytes([p[2], p[3]]);
    let ts = u32::from_be_bytes([p[4], p[5], p[6], p[7]]);
    let ssrc = u32::from_be_bytes([p[8], p[9], p[10], p[11]]);
    let mut off = 12 + 4 * cc;
    if p.len() < off {
        return None;
    }
    if ext {
        if p.len() < off + 4 {
            return None;
        }
        let words = u16::from_be_bytes([p[off + 2], p[off + 3]]) as usize;
        off += 4 + 4 * words;
        if p.len() < off {
            return None;
        }
    }
    let mut end = p.len();
    if pad {
        let pl = *p.last()? as usize;
        if pl == 0 || off + pl > p.len() {
            return None;
        }
        end -= pl;
    }
    if end < off {
        return None;
    }
    Some(Rtp {
        pt,
        seq,
        ts,
        ssrc,
        marker,
        payload: &p[off..end],
    })
}

#[derive(Debug, PartialEq)]
pub struct SenderReport {
    pub ntp: u64,
    pub rtp_ts: u32,
}

/// Walk a (possibly compound) RTCP packet, returning the first sender report (PT 200).
pub fn first_sender_report(p: &[u8]) -> Option<SenderReport> {
    let mut off = 0usize;
    while off + 8 <= p.len() {
        if p[off] >> 6 != 2 {
            return None;
        }
        let pt = p[off + 1];
        let len = (u16::from_be_bytes([p[off + 2], p[off + 3]]) as usize + 1) * 4;
        if len < 8 || off + len > p.len() {
            return None;
        }
        if pt == 200 && len >= 28 {
            let ntp = u64::from_be_bytes([
                p[off + 8],
                p[off + 9],
                p[off + 10],
                p[off + 11],
                p[off + 12],
                p[off + 13],
                p[off + 14],
                p[off + 15],
            ]);
            let rtp_ts = u32::from_be_bytes([p[off + 16], p[off + 17], p[off + 18], p[off + 19]]);
            return Some(SenderReport { ntp, rtp_ts });
        }
        off += len;
    }
    None
}

/// NTP timestamp (64-bit, seconds since 1900) to Unix milliseconds, rounded down.
pub fn ntp_to_unix_ms(ntp: u64) -> u64 {
    const NTP_UNIX_DELTA: i64 = 2_208_988_800;
    let secs = (ntp >> 32) as i64 - NTP_UNIX_DELTA;
    let frac = (ntp & 0xFFFF_FFFF) as u64;
    let ms = (frac * 1000) >> 32;
    if secs < 0 {
        return 0;
    }
    (secs as u64) * 1000 + ms
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkt(flags0: u8, pt_flags: u8, seq: u16, ts: u32, ssrc: u32, rest: &[u8]) -> Vec<u8> {
        let mut v = vec![flags0, pt_flags];
        v.extend_from_slice(&seq.to_be_bytes());
        v.extend_from_slice(&ts.to_be_bytes());
        v.extend_from_slice(&ssrc.to_be_bytes());
        v.extend_from_slice(rest);
        v
    }

    #[test]
    fn plain_header() {
        let p = pkt(0x80, 0x60, 7, 1000, 42, b"abc");
        let r = parse_rtp(&p).unwrap();
        assert_eq!(r.pt, 96);
        assert_eq!(r.seq, 7);
        assert_eq!(r.ts, 1000);
        assert_eq!(r.ssrc, 42);
        assert!(!r.marker);
        assert_eq!(r.payload, b"abc");
    }

    #[test]
    fn marker_csrc_extension_padding() {
        // v=2, X=1, CC=1, marker=1, pt=96
        let mut rest: Vec<u8> = vec![0, 0, 0, 5]; // one CSRC
        rest.extend_from_slice(&[0xBE, 0xDE, 0x00, 0x02]); // ext, 2 words
        rest.extend_from_slice(&[0u8; 8]); // ext data
        rest.extend_from_slice(b"XY"); // payload
        rest.extend_from_slice(&[0, 0, 3]); // padding, pad len 3
        let p = pkt(0b1011_0001, 0x60 | 0x80, 1, 2, 3, &rest);
        let r = parse_rtp(&p).unwrap();
        assert!(r.marker);
        assert_eq!(r.payload, b"XY");
    }

    #[test]
    fn bad_version_or_truncated() {
        assert!(parse_rtp(&[0x00; 12]).is_none());
        assert!(parse_rtp(&[0x80, 0x60]).is_none());
        let p = pkt(0x80, 0x60, 1, 2, 3, &[0x10, 0x20]);
        assert_eq!(parse_rtp(&p).unwrap().payload, &[0x10u8, 0x20][..]);
    }

    #[test]
    fn sr_in_compound() {
        // first packet: BYE (PT 201), then SR (PT 200)
        // BYE: 2-byte header + len=1 word -> 8 bytes total
        let mut v: Vec<u8> = vec![0x80, 201, 0x00, 0x01, 1, 2, 3, 4];
        let sr: Vec<u8> = vec![
            0x80, 200, 0x00, 0x06, 9, 9, 9, 9, 0x63, 0x3A, 0x2F, 0x92, 0x00, 0x00, 0x00, 0x00,
            0x01, 0x02, 0x03, 0x04, 0, 0, 0, 10, 0, 0, 0, 100,
        ];
        v.extend_from_slice(&sr);
        let s = first_sender_report(&v).unwrap();
        assert_eq!(s.ntp, 0x633A2F92_00000000);
        assert_eq!(s.rtp_ts, 0x01020304);
    }

    #[test]
    fn ntp_epoch() {
        // 2009-02-13T23:31:30Z = ntp sec 3443556690, frac 0 -> unix 1234567890000
        let ntp = 3443556690u64 << 32;
        assert_eq!(ntp_to_unix_ms(ntp), 1_234_567_890_000);
        let ntp2 = (3443556690u64 << 32) | 0x8000_0000;
        assert_eq!(ntp_to_unix_ms(ntp2), 1_234_567_890_500);
    }
}
