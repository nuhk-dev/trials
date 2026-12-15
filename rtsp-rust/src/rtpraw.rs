/// Raw RTP v2 packet parsing (RFC 3550): CSRC list, header extension
/// and padding are all handled; padding is stripped from the payload.
#[derive(Debug, Clone, PartialEq)]
pub struct Rtp<'a> {
    pub version: u8,
    pub marker: bool,
    pub pt: u8,
    pub seq: u16,
    pub ts: u32,
    pub ssrc: u32,
    pub payload: &'a [u8],
}

fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}
fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}
fn be64(b: &[u8]) -> u64 {
    u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

pub fn rtp_parse(data: &[u8]) -> Option<Rtp<'_>> {
    if data.len() < 12 {
        return None;
    }
    let version = data[0] >> 6;
    let padding = (data[0] >> 5) & 1 == 1;
    let extension = (data[0] >> 4) & 1 == 1;
    let cc = (data[0] & 0x0F) as usize;
    let marker = (data[1] >> 7) & 1 == 1;
    let pt = data[1] & 0x7F;
    let seq = be16(&data[2..4]);
    let ts = be32(&data[4..8]);
    let ssrc = be32(&data[8..12]);
    let mut off = 12 + 4 * cc;
    if off > data.len() {
        return None;
    }
    if extension {
        if off + 4 > data.len() {
            return None;
        }
        let words = be16(&data[off + 2..off + 4]) as usize;
        off += 4 + 4 * words;
        if off > data.len() {
            return None;
        }
    }
    let mut end = data.len();
    if padding {
        let n = data[data.len() - 1] as usize;
        if n == 0 || n > end - off {
            return None;
        }
        end -= n;
    }
    Some(Rtp {
        version,
        marker,
        pt,
        seq,
        ts,
        ssrc,
        payload: &data[off..end],
    })
}

/// An RTCP sender report: NTP timestamp (raw 32.32 fixed point) and
/// the RTP timestamp it refers to.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Sr {
    pub ntp: u64,
    pub rtp_ts: u32,
}

/// NTP 32.32 timestamp -> Unix milliseconds, rounded down.
pub fn ntp_to_unix_ms(ntp: u64) -> i64 {
    let sec = (ntp >> 32) as i64;
    let frac = (ntp & 0xFFFF_FFFF) as i64;
    (sec - 2_208_988_800) * 1000 + (frac * 1000 >> 32)
}

/// Split a (possibly compound) RTCP datagram and return the first
/// sender report, if any. `Err(())` means the data is not valid RTCP.
pub fn first_sr(data: &[u8]) -> Result<Option<Sr>, ()> {
    let mut i = 0usize;
    while i + 4 <= data.len() {
        if data[i] >> 6 != 2 {
            return Err(());
        }
        let pt = data[i + 1];
        let l = (be16(&data[i + 2..i + 4]) as usize + 1) * 4;
        if l < 4 || i + l > data.len() {
            return Err(());
        }
        if pt == 200 {
            if l < 28 {
                return Err(());
            }
            return Ok(Some(Sr {
                ntp: be64(&data[i + 8..i + 16]),
                rtp_ts: be32(&data[i + 16..i + 20]),
            }));
        }
        i += l;
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkt(v: u8, flags: u8, pt: u8, seq: u16, ts: u32, ssrc: u32, body: &[u8]) -> Vec<u8> {
        let mut b = vec![v << 6 | flags, pt, (seq >> 8) as u8, seq as u8];
        b.extend_from_slice(&ts.to_be_bytes());
        b.extend_from_slice(&ssrc.to_be_bytes());
        b.extend_from_slice(body);
        b
    }

    #[test]
    fn plain() {
        let p = pkt(2, 0, 96, 7, 1000, 42, b"abc");
        let r = rtp_parse(&p).unwrap();
        assert_eq!(r.version, 2);
        assert!(!r.marker);
        assert_eq!(r.pt, 96);
        assert_eq!(r.seq, 7);
        assert_eq!(r.ts, 1000);
        assert_eq!(r.ssrc, 42);
        assert_eq!(r.payload, b"abc");
    }

    #[test]
    fn marker_and_pt7f() {
        // the marker bit lives in the PT byte (bit 7)
        let p = pkt(2, 0, 0x7F | 0x80, 65535, 1, 2, b"x");
        let r = rtp_parse(&p).unwrap();
        assert!(r.marker);
        assert_eq!(r.pt, 0x7F);
        assert_eq!(r.seq, 65535);
    }

    #[test]
    fn csrc_and_extension_and_padding() {
        let mut b = Vec::new();
        b.push(0b10_1_1_0001); // v2, X, ... CC=1
        b.push(0x60); // pt 96
        b.extend_from_slice(&3u16.to_be_bytes());
        b.extend_from_slice(&9u32.to_be_bytes());
        b.extend_from_slice(&1u32.to_be_bytes());
        b.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]); // CSRC
        b.extend_from_slice(&[0xBE, 0xDE, 0x00, 0x02]); // ext profile, 2 words
        b.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]); // ext data
        b.extend_from_slice(b"PAY");
        b.extend_from_slice(&[0, 0, 3]); // padding: 3 bytes incl length
        let r = rtp_parse(&b).unwrap();
        assert_eq!(r.payload, b"PAY");
        assert_eq!(r.seq, 3);
        assert_eq!(r.ts, 9);
    }

    #[test]
    fn bad_padding() {
        // padding length byte claims more pad than the payload has -> invalid
        let mut b = Vec::new();
        b.push(0b10100000); // v2 + padding
        b.push(96);
        b.extend_from_slice(&1u16.to_be_bytes());
        b.extend_from_slice(&1u32.to_be_bytes());
        b.extend_from_slice(&1u32.to_be_bytes());
        b.extend_from_slice(b"a\x05");
        assert!(rtp_parse(&b).is_none());
        // a packet without padding leaves the last byte in the payload
        let p = pkt(2, 0, 96, 1, 1, 1, b"a\x05");
        assert_eq!(rtp_parse(&p).unwrap().payload, b"a\x05");
    }

    #[test]
    fn compound_rtcp_first_sr() {
        // RR (pt 201) then SR (pt 200) then SDES (pt 202)
        let mut d = Vec::new();
        d.extend_from_slice(&[0x81, 201, 0, 4, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0]);
        let mut sr = vec![0x80u8, 200, 0, 6];
        sr.extend_from_slice(&777u32.to_be_bytes()); // ssrc
        sr.extend_from_slice(&0x83AA_u64.to_be_bytes()); // ntp
        sr.extend_from_slice(&5000u32.to_be_bytes()); // rtp ts
        sr.extend_from_slice(&0u32.to_be_bytes());
        sr.extend_from_slice(&0u32.to_be_bytes());
        d.extend_from_slice(&sr);
        let s = first_sr(&d).unwrap().unwrap();
        assert_eq!(s.ntp, 0x83AA);
        assert_eq!(s.rtp_ts, 5000);
    }

    #[test]
    fn rtcp_bad_version() {
        assert_eq!(first_sr(&[0x00, 200, 0, 6]).is_err(), true);
    }

    #[test]
    fn no_sr_returns_none() {
        let mut d = Vec::new();
        d.extend_from_slice(&[0x81, 201, 0, 4, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert!(first_sr(&d).unwrap().is_none());
    }

    #[test]
    fn ntp_convert() {
        // 2023-11-14T22:13:20Z = unix 1700000000
        let sec: u64 = 1700000000 + 2_208_988_800;
        let ntp = (sec << 32) | (1u64 << 31); // .5 fraction
        assert_eq!(ntp_to_unix_ms(ntp), 1700000000500);
        assert_eq!(ntp_to_unix_ms(sec << 32), 1700000000000);
    }
}
