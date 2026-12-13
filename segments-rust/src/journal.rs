//! Journal: an append-only, CRC-protected per-camera log of everything that
//! belongs to the segment currently being written. Records are
//! `type(1) | len(4 BE) | payload | crc32(4 BE)` with the CRC over type+len+payload.
//! A torn/corrupt tail (power cut) is detected by CRC and discarded; the valid
//! prefix is a complete log.

pub const REC_H: u8 = b'H';
pub const REC_C: u8 = b'C';
pub const REC_F: u8 = b'F';

pub fn record_size(payload_len: usize) -> usize {
    5 + payload_len + 4
}

pub fn crc_of(typ: u8, payload: &[u8]) -> u32 {
    let mut h = [0u8; 5];
    h[0] = typ;
    h[1..5].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    let mut c = crc32fast::Hasher::new();
    c.update(&h);
    c.update(payload);
    c.finalize()
}

pub fn put_record(out: &mut Vec<u8>, typ: u8, payload: &[u8]) {
    out.push(typ);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out.extend_from_slice(&crc_of(typ, payload).to_be_bytes());
}

pub struct Parsed {
    pub typ: u8,
    pub payload: Vec<u8>,
    /// Offset of the payload within the parsed buffer.
    pub payload_off: u64,
}

/// Parse records sequentially; stop at the first unusable record.
pub fn parse(data: &[u8]) -> Vec<Parsed> {
    let mut v = Vec::new();
    let mut i = 0usize;
    while i + 5 <= data.len() {
        let typ = data[i];
        if typ != REC_H && typ != REC_C && typ != REC_F {
            break;
        }
        let len = u32::from_be_bytes([data[i + 1], data[i + 2], data[i + 3], data[i + 4]]) as usize;
        if len == 0 || len > 8 * 1024 * 1024 {
            break;
        }
        if i + 5 + len + 4 > data.len() {
            break;
        }
        let payload = &data[i + 5..i + 5 + len];
        let want = u32::from_be_bytes([
            data[i + 5 + len],
            data[i + 6 + len],
            data[i + 7 + len],
            data[i + 8 + len],
        ]);
        if crc_of(typ, payload) != want {
            break;
        }
        v.push(Parsed {
            typ,
            payload: payload.to_vec(),
            payload_off: (i + 5) as u64,
        });
        i += 5 + len + 4;
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let mut buf = Vec::new();
        put_record(&mut buf, REC_H, &[7u8; 16]);
        put_record(&mut buf, REC_F, b"hello-frame");
        let recs = parse(&buf);
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].typ, REC_H);
        assert_eq!(recs[0].payload.len(), 16);
        assert_eq!(recs[0].payload_off, 5);
        assert_eq!(recs[1].typ, REC_F);
        assert_eq!(recs[1].payload, b"hello-frame");
        assert_eq!(recs[1].payload_off, (5 + 16 + 4 + 5) as u64);
    }

    #[test]
    fn torn_tail_stops_at_boundary() {
        let mut buf = Vec::new();
        put_record(&mut buf, REC_F, b"aaaa");
        put_record(&mut buf, REC_F, b"bbbb");
        let good = buf.len();
        buf.extend_from_slice(b"\xff\xff\xff\xff"); // torn partial record
        let recs = parse(&buf);
        assert_eq!(recs.len(), 2); // complete records kept, torn tail dropped
        assert_eq!(recs[1].payload, b"bbbb");
        assert_eq!(good, recs[1].payload_off as usize + 4 + 4);
    }

    #[test]
    fn bad_crc_stops() {
        let mut buf = Vec::new();
        put_record(&mut buf, REC_F, b"ok");
        put_record(&mut buf, REC_F, b"bad");
        let n = buf.len();
        buf[n - 1] ^= 0xff; // corrupt last crc
        let recs = parse(&buf);
        assert_eq!(recs.len(), 1);
    }
}
