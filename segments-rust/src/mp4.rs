//! Fragmented MP4 box writing and the fragment layout used by every segment.
//!
//! Every fragment holds exactly one sample, so its header is a fixed 108 bytes:
//! moof(100) = mfhd(16) + traf(76: tfhd 16, tfdt 20, trun 32), then mdat header (8).

pub const FRAG_HDR: u64 = 108;
/// Offset of the trun sample_duration field from the start of the moof.
pub const DUR_OFFSET: u64 = 88;
pub const FLAGS_SYNC: u32 = 0x0200_0000;
pub const FLAGS_NON_SYNC: u32 = 0x0101_0000;
/// data-offset-present | sample-duration | sample-size | sample-flags
pub const TRUN_FLAGS: u32 = 0x0000_0701;
/// default-base-is-moof
pub const TFHD_FLAGS: u32 = 0x0002_0000;
pub const MAX_SAMPLE: usize = 4 * 1024 * 1024;

fn u16b(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_be_bytes());
}
fn u32b(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_be_bytes());
}
fn u64b(v: &mut Vec<u8>, x: u64) {
    v.extend_from_slice(&x.to_be_bytes());
}

fn bx(typ: &[u8; 4], parts: &[&[u8]]) -> Vec<u8> {
    let len: usize = 8 + parts.iter().map(|p| p.len()).sum::<usize>();
    let mut v = Vec::with_capacity(len);
    u32b(&mut v, len as u32);
    v.extend_from_slice(typ);
    for p in parts {
        v.extend_from_slice(p);
    }
    v
}

fn fullbox(typ: &[u8; 4], version: u8, flags: u32, parts: &[&[u8]]) -> Vec<u8> {
    let vf = (((version as u32) << 24) | (flags & 0x00FF_FFFF)).to_be_bytes();
    let mut all: Vec<&[u8]> = Vec::with_capacity(parts.len() + 1);
    all.push(&vf[..]);
    all.extend_from_slice(parts);
    bx(typ, &all)
}

const MATRIX: [u32; 9] = [0x0001_0000, 0, 0, 0, 0x0001_0000, 0, 0, 0, 0x4000_0000];

/// ftyp + moov for one H.264 video track (track 1, timescale 90000).
pub fn init_segment(width: u16, height: u16, sps: &[u8], pps: &[u8]) -> Vec<u8> {
    let mut f = Vec::new();
    f.extend_from_slice(b"isom");
    u32b(&mut f, 0x200);
    f.extend_from_slice(b"isomiso2iso6avc1mp41");
    let ftyp = bx(b"ftyp", &[&f[..]]);

    // mvhd
    let mut b = Vec::new();
    u32b(&mut b, 0); // creation
    u32b(&mut b, 0); // modification
    u32b(&mut b, 90000); // timescale
    u32b(&mut b, 0); // duration
    u32b(&mut b, 0x0001_0000); // rate
    u16b(&mut b, 0x0100); // volume
    u16b(&mut b, 0); // reserved
    u32b(&mut b, 0);
    u32b(&mut b, 0);
    for m in MATRIX {
        u32b(&mut b, m);
    }
    for _ in 0..6 {
        u32b(&mut b, 0);
    }
    u32b(&mut b, 2); // next track id
    let mvhd = fullbox(b"mvhd", 0, 0, &[&b[..]]);

    // tkhd
    let mut b = Vec::new();
    u32b(&mut b, 0); // creation
    u32b(&mut b, 0); // modification
    u32b(&mut b, 1); // track id
    u32b(&mut b, 0); // reserved
    u32b(&mut b, 0); // duration
    u32b(&mut b, 0);
    u32b(&mut b, 0);
    u16b(&mut b, 0); // layer
    u16b(&mut b, 0); // alternate group
    u16b(&mut b, 0); // volume
    u16b(&mut b, 0); // reserved
    for m in MATRIX {
        u32b(&mut b, m);
    }
    u32b(&mut b, (width as u32) << 16);
    u32b(&mut b, (height as u32) << 16);
    let tkhd = fullbox(b"tkhd", 0, 3, &[&b[..]]);

    // mdhd
    let mut b = Vec::new();
    u32b(&mut b, 0);
    u32b(&mut b, 0);
    u32b(&mut b, 90000);
    u32b(&mut b, 0);
    u16b(&mut b, 0x55C4); // 'und'
    u16b(&mut b, 0);
    let mdhd = fullbox(b"mdhd", 0, 0, &[&b[..]]);

    // hdlr
    let mut b = Vec::new();
    u32b(&mut b, 0);
    b.extend_from_slice(b"vide");
    u32b(&mut b, 0);
    u32b(&mut b, 0);
    u32b(&mut b, 0);
    b.extend_from_slice(b"VideoHandler\0");
    let hdlr = fullbox(b"hdlr", 0, 0, &[&b[..]]);

    let zero4 = [0u8; 4];
    let zero8 = [0u8; 8];
    let vmhd = fullbox(b"vmhd", 0, 1, &[&zero8[..]]);
    let url = fullbox(b"url ", 0, 1, &[]);
    let mut b = Vec::new();
    u32b(&mut b, 1);
    let dref = fullbox(b"dref", 0, 0, &[&b[..], &url[..]]);
    let dinf = bx(b"dinf", &[&dref[..]]);

    // avcC
    let mut c = Vec::new();
    c.push(1);
    c.push(sps.get(1).copied().unwrap_or(0));
    c.push(sps.get(2).copied().unwrap_or(0));
    c.push(sps.get(3).copied().unwrap_or(0));
    c.push(0xFF); // 4-byte NAL lengths
    c.push(0xE1); // one SPS
    u16b(&mut c, sps.len() as u16);
    c.extend_from_slice(sps);
    c.push(1); // one PPS
    u16b(&mut c, pps.len() as u16);
    c.extend_from_slice(pps);
    let avcc = bx(b"avcC", &[&c[..]]);

    // avc1 sample entry
    let mut b = Vec::new();
    b.extend_from_slice(&[0u8; 6]);
    u16b(&mut b, 1); // data reference index
    u16b(&mut b, 0);
    u16b(&mut b, 0);
    b.extend_from_slice(&[0u8; 12]);
    u16b(&mut b, width);
    u16b(&mut b, height);
    u32b(&mut b, 0x0048_0000);
    u32b(&mut b, 0x0048_0000);
    u32b(&mut b, 0);
    u16b(&mut b, 1); // frame count
    b.extend_from_slice(&[0u8; 32]); // compressor name
    u16b(&mut b, 0x0018);
    u16b(&mut b, 0xFFFF);
    let avc1 = bx(b"avc1", &[&b[..], &avcc[..]]);

    let mut b = Vec::new();
    u32b(&mut b, 1);
    let stsd = fullbox(b"stsd", 0, 0, &[&b[..], &avc1[..]]);
    let stts = fullbox(b"stts", 0, 0, &[&zero4[..]]);
    let stsc = fullbox(b"stsc", 0, 0, &[&zero4[..]]);
    let stsz = fullbox(b"stsz", 0, 0, &[&zero8[..]]);
    let stco = fullbox(b"stco", 0, 0, &[&zero4[..]]);
    let stbl = bx(b"stbl", &[&stsd[..], &stts[..], &stsc[..], &stsz[..], &stco[..]]);
    let minf = bx(b"minf", &[&vmhd[..], &dinf[..], &stbl[..]]);
    let mdia = bx(b"mdia", &[&mdhd[..], &hdlr[..], &minf[..]]);
    let trak = bx(b"trak", &[&tkhd[..], &mdia[..]]);

    let mut b = Vec::new();
    u32b(&mut b, 1); // track id
    u32b(&mut b, 1); // sample description index
    u32b(&mut b, 0);
    u32b(&mut b, 0);
    u32b(&mut b, 0);
    let trex = fullbox(b"trex", 0, 0, &[&b[..]]);
    let mvex = bx(b"mvex", &[&trex[..]]);

    let moov = bx(b"moov", &[&mvhd[..], &trak[..], &mvex[..]]);
    let mut out = ftyp;
    out.extend_from_slice(&moov);
    out
}

/// moof + mdat header for a fragment holding one sample of `size` bytes.
pub fn fragment_header(seq: u32, tfdt: u64, dur: u32, size: u32, key: bool) -> Vec<u8> {
    let mut v = Vec::with_capacity(FRAG_HDR as usize);
    u32b(&mut v, 100);
    v.extend_from_slice(b"moof");
    u32b(&mut v, 16);
    v.extend_from_slice(b"mfhd");
    u32b(&mut v, 0);
    u32b(&mut v, seq);
    u32b(&mut v, 76);
    v.extend_from_slice(b"traf");
    u32b(&mut v, 16);
    v.extend_from_slice(b"tfhd");
    u32b(&mut v, TFHD_FLAGS);
    u32b(&mut v, 1);
    u32b(&mut v, 20);
    v.extend_from_slice(b"tfdt");
    u32b(&mut v, 0x0100_0000);
    u64b(&mut v, tfdt);
    u32b(&mut v, 32);
    v.extend_from_slice(b"trun");
    u32b(&mut v, TRUN_FLAGS);
    u32b(&mut v, 1);
    u32b(&mut v, FRAG_HDR as u32); // data offset from moof start
    u32b(&mut v, dur);
    u32b(&mut v, size);
    u32b(&mut v, if key { FLAGS_SYNC } else { FLAGS_NON_SYNC });
    u32b(&mut v, 8 + size);
    v.extend_from_slice(b"mdat");
    v
}

pub struct FragInfo {
    pub tfdt: u64,
    pub dur: u32,
    pub size: u32,
    pub key: bool,
}

/// Checks a fragment header written by `fragment_header` exactly.
pub fn parse_fragment_header(h: &[u8; 108], seq: u32) -> Option<FragInfo> {
    let r32 = |o: usize| u32::from_be_bytes([h[o], h[o + 1], h[o + 2], h[o + 3]]);
    let is = |o: usize, s: &[u8; 4]| h[o] == s[0] && h[o + 1] == s[1] && h[o + 2] == s[2] && h[o + 3] == s[3];
    if r32(0) != 100 || !is(4, b"moof") {
        return None;
    }
    if r32(8) != 16 || !is(12, b"mfhd") || r32(16) != 0 || r32(20) != seq {
        return None;
    }
    if r32(24) != 76 || !is(28, b"traf") {
        return None;
    }
    if r32(32) != 16 || !is(36, b"tfhd") || r32(40) != TFHD_FLAGS || r32(44) != 1 {
        return None;
    }
    if r32(48) != 20 || !is(52, b"tfdt") || r32(56) != 0x0100_0000 {
        return None;
    }
    let mut t = [0u8; 8];
    t.copy_from_slice(&h[60..68]);
    let tfdt = u64::from_be_bytes(t);
    if r32(68) != 32 || !is(72, b"trun") || r32(76) != TRUN_FLAGS || r32(80) != 1 || r32(84) != 108 {
        return None;
    }
    let dur = r32(88);
    let size = r32(92);
    let key = match r32(96) {
        FLAGS_SYNC => true,
        FLAGS_NON_SYNC => false,
        _ => return None,
    };
    if r32(100) != size.checked_add(8)? || !is(104, b"mdat") {
        return None;
    }
    if dur == 0 || size < 5 || size as usize > MAX_SAMPLE {
        return None;
    }
    Some(FragInfo { tfdt, dur, size, key })
}

/// An access unit: one or more NAL units, each with a 4-byte length, none empty.
pub fn nal_units_ok(d: &[u8]) -> bool {
    if d.is_empty() {
        return false;
    }
    let mut i = 0usize;
    while i < d.len() {
        if d.len() - i < 4 {
            return false;
        }
        let n = u32::from_be_bytes([d[i], d[i + 1], d[i + 2], d[i + 3]]) as usize;
        i += 4;
        if n == 0 || n > d.len() - i {
            return false;
        }
        i += n;
    }
    true
}
