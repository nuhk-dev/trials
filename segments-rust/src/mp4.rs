// MP4 box writers: init segment (ftyp + moov) and fragments (moof + mdat).

use crate::cam::Done;

pub const FLAGS_KEY: u32 = 0x0200_0000;
pub const FLAGS_NONKEY: u32 = 0x0101_0000;
pub const TFHD_FLAGS: u32 = 0x0002_0000; // default-base-is-moof
pub const TRUN_FLAGS: u32 = 0x0000_0701; // data-offset, duration, size, flags

fn p16(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_be_bytes());
}
fn p32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_be_bytes());
}
fn p64(v: &mut Vec<u8>, x: u64) {
    v.extend_from_slice(&x.to_be_bytes());
}

fn bx(t: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(8 + body.len());
    p32(&mut v, (8 + body.len()) as u32);
    v.extend_from_slice(t);
    v.extend_from_slice(body);
    v
}

fn fbx(t: &[u8; 4], version: u8, flags: u32, body: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(4 + body.len());
    p32(&mut b, ((version as u32) << 24) | (flags & 0x00FF_FFFF));
    b.extend_from_slice(body);
    bx(t, &b)
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    let mut v = Vec::new();
    for p in parts {
        v.extend_from_slice(p);
    }
    v
}

const MATRIX: [u32; 9] = [0x0001_0000, 0, 0, 0, 0x0001_0000, 0, 0, 0, 0x4000_0000];

pub fn init_segment(w: u16, h: u16, sps: &[u8], pps: &[u8]) -> Vec<u8> {
    // ftyp
    let mut fb = Vec::new();
    fb.extend_from_slice(b"isom");
    p32(&mut fb, 0x200);
    for b in [b"isom", b"iso6", b"iso2", b"avc1", b"mp41"] {
        fb.extend_from_slice(b);
    }
    let ftyp = bx(b"ftyp", &fb);

    // mvhd
    let mut m = Vec::new();
    p32(&mut m, 0); // creation
    p32(&mut m, 0); // modification
    p32(&mut m, 90000); // timescale
    p32(&mut m, 0); // duration
    p32(&mut m, 0x0001_0000); // rate
    p16(&mut m, 0x0100); // volume
    p16(&mut m, 0);
    p32(&mut m, 0);
    p32(&mut m, 0);
    for x in MATRIX {
        p32(&mut m, x);
    }
    for _ in 0..6 {
        p32(&mut m, 0);
    }
    p32(&mut m, 2); // next track id
    let mvhd = fbx(b"mvhd", 0, 0, &m);

    // tkhd
    let mut t = Vec::new();
    p32(&mut t, 0); // creation
    p32(&mut t, 0); // modification
    p32(&mut t, 1); // track id
    p32(&mut t, 0); // reserved
    p32(&mut t, 0); // duration
    p32(&mut t, 0);
    p32(&mut t, 0);
    p16(&mut t, 0); // layer
    p16(&mut t, 0); // alternate group
    p16(&mut t, 0); // volume
    p16(&mut t, 0);
    for x in MATRIX {
        p32(&mut t, x);
    }
    p32(&mut t, (w as u32) << 16);
    p32(&mut t, (h as u32) << 16);
    let tkhd = fbx(b"tkhd", 0, 3, &t);

    // mdhd
    let mut d = Vec::new();
    p32(&mut d, 0);
    p32(&mut d, 0);
    p32(&mut d, 90000);
    p32(&mut d, 0);
    p16(&mut d, 0x55C4); // 'und'
    p16(&mut d, 0);
    let mdhd = fbx(b"mdhd", 0, 0, &d);

    // hdlr
    let mut hd = Vec::new();
    p32(&mut hd, 0);
    hd.extend_from_slice(b"vide");
    p32(&mut hd, 0);
    p32(&mut hd, 0);
    p32(&mut hd, 0);
    hd.extend_from_slice(b"VideoHandler\0");
    let hdlr = fbx(b"hdlr", 0, 0, &hd);

    let vmhd = fbx(b"vmhd", 0, 1, &[0u8; 8]);
    let url = fbx(b"url ", 0, 1, &[]);
    let mut dr = Vec::new();
    p32(&mut dr, 1);
    dr.extend_from_slice(&url);
    let dref = fbx(b"dref", 0, 0, &dr);
    let dinf = bx(b"dinf", &dref);

    // avcC
    let mut c = Vec::new();
    c.push(1);
    c.push(sps.get(1).copied().unwrap_or(0x42));
    c.push(sps.get(2).copied().unwrap_or(0));
    c.push(sps.get(3).copied().unwrap_or(0x1e));
    c.push(0xFF); // 4-byte NAL lengths
    c.push(0xE1); // one SPS
    p16(&mut c, sps.len() as u16);
    c.extend_from_slice(sps);
    c.push(1); // one PPS
    p16(&mut c, pps.len() as u16);
    c.extend_from_slice(pps);
    let avcc = bx(b"avcC", &c);

    // avc1
    let mut a = Vec::new();
    a.extend_from_slice(&[0u8; 6]);
    p16(&mut a, 1); // data reference index
    p16(&mut a, 0);
    p16(&mut a, 0);
    p32(&mut a, 0);
    p32(&mut a, 0);
    p32(&mut a, 0);
    p16(&mut a, w);
    p16(&mut a, h);
    p32(&mut a, 0x0048_0000);
    p32(&mut a, 0x0048_0000);
    p32(&mut a, 0);
    p16(&mut a, 1); // frame count
    a.extend_from_slice(&[0u8; 32]); // compressor name
    p16(&mut a, 0x0018);
    p16(&mut a, 0xFFFF);
    a.extend_from_slice(&avcc);
    let avc1 = bx(b"avc1", &a);

    let mut sd = Vec::new();
    p32(&mut sd, 1);
    sd.extend_from_slice(&avc1);
    let stsd = fbx(b"stsd", 0, 0, &sd);
    let stts = fbx(b"stts", 0, 0, &[0u8; 4]);
    let stsc = fbx(b"stsc", 0, 0, &[0u8; 4]);
    let stsz = fbx(b"stsz", 0, 0, &[0u8; 8]);
    let stco = fbx(b"stco", 0, 0, &[0u8; 4]);
    let stbl = bx(b"stbl", &cat(&[&stsd, &stts, &stsc, &stsz, &stco]));
    let minf = bx(b"minf", &cat(&[&vmhd, &dinf, &stbl]));
    let mdia = bx(b"mdia", &cat(&[&mdhd, &hdlr, &minf]));
    let trak = bx(b"trak", &cat(&[&tkhd, &mdia]));

    let mut tr = Vec::new();
    p32(&mut tr, 1); // track id
    p32(&mut tr, 1); // sample description index
    p32(&mut tr, 0);
    p32(&mut tr, 0);
    p32(&mut tr, 0);
    let trex = fbx(b"trex", 0, 0, &tr);
    let mvex = bx(b"mvex", &trex);

    let moov = bx(b"moov", &cat(&[&mvhd, &trak, &mvex]));
    cat(&[&ftyp, &moov])
}

/// One fragment: moof (mfhd, traf(tfhd, tfdt, trun)) + mdat.
/// Layout is fixed; recover.rs parses exactly this layout.
pub fn fragment(seq: u32, tfdt: u64, samples: &[Done]) -> Vec<u8> {
    let n = samples.len() as u32;
    let moof_size = 88 + 12 * n;
    let sum: usize = samples.iter().map(|s| s.data.len()).sum();
    let mut v = Vec::with_capacity(moof_size as usize + 8 + sum);
    p32(&mut v, moof_size);
    v.extend_from_slice(b"moof");
    p32(&mut v, 16);
    v.extend_from_slice(b"mfhd");
    p32(&mut v, 0);
    p32(&mut v, seq);
    p32(&mut v, 64 + 12 * n);
    v.extend_from_slice(b"traf");
    p32(&mut v, 16);
    v.extend_from_slice(b"tfhd");
    p32(&mut v, TFHD_FLAGS);
    p32(&mut v, 1);
    p32(&mut v, 20);
    v.extend_from_slice(b"tfdt");
    p32(&mut v, 0x0100_0000);
    p64(&mut v, tfdt);
    p32(&mut v, 20 + 12 * n);
    v.extend_from_slice(b"trun");
    p32(&mut v, TRUN_FLAGS);
    p32(&mut v, n);
    p32(&mut v, moof_size + 8);
    for s in samples {
        p32(&mut v, s.dur);
        p32(&mut v, s.data.len() as u32);
        p32(&mut v, if s.key { FLAGS_KEY } else { FLAGS_NONKEY });
    }
    p32(&mut v, (8 + sum) as u32);
    v.extend_from_slice(b"mdat");
    for s in samples {
        v.extend_from_slice(&s.data);
    }
    v
}

/// An access unit: one or more NAL units, each with a 4-byte length, none empty.
pub fn valid_au(b: &[u8]) -> bool {
    if b.is_empty() {
        return false;
    }
    let mut i = 0usize;
    while i < b.len() {
        if b.len() - i < 4 {
            return false;
        }
        let l = u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]) as usize;
        i += 4;
        if l == 0 || l > b.len() - i {
            return false;
        }
        i += l;
    }
    true
}
