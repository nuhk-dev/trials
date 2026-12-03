//! Fragmented MP4 box writers. The layout written here is also what
//! `recover.rs` checks when it salvages a temporary file after a crash.

/// Sample flags: sync sample (depends on no other sample).
pub const KEY_FLAGS: u32 = 0x0200_0000;
/// Sample flags: depends on others, is_non_sync_sample set.
pub const NONKEY_FLAGS: u32 = 0x0101_0000;
/// tfhd flags: default-base-is-moof.
pub const TFHD_FLAGS: u32 = 0x0002_0000;
/// trun flags: data-offset, sample-duration, sample-size, sample-flags present.
pub const TRUN_FLAGS: u32 = 0x0000_0701;

struct W {
    b: Vec<u8>,
}

impl W {
    fn new() -> W {
        W { b: Vec::with_capacity(1024) }
    }
    fn u8(&mut self, v: u8) {
        self.b.push(v);
    }
    fn u16(&mut self, v: u16) {
        self.b.extend_from_slice(&v.to_be_bytes());
    }
    fn u32(&mut self, v: u32) {
        self.b.extend_from_slice(&v.to_be_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.b.extend_from_slice(&v.to_be_bytes());
    }
    fn bytes(&mut self, v: &[u8]) {
        self.b.extend_from_slice(v);
    }
    fn zeros(&mut self, n: usize) {
        self.b.resize(self.b.len() + n, 0);
    }
    fn open(&mut self, t: &[u8; 4]) -> usize {
        let p = self.b.len();
        self.u32(0);
        self.bytes(t);
        p
    }
    fn open_full(&mut self, t: &[u8; 4], version: u8, flags: u32) -> usize {
        let p = self.open(t);
        self.u32(((version as u32) << 24) | (flags & 0x00FF_FFFF));
        p
    }
    fn close(&mut self, p: usize) {
        let size = (self.b.len() - p) as u32;
        self.b[p..p + 4].copy_from_slice(&size.to_be_bytes());
    }
}

const MATRIX: [u32; 9] = [0x0001_0000, 0, 0, 0, 0x0001_0000, 0, 0, 0, 0x4000_0000];

fn byte_at(b: &[u8], i: usize) -> u8 {
    if i < b.len() {
        b[i]
    } else {
        0
    }
}

/// `ftyp` followed by `moov` for one H.264 video track (track 1, 90 kHz).
pub fn init_segment(width: u16, height: u16, sps: &[u8], pps: &[u8]) -> Vec<u8> {
    let mut w = W::new();

    let p = w.open(b"ftyp");
    w.bytes(b"isom");
    w.u32(0x200);
    w.bytes(b"isom");
    w.bytes(b"iso6");
    w.bytes(b"avc1");
    w.bytes(b"mp41");
    w.close(p);

    let moov = w.open(b"moov");

    let p = w.open_full(b"mvhd", 0, 0);
    w.u32(0); // creation_time
    w.u32(0); // modification_time
    w.u32(90000); // timescale
    w.u32(0); // duration
    w.u32(0x0001_0000); // rate
    w.u16(0x0100); // volume
    w.zeros(10); // reserved
    for m in MATRIX {
        w.u32(m);
    }
    w.zeros(24); // pre_defined
    w.u32(2); // next_track_ID
    w.close(p);

    let trak = w.open(b"trak");

    let p = w.open_full(b"tkhd", 0, 3);
    w.u32(0); // creation_time
    w.u32(0); // modification_time
    w.u32(1); // track_ID
    w.u32(0); // reserved
    w.u32(0); // duration
    w.zeros(8); // reserved
    w.u16(0); // layer
    w.u16(0); // alternate_group
    w.u16(0); // volume
    w.u16(0); // reserved
    for m in MATRIX {
        w.u32(m);
    }
    w.u32((width as u32) << 16);
    w.u32((height as u32) << 16);
    w.close(p);

    let mdia = w.open(b"mdia");

    let p = w.open_full(b"mdhd", 0, 0);
    w.u32(0);
    w.u32(0);
    w.u32(90000);
    w.u32(0);
    w.u16(0x55C4); // "und"
    w.u16(0);
    w.close(p);

    let p = w.open_full(b"hdlr", 0, 0);
    w.u32(0);
    w.bytes(b"vide");
    w.zeros(12);
    w.bytes(b"VideoHandler\0");
    w.close(p);

    let minf = w.open(b"minf");

    let p = w.open_full(b"vmhd", 0, 1);
    w.zeros(8);
    w.close(p);

    let dinf = w.open(b"dinf");
    let dref = w.open_full(b"dref", 0, 0);
    w.u32(1);
    let url = w.open_full(b"url ", 0, 1);
    w.close(url);
    w.close(dref);
    w.close(dinf);

    let stbl = w.open(b"stbl");

    let stsd = w.open_full(b"stsd", 0, 0);
    w.u32(1);
    let avc1 = w.open(b"avc1");
    w.zeros(6); // reserved
    w.u16(1); // data_reference_index
    w.zeros(16); // pre_defined, reserved, pre_defined[3]
    w.u16(width);
    w.u16(height);
    w.u32(0x0048_0000); // horizresolution
    w.u32(0x0048_0000); // vertresolution
    w.u32(0); // reserved
    w.u16(1); // frame_count
    w.zeros(32); // compressorname
    w.u16(0x0018); // depth
    w.u16(0xFFFF); // pre_defined = -1
    let avcc = w.open(b"avcC");
    w.u8(1);
    w.u8(byte_at(sps, 1));
    w.u8(byte_at(sps, 2));
    w.u8(byte_at(sps, 3));
    w.u8(0xFF); // reserved + lengthSizeMinusOne = 3
    w.u8(0xE1); // reserved + one SPS
    w.u16(sps.len() as u16);
    w.bytes(sps);
    w.u8(1); // one PPS
    w.u16(pps.len() as u16);
    w.bytes(pps);
    w.close(avcc);
    w.close(avc1);
    w.close(stsd);

    for t in [b"stts", b"stsc", b"stco"] {
        let p = w.open_full(t, 0, 0);
        w.u32(0);
        w.close(p);
    }
    let p = w.open_full(b"stsz", 0, 0);
    w.u32(0);
    w.u32(0);
    w.close(p);

    w.close(stbl);
    w.close(minf);
    w.close(mdia);
    w.close(trak);

    let mvex = w.open(b"mvex");
    let p = w.open_full(b"trex", 0, 0);
    w.u32(1); // track_ID
    w.u32(1); // default_sample_description_index
    w.u32(0); // default_sample_duration
    w.u32(0); // default_sample_size
    w.u32(0); // default_sample_flags
    w.close(p);
    w.close(mvex);

    w.close(moov);
    w.b
}

/// `moof` for a one-sample fragment plus the 8-byte `mdat` header.
/// The sample bytes go right after the returned buffer.
/// The `moof` is always 100 bytes long, so the result is 108 bytes.
pub fn fragment_header(seq: u32, tfdt: u64, dur: u32, size: u32, key: bool) -> Vec<u8> {
    let mut w = W::new();
    let moof = w.open(b"moof");

    let p = w.open_full(b"mfhd", 0, 0);
    w.u32(seq);
    w.close(p);

    let traf = w.open(b"traf");
    let p = w.open_full(b"tfhd", 0, TFHD_FLAGS);
    w.u32(1);
    w.close(p);

    let p = w.open_full(b"tfdt", 1, 0);
    w.u64(tfdt);
    w.close(p);

    let p = w.open_full(b"trun", 0, TRUN_FLAGS);
    w.u32(1); // sample_count
    let off_pos = w.b.len();
    w.u32(0); // data_offset, patched below
    w.u32(dur);
    w.u32(size);
    w.u32(if key { KEY_FLAGS } else { NONKEY_FLAGS });
    w.close(p);

    w.close(traf);
    w.close(moof);

    let data_offset = (w.b.len() + 8) as u32;
    w.b[off_pos..off_pos + 4].copy_from_slice(&data_offset.to_be_bytes());

    w.u32(8u32.wrapping_add(size));
    w.bytes(b"mdat");
    w.b
}
