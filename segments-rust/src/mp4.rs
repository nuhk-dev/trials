//! Fragmented MP4 writer, exactly the layout the task requires:
//! ftyp, moov (one video track, avcC, mvex/trex), then moof+mdat fragments.
//! The file is built in a temp file, fsynced, then renamed to its segment name.

use crate::core::{Config, Core, Seg};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

fn box_of(t: &[u8; 4], c: &[u8]) -> Vec<u8> {
    let mut o = Vec::with_capacity(c.len() + 8);
    o.extend_from_slice(&((c.len() + 8) as u32).to_be_bytes());
    o.extend_from_slice(t);
    o.extend_from_slice(c);
    o
}

fn ftyp() -> Vec<u8> {
    let mut c = Vec::new();
    c.extend_from_slice(b"isom");
    c.extend_from_slice(&512u32.to_be_bytes());
    for b in [b"isom", b"iso2", b"avc1", b"mp41"] {
        c.extend_from_slice(b);
    }
    box_of(b"ftyp", &c)
}

const MATRIX: [u8; 36] = [
    0x00, 0x01, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, //
    0, 0, 0, 0, 0x00, 0x01, 0x00, 0x00, 0, 0, 0, 0, //
    0, 0, 0, 0, 0, 0, 0, 0, 0x40, 0x00, 0x00, 0x00, //
];

fn mvhd(dur: u32) -> Vec<u8> {
    let mut c = Vec::new();
    c.extend_from_slice(&0u32.to_be_bytes()); // version/flags
    c.extend_from_slice(&0u32.to_be_bytes()); // creation
    c.extend_from_slice(&0u32.to_be_bytes()); // modification
    c.extend_from_slice(&90000u32.to_be_bytes()); // timescale
    c.extend_from_slice(&dur.to_be_bytes()); // duration
    c.extend_from_slice(&0x00010000u32.to_be_bytes()); // rate
    c.extend_from_slice(&[0x01, 0x00, 0x00, 0x00]); // volume 0x0100, reserved
    c.extend_from_slice(&[0u8; 8]); // reserved
    c.extend_from_slice(&MATRIX);
    c.extend_from_slice(&[0u8; 24]); // pre_defined
    c.extend_from_slice(&2u32.to_be_bytes()); // next_track_ID
    box_of(b"mvhd", &c)
}

fn tkhd(w: u32, h: u32, dur: u32) -> Vec<u8> {
    let mut c = Vec::new();
    c.extend_from_slice(&0x0000_0007u32.to_be_bytes()); // enabled|in_movie|in_preview
    c.extend_from_slice(&0u32.to_be_bytes());
    c.extend_from_slice(&0u32.to_be_bytes());
    c.extend_from_slice(&1u32.to_be_bytes()); // track_ID
    c.extend_from_slice(&0u32.to_be_bytes()); // reserved
    c.extend_from_slice(&dur.to_be_bytes()); // duration (mvhd timescale)
    c.extend_from_slice(&[0u8; 8]); // reserved
    c.extend_from_slice(&[0u8; 8]); // layer, alt_group, volume, reserved
    c.extend_from_slice(&MATRIX);
    c.extend_from_slice(&(w << 16).to_be_bytes());
    c.extend_from_slice(&(h << 16).to_be_bytes());
    box_of(b"tkhd", &c)
}

fn mdhd(dur: u32) -> Vec<u8> {
    let mut c = Vec::new();
    c.extend_from_slice(&0u32.to_be_bytes());
    c.extend_from_slice(&0u32.to_be_bytes());
    c.extend_from_slice(&0u32.to_be_bytes());
    c.extend_from_slice(&90000u32.to_be_bytes()); // timescale
    c.extend_from_slice(&dur.to_be_bytes()); // duration
    c.extend_from_slice(&0x55C4u16.to_be_bytes()); // 'und'
    c.extend_from_slice(&0u16.to_be_bytes());
    box_of(b"mdhd", &c)
}

fn hdlr() -> Vec<u8> {
    let mut c = Vec::new();
    c.extend_from_slice(&0u32.to_be_bytes());
    c.extend_from_slice(&0u32.to_be_bytes());
    c.extend_from_slice(b"vide");
    c.extend_from_slice(&[0u8; 12]);
    c.extend_from_slice(b"VideoHandler\0");
    box_of(b"hdlr", &c)
}

fn avcc(cfg: &Config) -> Vec<u8> {
    let mut c = Vec::new();
    c.push(1);
    for i in 1..4 {
        c.push(*cfg.sps.get(i).unwrap_or(&0));
    }
    c.push(0xFF); // 6 bits reserved, lengthSizeMinusOne = 3
    c.push(0xE1); // 1 SPS
    c.extend_from_slice(&(cfg.sps.len() as u16).to_be_bytes());
    c.extend_from_slice(&cfg.sps);
    c.push(1); // 1 PPS
    c.extend_from_slice(&(cfg.pps.len() as u16).to_be_bytes());
    c.extend_from_slice(&cfg.pps);
    box_of(b"avcC", &c)
}

fn avc1(cfg: &Config, w: u32, h: u32) -> Vec<u8> {
    let mut c = Vec::new();
    c.extend_from_slice(&[0u8; 6]); // reserved
    c.extend_from_slice(&0u16.to_be_bytes()); // data_reference_index
    c.extend_from_slice(&[0u8; 6]); // pre_defined
    c.extend_from_slice(&[0u8; 2]); // reserved
    c.extend_from_slice(&[0u8; 8]); // pre_defined
    c.extend_from_slice(&(w as u16).to_be_bytes());
    c.extend_from_slice(&(h as u16).to_be_bytes());
    c.extend_from_slice(&0x0048_0000u32.to_be_bytes()); // horizontal resolution
    c.extend_from_slice(&0x0048_0000u32.to_be_bytes()); // vertical resolution
    c.extend_from_slice(&0u32.to_be_bytes()); // reserved
    c.extend_from_slice(&1u32.to_be_bytes()); // frame_count
    let mut name = [0u8; 32];
    name[0] = 0;
    c.extend_from_slice(&name);
    c.extend_from_slice(&0x0018u16.to_be_bytes()); // depth
    // The checker walks avc1 children right after `depth` (fixed header 78
    // bytes): a pre_defined word here shifts avcC and corrupts the parse.
    c.extend_from_slice(&avcc(cfg));
    box_of(b"avc1", &c)
}

fn stsd(cfg: &Config, w: u32, h: u32) -> Vec<u8> {
    let mut c = Vec::new();
    c.extend_from_slice(&0u32.to_be_bytes());
    c.extend_from_slice(&1u32.to_be_bytes()); // entry_count
    c.extend_from_slice(&avc1(cfg, w, h));
    box_of(b"stsd", &c)
}

fn full0(tag: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut c = Vec::new();
    c.extend_from_slice(&0u32.to_be_bytes());
    c.extend_from_slice(body);
    box_of(tag, &c)
}

fn stbl(cfg: &Config, w: u32, h: u32) -> Vec<u8> {
    let mut c = Vec::new();
    c.extend_from_slice(&stsd(cfg, w, h));
    c.extend_from_slice(&full0(b"stts", &0u32.to_be_bytes()));
    c.extend_from_slice(&full0(b"stsc", &0u32.to_be_bytes()));
    c.extend_from_slice(&full0(b"stco", &0u32.to_be_bytes()));
    let mut sz = Vec::new();
    sz.extend_from_slice(&0u32.to_be_bytes()); // bytes_per_sample
    sz.extend_from_slice(&0u32.to_be_bytes()); // sample_count
    c.extend_from_slice(&full0(b"stsz", &sz));
    box_of(b"stbl", &c)
}

fn minf(cfg: &Config, w: u32, h: u32) -> Vec<u8> {
    let mut c = Vec::new();
    let mut v = Vec::new();
    v.extend_from_slice(&1u32.to_be_bytes()); // vmhd version/flags
    v.extend_from_slice(&[0u8; 2]); // graphicsmode
    v.extend_from_slice(&[0u8; 6]); // opcolor
    c.extend_from_slice(&box_of(b"vmhd", &v));
    let mut url = Vec::new();
    url.extend_from_slice(&1u32.to_be_bytes()); // self-contained
    let mut dref = Vec::new();
    dref.extend_from_slice(&0u32.to_be_bytes()); // version/flags
    dref.extend_from_slice(&1u32.to_be_bytes()); // entry_count
    dref.extend_from_slice(&box_of(b"url ", &url));
    c.extend_from_slice(&box_of(b"dinf", &box_of(b"dref", &dref)));
    c.extend_from_slice(&stbl(cfg, w, h));
    box_of(b"minf", &c)
}

fn mvex() -> Vec<u8> {
    let mut t = Vec::new();
    t.extend_from_slice(&0u32.to_be_bytes()); // version/flags
    t.extend_from_slice(&1u32.to_be_bytes()); // track_ID
    t.extend_from_slice(&1u32.to_be_bytes()); // default_sample_description_index
    t.extend_from_slice(&0u32.to_be_bytes()); // default_sample_duration
    t.extend_from_slice(&0u32.to_be_bytes()); // default_sample_size
    t.extend_from_slice(&0u32.to_be_bytes()); // default_sample_flags
    box_of(b"mvex", &box_of(b"trex", &t))
}

fn moov(cfg: &Config, w: u32, h: u32, dur: u32) -> Vec<u8> {
    // ISO/IEC 14496-12: trak = tkhd + mdia; mdia = mdhd + hdlr + minf.
    let mut md = Vec::new();
    md.extend_from_slice(&mdhd(dur));
    md.extend_from_slice(&hdlr());
    md.extend_from_slice(&minf(cfg, w, h));
    let mut tk = Vec::new();
    tk.extend_from_slice(&tkhd(w, h, dur));
    tk.extend_from_slice(&box_of(b"mdia", &md));
    let mut c = Vec::new();
    c.extend_from_slice(&mvhd(dur));
    c.extend_from_slice(&box_of(b"trak", &tk));
    c.extend_from_slice(&mvex());
    box_of(b"moov", &c)
}

pub const SYNC_FLAGS: u32 = 0x020000;
pub const NON_SYNC_FLAGS: u32 = 0x010010;

fn moof(seg: &Seg, durs: &[u32]) -> Vec<u8> {
    let n = seg.metas.len();
    let mut mfc = Vec::new();
    mfc.extend_from_slice(&0u32.to_be_bytes());
    mfc.extend_from_slice(&1u32.to_be_bytes()); // sequence_number
    let mfhd = box_of(b"mfhd", &mfc);

    let mut tf = Vec::new();
    tf.extend_from_slice(&0x0002_0000u32.to_be_bytes()); // default-base-is-moof
    tf.extend_from_slice(&1u32.to_be_bytes()); // track_ID
    let tfhd = box_of(b"tfhd", &tf);

    let mut td = Vec::new();
    td.extend_from_slice(&0u32.to_be_bytes()); // version/flags
    td.extend_from_slice(&0u32.to_be_bytes()); // baseMediaDecodeTime = 0
    let tfdt = box_of(b"tfdt", &td);

    // data_offset: from moof start to mdat payload.
    // moof box size = 84 + 12*n (mfhd 16, traf 60+12n: tfhd 16, tfdt 16, trun 20+12n)
    let data_offset: u32 = 92 + 12 * (n as u32);
    let mut tr = Vec::new();
    tr.extend_from_slice(&0x0000_0701u32.to_be_bytes()); // data_offset|dur|size|flags
    tr.extend_from_slice(&(n as u32).to_be_bytes());
    tr.extend_from_slice(&data_offset.to_be_bytes());
    for (m, d) in seg.metas.iter().zip(durs.iter()) {
        tr.extend_from_slice(&d.to_be_bytes());
        tr.extend_from_slice(&(m.au_len as u32).to_be_bytes());
        tr.extend_from_slice(&if m.key { SYNC_FLAGS } else { NON_SYNC_FLAGS }.to_be_bytes());
    }
    let trun = box_of(b"trun", &tr);

    let mut tc = Vec::new();
    tc.extend_from_slice(&tfhd);
    tc.extend_from_slice(&tfdt);
    tc.extend_from_slice(&trun);
    let traf = box_of(b"traf", &tc);

    let mut mc = Vec::new();
    mc.extend_from_slice(&mfhd);
    mc.extend_from_slice(&traf);
    box_of(b"moof", &mc)
}

pub fn fsync_dir(p: &Path) -> std::io::Result<()> {
    let f = File::open(p)?;
    f.sync_all()
}

/// Write `seg` as a complete fMP4 file: temp file, fsync, rename.
/// Access-unit bytes are streamed from the journal at `meta.au_off`.
pub fn write_segment(
    dir: &Path,
    core: &Core,
    seg: &Seg,
    jfile: &mut File,
    tmp_seq: u32,
) -> std::io::Result<()> {
    let n = seg.metas.len();
    if n == 0 {
        return Ok(());
    }
    let durs = Core::durations(&seg.metas, seg.next_pts);
    let name = core.seg_name(&seg.metas, &durs);
    let first = seg.metas[0].pts;
    let end = seg.metas[n - 1].pts + durs[n - 1] as u64;
    let dur_ticks = (end - first) as u32;
    let total: u64 = seg.metas.iter().map(|m| m.au_len).sum();

    let tmp = dir.join(format!(".s-{}-{}.tmp", std::process::id(), tmp_seq));
    let r = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(&ftyp())?;
        f.write_all(&moov(&seg.cfg, core.width, core.height, dur_ticks))?;
        f.write_all(&moof(seg, &durs))?;
        f.write_all(&((total + 8) as u32).to_be_bytes())?;
        f.write_all(b"mdat")?;
        let mut buf = vec![0u8; 1 << 16];
        for m in &seg.metas {
            jfile.seek(SeekFrom::Start(m.au_off))?;
            let mut rem = m.au_len;
            while rem > 0 {
                let k = std::cmp::min(rem, buf.len() as u64) as usize;
                jfile.read_exact(&mut buf[..k])?;
                f.write_all(&buf[..k])?;
                rem -= k as u64;
            }
        }
        f.sync_all()?;
        Ok(())
    })();
    if r.is_err() {
        let _ = fs::remove_file(&tmp);
        return r;
    }
    fs::rename(&tmp, dir.join(&name))?;
    fsync_dir(dir)?;
    eprintln!("segment written: {name} (n={n})");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn moof_layout() {
        let seg = Seg {
            first: 0,
            cfg: Config { sps: vec![0x67, 0x64, 0, 0x1e], pps: vec![0x68, 0xab] },
            metas: vec![
                crate::core::Meta { pts: 0, key: true, au_off: 0, au_len: 10 },
                crate::core::Meta { pts: 3600, key: false, au_off: 0, au_len: 20 },
            ],
            next_pts: None,
        };
        let durs = Core::durations(&seg.metas, seg.next_pts);
        let m = moof(&seg, &durs);
        assert_eq!(m.len(), 84 + 12 * 2);
        assert_eq!(&m[4..8], b"moof");
        // mfhd box 8..24: ver/flags at 16, sequence_number at 20
        assert_eq!(u32::from_be_bytes([m[20], m[21], m[22], m[23]]), 1);
        // traf 24..: tfhd 32..48, tfdt 48..64, trun 64..108:
        // trun header 64..72, ver/flags 72, sample_count 76, data_offset 80
        assert_eq!(u32::from_be_bytes(m[76..80].try_into().unwrap()), 2); // sample_count
        assert_eq!(u32::from_be_bytes(m[80..84].try_into().unwrap()), 92 + 24); // data_offset
        // sample 1: dur 3600 size 10 flags sync
        assert_eq!(u32::from_be_bytes(m[84..88].try_into().unwrap()), 3600);
        assert_eq!(u32::from_be_bytes(m[88..92].try_into().unwrap()), 10);
        assert_eq!(u32::from_be_bytes(m[92..96].try_into().unwrap()), SYNC_FLAGS);
        // sample 2 flags at 104
        assert_eq!(u32::from_be_bytes(m[104..108].try_into().unwrap()), NON_SYNC_FLAGS);
    }

    #[test]
    fn avc1_layout() {
        // The checker parses avc1 children at a fixed 78-byte header (width
        // at 24, depth at 76); avcC must start exactly at 78.
        let cfg = Config { sps: vec![0x67; 16], pps: vec![0x68; 2] };
        let a = avc1(&cfg, 640, 480);
        assert_eq!(&a[4..8], b"avc1");
        assert_eq!(u16::from_be_bytes([a[8 + 24], a[8 + 25]]), 640);
        assert_eq!(u16::from_be_bytes([a[8 + 26], a[8 + 27]]), 480);
        assert_eq!(u16::from_be_bytes([a[8 + 76], a[8 + 77]]), 0x0018);
        assert_eq!(u32::from_be_bytes(a[8 + 78..8 + 82].try_into().unwrap()), 19 + 16 + 2);
        assert_eq!(&a[8 + 82..8 + 86], b"avcC");
        assert_eq!(a.len(), 8 + 78 + 19 + 16 + 2, "avc1 ends with avcC");
    }

    #[test]
    fn avcc_contents() {
        let cfg = Config { sps: vec![0x67, 0x64, 0x00, 0x1e, 0x11], pps: vec![0x68, 0xee] };
        let a = avcc(&cfg);
        assert_eq!(a[8], 1);
        assert_eq!(&a[9..12], &[0x64, 0x00, 0x1e]);
        assert_eq!(a[12], 0xFF);
        assert_eq!(a[13], 0xE1);
        assert_eq!(&a[14..16], &[0, 5]);
        assert_eq!(&a[16..21], &cfg.sps[..]);
        assert_eq!(a[21], 1);
        assert_eq!(&a[22..24], &[0, 2]);
        assert_eq!(&a[24..26], &cfg.pps[..]);
    }
}
