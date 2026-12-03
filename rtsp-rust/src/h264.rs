//! RTP depacketizing of H.264 (RFC 6184), frame assembly, loss tracking,
//! SPS parsing and RTCP sender reports.

use std::sync::Arc;

const MAX_FRAME: usize = 16 * 1024 * 1024;

/// SPS + PPS and the picture size the SPS describes.
pub struct Config {
    pub sps: Vec<u8>,
    pub pps: Vec<u8>,
    pub width: u32,
    pub height: u32,
}

/// A complete frame that is not lost.
pub struct Done {
    pub ts: u32,
    pub key: bool,
    pub nals: Vec<Vec<u8>>,
    pub config: Arc<Config>,
    pub size: usize,
}

struct Building {
    ts: u32,
    nals: Vec<Vec<u8>>,
    size: usize,
    key: bool,
    lost: bool,
    fu: Option<Vec<u8>>,
}

impl Building {
    fn new(ts: u32, lost: bool) -> Building {
        Building {
            ts,
            nals: Vec::new(),
            size: 0,
            key: false,
            lost,
            fu: None,
        }
    }

    fn lose(&mut self) {
        self.lost = true;
        self.nals = Vec::new();
        self.size = 0;
        self.fu = None;
        self.key = false;
    }
}

pub struct Video {
    pt: Option<u8>,
    ssrc: Option<u32>,
    last_seq: Option<u16>,
    cur: Option<Building>,
    /// A frame was lost; drop frames until a keyframe that is not lost.
    broken: bool,
    sps: Option<Vec<u8>>,
    pps: Option<Vec<u8>>,
    dims: Option<(u32, u32)>,
    config: Option<Arc<Config>>,
}

impl Video {
    pub fn new() -> Video {
        Video {
            pt: None,
            ssrc: None,
            last_seq: None,
            cur: None,
            broken: false,
            sps: None,
            pps: None,
            dims: None,
            config: None,
        }
    }

    pub fn set_payload_type(&mut self, pt: u8) {
        self.pt = Some(pt);
    }

    /// A parameter set from the SDP (or in-band).
    pub fn add_config_nal(&mut self, nal: &[u8]) {
        if nal.is_empty() {
            return;
        }
        match nal[0] & 0x1f {
            7 => self.set_sps(nal),
            8 => self.set_pps(nal),
            _ => {}
        }
    }

    fn set_sps(&mut self, nal: &[u8]) {
        if self.sps.as_deref() == Some(nal) {
            return;
        }
        self.sps = Some(nal.to_vec());
        self.dims = parse_sps(nal);
        self.rebuild();
    }

    fn set_pps(&mut self, nal: &[u8]) {
        if self.pps.as_deref() == Some(nal) {
            return;
        }
        self.pps = Some(nal.to_vec());
        self.rebuild();
    }

    fn rebuild(&mut self) {
        self.config = match (&self.sps, &self.pps, self.dims) {
            (Some(s), Some(p), Some((w, h))) => Some(Arc::new(Config {
                sps: s.clone(),
                pps: p.clone(),
                width: w,
                height: h,
            })),
            _ => None,
        };
    }

    /// Handle one RTP packet; completed frames are appended to `out`.
    pub fn on_rtp(&mut self, pkt: &[u8], out: &mut Vec<Done>) {
        if pkt.len() < 12 || pkt[0] >> 6 != 2 {
            return;
        }
        let pt = pkt[1] & 0x7f;
        if Some(pt) != self.pt {
            return;
        }
        let ssrc = u32::from_be_bytes([pkt[8], pkt[9], pkt[10], pkt[11]]);
        match self.ssrc {
            None => self.ssrc = Some(ssrc),
            Some(s) if s != ssrc => return,
            _ => {}
        }
        let marker = pkt[1] & 0x80 != 0;
        let seq = u16::from_be_bytes([pkt[2], pkt[3]]);
        let ts = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);

        let mut gap = false;
        if let Some(last) = self.last_seq {
            let d = seq.wrapping_sub(last);
            if d == 0 || d >= 0x8000 {
                // duplicate or older than what we have: ignore
                return;
            }
            if d != 1 {
                gap = true;
            }
        }
        self.last_seq = Some(seq);

        if gap {
            // The frame in progress (not complete) is lost, and so is the
            // frame of this packet.
            self.cur = None;
            self.broken = true;
            self.cur = Some(Building::new(ts, true));
        } else {
            let other_ts = self.cur.as_ref().map(|c| c.ts != ts).unwrap_or(false);
            if other_ts {
                if let Some(c) = self.cur.take() {
                    self.finish(c, out);
                }
            }
        }
        if self.cur.is_none() {
            self.cur = Some(Building::new(ts, false));
        }

        // Payload bounds: CSRCs, extension, padding.
        let cc = (pkt[0] & 0x0f) as usize;
        let mut off = 12 + 4 * cc;
        let mut end = pkt.len();
        let mut bad = off > end;
        if !bad && pkt[0] & 0x10 != 0 {
            if off + 4 > end {
                bad = true;
            } else {
                let l = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]) as usize;
                off += 4 + 4 * l;
            }
        }
        if !bad && pkt[0] & 0x20 != 0 {
            let p = pkt[end - 1] as usize;
            if p == 0 || p > end {
                bad = true;
            } else {
                end -= p;
            }
        }
        if !bad && off > end {
            bad = true;
        }

        let mut cur = match self.cur.take() {
            Some(c) => c,
            None => return,
        };
        if bad {
            cur.lose();
        } else {
            self.depacketize(&mut cur, &pkt[off..end]);
        }
        if marker {
            self.finish(cur, out);
        } else {
            self.cur = Some(cur);
        }
    }

    fn depacketize(&mut self, cur: &mut Building, p: &[u8]) {
        if p.is_empty() {
            return;
        }
        let t = p[0] & 0x1f;
        if t != 28 && cur.fu.is_some() {
            // a fragmented NAL unit never finished
            cur.lose();
        }
        match t {
            1..=23 => self.add_nal(cur, p.to_vec()),
            24 => {
                let mut i = 1;
                while i < p.len() {
                    if i + 2 > p.len() {
                        cur.lose();
                        return;
                    }
                    let n = u16::from_be_bytes([p[i], p[i + 1]]) as usize;
                    i += 2;
                    if n == 0 || i + n > p.len() {
                        cur.lose();
                        return;
                    }
                    self.add_nal(cur, p[i..i + n].to_vec());
                    i += n;
                }
            }
            28 => {
                if p.len() < 2 {
                    cur.lose();
                    return;
                }
                let start = p[1] & 0x80 != 0;
                let end = p[1] & 0x40 != 0;
                if start {
                    if cur.fu.is_some() {
                        cur.lose();
                    }
                    let mut v = Vec::with_capacity(p.len() + 1024);
                    v.push((p[0] & 0xe0) | (p[1] & 0x1f));
                    v.extend_from_slice(&p[2..]);
                    cur.fu = Some(v);
                } else {
                    if cur.fu.is_none() {
                        cur.lose();
                        return;
                    }
                    if let Some(v) = cur.fu.as_mut() {
                        v.extend_from_slice(&p[2..]);
                    }
                }
                let too_big = cur.fu.as_ref().map(|v| v.len() > MAX_FRAME).unwrap_or(false);
                if too_big {
                    cur.lose();
                    return;
                }
                if end {
                    if let Some(v) = cur.fu.take() {
                        self.add_nal(cur, v);
                    }
                }
            }
            _ => cur.lose(),
        }
    }

    fn add_nal(&mut self, cur: &mut Building, nal: Vec<u8>) {
        if nal.is_empty() {
            return;
        }
        let t = nal[0] & 0x1f;
        match t {
            7 => self.set_sps(&nal),
            8 => self.set_pps(&nal),
            1..=23 => {
                if !cur.lost {
                    if t == 5 {
                        cur.key = true;
                    }
                    cur.size += nal.len();
                    cur.nals.push(nal);
                    if cur.size > MAX_FRAME {
                        cur.lose();
                    }
                }
            }
            _ => cur.lose(),
        }
    }

    fn finish(&mut self, mut c: Building, out: &mut Vec<Done>) {
        if c.fu.is_some() {
            c.lose();
        }
        if c.lost {
            self.broken = true;
            return;
        }
        if c.nals.is_empty() {
            // only parameter sets: not a frame
            return;
        }
        if c.key {
            self.broken = false;
        } else if self.broken {
            return;
        }
        let cfg = match &self.config {
            Some(cfg) => cfg.clone(),
            None => {
                self.broken = true;
                return;
            }
        };
        out.push(Done {
            ts: c.ts,
            key: c.key,
            size: c.size,
            nals: c.nals,
            config: cfg,
        });
    }
}

/// First sender report in a (possibly compound) RTCP packet:
/// (NTP seconds, NTP fraction, RTP timestamp).
pub fn parse_sr(data: &[u8]) -> Option<(u32, u32, u32)> {
    let mut i = 0;
    while i + 4 <= data.len() {
        if data[i] >> 6 != 2 {
            return None;
        }
        let pt = data[i + 1];
        let l = (u16::from_be_bytes([data[i + 2], data[i + 3]]) as usize + 1) * 4;
        if i + l > data.len() {
            return None;
        }
        if pt == 200 && l >= 28 {
            let r = |o: usize| {
                u32::from_be_bytes([data[i + o], data[i + o + 1], data[i + o + 2], data[i + o + 3]])
            };
            return Some((r(8), r(12), r(16)));
        }
        i += l;
    }
    None
}

struct Bits<'a> {
    d: &'a [u8],
    pos: usize,
}

impl<'a> Bits<'a> {
    fn bit(&mut self) -> Option<u32> {
        let byte = *self.d.get(self.pos / 8)?;
        let b = (byte >> (7 - (self.pos % 8))) & 1;
        self.pos += 1;
        Some(b as u32)
    }

    fn bits(&mut self, n: u32) -> Option<u32> {
        let mut v: u32 = 0;
        for _ in 0..n {
            v = (v << 1) | self.bit()?;
        }
        Some(v)
    }

    fn ue(&mut self) -> Option<u32> {
        let mut lz: u32 = 0;
        while self.bit()? == 0 {
            lz += 1;
            if lz > 31 {
                return None;
            }
        }
        if lz == 0 {
            return Some(0);
        }
        let rest = self.bits(lz)? as u64;
        let v = (1u64 << lz) - 1 + rest;
        Some(v.min(u32::MAX as u64) as u32)
    }

    fn se(&mut self) -> Option<i64> {
        let k = self.ue()? as i64;
        Some(if k % 2 == 1 { (k + 1) / 2 } else { -(k / 2) })
    }
}

fn unescape(d: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(d.len());
    let mut zeros = 0;
    for &b in d {
        if zeros >= 2 && b == 3 {
            zeros = 0;
            continue;
        }
        if b == 0 {
            zeros += 1;
        } else {
            zeros = 0;
        }
        out.push(b);
    }
    out
}

fn skip_scaling(r: &mut Bits, size: usize) -> Option<()> {
    let mut last: i64 = 8;
    let mut next: i64 = 8;
    for _ in 0..size {
        if next != 0 {
            let d = r.se()?;
            next = (last + d + 256).rem_euclid(256);
        }
        if next != 0 {
            last = next;
        }
    }
    Some(())
}

/// Width and height in pixels, after cropping.
pub fn parse_sps(nal: &[u8]) -> Option<(u32, u32)> {
    if nal.len() < 4 {
        return None;
    }
    let rbsp = unescape(&nal[1..]);
    let mut r = Bits { d: &rbsp, pos: 0 };
    let profile = r.bits(8)?;
    r.bits(8)?;
    r.bits(8)?;
    r.ue()?;
    let mut chroma: u32 = 1;
    let mut separate: u32 = 0;
    if matches!(
        profile,
        100 | 110 | 122 | 244 | 44 | 83 | 86 | 118 | 128 | 138 | 139 | 134 | 135
    ) {
        chroma = r.ue()?;
        if chroma == 3 {
            separate = r.bit()?;
        }
        r.ue()?; // bit_depth_luma_minus8
        r.ue()?; // bit_depth_chroma_minus8
        r.bit()?; // qpprime_y_zero_transform_bypass_flag
        if r.bit()? == 1 {
            let n = if chroma != 3 { 8 } else { 12 };
            for i in 0..n {
                if r.bit()? == 1 {
                    skip_scaling(&mut r, if i < 6 { 16 } else { 64 })?;
                }
            }
        }
    }
    r.ue()?; // log2_max_frame_num_minus4
    let poc = r.ue()?;
    if poc == 0 {
        r.ue()?;
    } else if poc == 1 {
        r.bit()?;
        r.se()?;
        r.se()?;
        let n = r.ue()?;
        if n > 255 {
            return None;
        }
        for _ in 0..n {
            r.se()?;
        }
    }
    r.ue()?; // max_num_ref_frames
    r.bit()?; // gaps_in_frame_num_value_allowed_flag
    let wmbs = r.ue()? as u64 + 1;
    let hmap = r.ue()? as u64 + 1;
    let fmo = r.bit()? as u64;
    if fmo == 0 {
        r.bit()?; // mb_adaptive_frame_field_flag
    }
    r.bit()?; // direct_8x8_inference_flag
    let mut crop = (0u64, 0u64, 0u64, 0u64);
    if r.bit()? == 1 {
        crop.0 = r.ue()? as u64;
        crop.1 = r.ue()? as u64;
        crop.2 = r.ue()? as u64;
        crop.3 = r.ue()? as u64;
    }
    let cat = if separate == 1 { 0 } else { chroma };
    let (cux, cuy): (u64, u64) = if cat == 0 {
        (1, 2 - fmo)
    } else {
        let sw: u64 = if chroma == 3 { 1 } else { 2 };
        let sh: u64 = if chroma == 1 { 2 } else { 1 };
        (sw, sh * (2 - fmo))
    };
    let w = wmbs * 16;
    let h = (2 - fmo) * hmap * 16;
    let cw = cux * (crop.0 + crop.1);
    let ch = cuy * (crop.2 + crop.3);
    if cw >= w || ch >= h {
        return None;
    }
    let (w, h) = (w - cw, h - ch);
    if w > u32::MAX as u64 || h > u32::MAX as u64 {
        return None;
    }
    Some((w as u32, h as u32))
}
