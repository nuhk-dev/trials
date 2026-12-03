//! RTP/H.264 depacketizing (RFC 3550, RFC 6184): frames, losses, configuration, PTS.

use crate::util;
use std::sync::Arc;

/// SPS + PPS as received, with the cropped picture size from the SPS.
pub struct Config {
    pub sps: Vec<u8>,
    pub pps: Vec<u8>,
    pub width: u32,
    pub height: u32,
}

/// A complete, unbroken frame ready for the recorder.
/// `data` is the frame's NAL units, each preceded by its 4-byte big-endian length.
pub struct OutFrame {
    pub key: bool,
    pub pts: u64,
    pub data: Vec<u8>,
    pub cfg: Arc<Config>,
}

struct Rtp<'a> {
    marker: bool,
    pt: u8,
    seq: u16,
    ts: u32,
    ssrc: u32,
    payload: &'a [u8],
}

fn parse_rtp(p: &[u8]) -> Option<Rtp<'_>> {
    if p.len() < 12 || p[0] >> 6 != 2 {
        return None;
    }
    let cc = (p[0] & 0x0f) as usize;
    let mut off = 12 + 4 * cc;
    if p.len() < off {
        return None;
    }
    if p[0] & 0x10 != 0 {
        if p.len() < off + 4 {
            return None;
        }
        let words = u16::from_be_bytes([p[off + 2], p[off + 3]]) as usize;
        off += 4 + words * 4;
        if p.len() < off {
            return None;
        }
    }
    let mut end = p.len();
    if p[0] & 0x20 != 0 {
        let pad = p[end - 1] as usize;
        if pad == 0 || off + pad > end {
            return None;
        }
        end -= pad;
    }
    Some(Rtp {
        marker: p[1] & 0x80 != 0,
        pt: p[1] & 0x7f,
        seq: u16::from_be_bytes([p[2], p[3]]),
        ts: u32::from_be_bytes([p[4], p[5], p[6], p[7]]),
        ssrc: u32::from_be_bytes([p[8], p[9], p[10], p[11]]),
        payload: &p[off..end],
    })
}

struct Building {
    ts: u32,
    ext: i64,
    data: Vec<u8>,
    fu_start: Option<usize>,
    lost: bool,
    key: bool,
}

impl Building {
    fn new(ts: u32, ext: i64) -> Building {
        Building {
            ts,
            ext,
            data: Vec::new(),
            fu_start: None,
            lost: false,
            key: false,
        }
    }
}

pub struct Depacketizer {
    pt: u8,
    ssrc: Option<u32>,
    last_seq: Option<u16>,
    cur: Option<Building>,
    /// A frame was lost; drop frames until a keyframe that is not lost.
    chain_lost: bool,
    sps: Option<Vec<u8>>,
    pps: Option<Vec<u8>>,
    cfg: Option<Arc<Config>>,
    ts_ref: Option<(u32, i64)>,
    sr_ext: Option<i64>,
    /// NTP time of the first sender report, in Unix milliseconds.
    pub epoch: Option<i64>,
}

impl Depacketizer {
    pub fn new(pt: u8) -> Depacketizer {
        Depacketizer {
            pt,
            ssrc: None,
            last_seq: None,
            cur: None,
            chain_lost: false,
            sps: None,
            pps: None,
            cfg: None,
            ts_ref: None,
            sr_ext: None,
            epoch: None,
        }
    }

    /// `sprop-parameter-sets` from the SDP.
    pub fn set_sprop(&mut self, s: &str) {
        for part in s.split(',') {
            if let Some(n) = util::b64_decode(part.trim()) {
                if !n.is_empty() {
                    self.set_config(&n);
                }
            }
        }
    }

    /// Unwraps a 32-bit RTP timestamp against the last one seen.
    fn unwrap_ts(&mut self, ts: u32) -> i64 {
        let ext = match self.ts_ref {
            None => ts as i64,
            Some((last, last_ext)) => last_ext + ts.wrapping_sub(last) as i32 as i64,
        };
        self.ts_ref = Some((ts, ext));
        ext
    }

    fn set_config(&mut self, nal: &[u8]) {
        if nal.is_empty() {
            return;
        }
        let changed = match nal[0] & 0x1f {
            7 => {
                if self.sps.as_deref() != Some(nal) {
                    self.sps = Some(nal.to_vec());
                    true
                } else {
                    false
                }
            }
            8 => {
                if self.pps.as_deref() != Some(nal) {
                    self.pps = Some(nal.to_vec());
                    true
                } else {
                    false
                }
            }
            _ => false,
        };
        if !changed {
            return;
        }
        self.cfg = match (&self.sps, &self.pps) {
            (Some(s), Some(p)) => sps_size(s).map(|(w, h)| {
                Arc::new(Config {
                    sps: s.clone(),
                    pps: p.clone(),
                    width: w,
                    height: h,
                })
            }),
            _ => None,
        };
    }

    pub fn on_rtcp(&mut self, d: &[u8]) {
        let mut i = 0;
        while i + 4 <= d.len() {
            if d[i] >> 6 != 2 {
                break;
            }
            let pt = d[i + 1];
            let len = (u16::from_be_bytes([d[i + 2], d[i + 3]]) as usize + 1) * 4;
            if i + len > d.len() {
                break;
            }
            if pt == 200 && len >= 28 && self.sr_ext.is_none() {
                let ssrc = u32::from_be_bytes([d[i + 4], d[i + 5], d[i + 6], d[i + 7]]);
                if self.ssrc.map_or(true, |s| s == ssrc) {
                    let sec = u32::from_be_bytes([d[i + 8], d[i + 9], d[i + 10], d[i + 11]]) as i64;
                    let frac = u32::from_be_bytes([d[i + 12], d[i + 13], d[i + 14], d[i + 15]]) as u64;
                    let rtp = u32::from_be_bytes([d[i + 16], d[i + 17], d[i + 18], d[i + 19]]);
                    let ms = (sec - 2_208_988_800) * 1000 + ((frac * 1000) >> 32) as i64;
                    self.epoch = Some(ms);
                    let ext = self.unwrap_ts(rtp);
                    self.sr_ext = Some(ext);
                }
            }
            i += len;
        }
    }

    pub fn on_rtp(&mut self, pkt: &[u8], out: &mut Vec<OutFrame>) {
        let p = match parse_rtp(pkt) {
            Some(p) => p,
            None => return,
        };
        if p.pt != self.pt {
            return;
        }
        match self.ssrc {
            None => self.ssrc = Some(p.ssrc),
            Some(s) if s != p.ssrc => return,
            _ => {}
        }
        let mut gap = false;
        if let Some(last) = self.last_seq {
            let d = p.seq.wrapping_sub(last.wrapping_add(1));
            if d != 0 {
                if d >= 0x8000 {
                    // Duplicate or late packet: its place has already been decided.
                    return;
                }
                gap = true;
            }
        }
        self.last_seq = Some(p.seq);
        let ext = self.unwrap_ts(p.ts);

        if gap {
            // The frame in progress (not complete) is lost, and so is this packet's frame.
            if self.cur.take().is_some() {
                self.chain_lost = true;
            }
            let mut b = Building::new(p.ts, ext);
            b.lost = true;
            self.chain_lost = true;
            self.cur = Some(b);
        } else if self.cur.as_ref().map_or(false, |c| c.ts != p.ts) {
            if let Some(c) = self.cur.take() {
                self.finish(c, out);
            }
        }
        let mut c = match self.cur.take() {
            Some(c) => c,
            None => Building::new(p.ts, ext),
        };
        self.add_payload(&mut c, p.payload);
        if p.marker {
            self.finish(c, out);
        } else {
            self.cur = Some(c);
        }
    }

    fn add_payload(&mut self, c: &mut Building, pl: &[u8]) {
        if c.lost {
            return;
        }
        if pl.is_empty() {
            c.lost = true;
            return;
        }
        let t = pl[0] & 0x1f;
        match t {
            1..=23 => {
                if c.fu_start.is_some() {
                    c.lost = true;
                    return;
                }
                self.add_nal(c, pl);
            }
            24 => {
                if c.fu_start.is_some() {
                    c.lost = true;
                    return;
                }
                let mut i = 1;
                while i < pl.len() {
                    if i + 2 > pl.len() {
                        c.lost = true;
                        return;
                    }
                    let n = u16::from_be_bytes([pl[i], pl[i + 1]]) as usize;
                    i += 2;
                    if n == 0 || i + n > pl.len() {
                        c.lost = true;
                        return;
                    }
                    self.add_nal(c, &pl[i..i + n]);
                    if c.lost {
                        return;
                    }
                    i += n;
                }
            }
            28 => {
                if pl.len() < 2 {
                    c.lost = true;
                    return;
                }
                let fh = pl[1];
                let start = fh & 0x80 != 0;
                let end = fh & 0x40 != 0;
                let nt = fh & 0x1f;
                if nt == 0 || nt >= 24 {
                    c.lost = true;
                    return;
                }
                if start {
                    if c.fu_start.is_some() {
                        c.lost = true;
                        return;
                    }
                    let s = c.data.len();
                    c.data.extend_from_slice(&[0, 0, 0, 0]);
                    c.data.push((pl[0] & 0xe0) | nt);
                    c.fu_start = Some(s);
                } else if c.fu_start.is_none() {
                    c.lost = true;
                    return;
                }
                c.data.extend_from_slice(&pl[2..]);
                if end {
                    if let Some(s) = c.fu_start.take() {
                        if nt == 7 || nt == 8 {
                            let nal = c.data[s + 4..].to_vec();
                            c.data.truncate(s);
                            self.set_config(&nal);
                        } else {
                            let len = (c.data.len() - s - 4) as u32;
                            c.data[s..s + 4].copy_from_slice(&len.to_be_bytes());
                            if nt == 5 {
                                c.key = true;
                            }
                        }
                    }
                }
            }
            _ => c.lost = true,
        }
    }

    fn add_nal(&mut self, c: &mut Building, nal: &[u8]) {
        if nal.is_empty() {
            c.lost = true;
            return;
        }
        let t = nal[0] & 0x1f;
        match t {
            7 | 8 => self.set_config(nal),
            1..=23 => {
                c.data.extend_from_slice(&(nal.len() as u32).to_be_bytes());
                c.data.extend_from_slice(nal);
                if t == 5 {
                    c.key = true;
                }
            }
            _ => c.lost = true,
        }
    }

    fn finish(&mut self, c: Building, out: &mut Vec<OutFrame>) {
        if c.lost || c.fu_start.is_some() {
            self.chain_lost = true;
            return;
        }
        if c.data.is_empty() {
            // Only configuration: not a frame.
            return;
        }
        if c.key {
            self.chain_lost = false;
        } else if self.chain_lost {
            return;
        }
        let sr = match self.sr_ext {
            Some(s) => s,
            None => return,
        };
        let pts = c.ext - sr;
        if pts < 0 {
            return;
        }
        let cfg = match &self.cfg {
            Some(cfg) => cfg.clone(),
            None => return,
        };
        out.push(OutFrame {
            key: c.key,
            pts: pts as u64,
            data: c.data,
            cfg,
        });
    }
}

struct BitReader<'a> {
    d: &'a [u8],
    pos: usize,
}

impl<'a> BitReader<'a> {
    fn bit(&mut self) -> Option<u32> {
        if self.pos >= self.d.len() * 8 {
            return None;
        }
        let b = (self.d[self.pos / 8] >> (7 - (self.pos % 8))) & 1;
        self.pos += 1;
        Some(b as u32)
    }

    fn bits(&mut self, n: u32) -> Option<u32> {
        let mut v: u64 = 0;
        for _ in 0..n {
            v = (v << 1) | self.bit()? as u64;
        }
        Some(v as u32)
    }

    fn ue(&mut self) -> Option<u32> {
        let mut zeros = 0u32;
        while self.bit()? == 0 {
            zeros += 1;
            if zeros > 31 {
                return None;
            }
        }
        if zeros == 0 {
            return Some(0);
        }
        let v = self.bits(zeros)? as u64;
        Some(((1u64 << zeros) - 1 + v) as u32)
    }

    fn se(&mut self) -> Option<i64> {
        let k = self.ue()? as i64;
        Some(if k % 2 == 1 { (k + 1) / 2 } else { -(k / 2) })
    }
}

/// Picture size in pixels after cropping, from an SPS NAL unit (with its header byte).
pub fn sps_size(nal: &[u8]) -> Option<(u32, u32)> {
    if nal.len() < 4 {
        return None;
    }
    let mut rbsp = Vec::with_capacity(nal.len());
    let mut zeros = 0;
    for &b in &nal[1..] {
        if zeros >= 2 && b == 3 {
            zeros = 0;
            continue;
        }
        if b == 0 {
            zeros += 1;
        } else {
            zeros = 0;
        }
        rbsp.push(b);
    }
    let mut r = BitReader { d: &rbsp, pos: 0 };
    let profile = r.bits(8)?;
    r.bits(16)?; // constraint flags, level
    r.ue()?; // seq_parameter_set_id
    let mut chroma = 1u32;
    let mut separate = false;
    if matches!(
        profile,
        100 | 110 | 122 | 244 | 44 | 83 | 86 | 118 | 128 | 138 | 139 | 134 | 135
    ) {
        chroma = r.ue()?;
        if chroma == 3 {
            separate = r.bit()? == 1;
        }
        r.ue()?; // bit_depth_luma_minus8
        r.ue()?; // bit_depth_chroma_minus8
        r.bit()?; // qpprime_y_zero_transform_bypass_flag
        if r.bit()? == 1 {
            let n = if chroma != 3 { 8 } else { 12 };
            for i in 0..n {
                if r.bit()? == 1 {
                    let size = if i < 6 { 16 } else { 64 };
                    let mut last: i64 = 8;
                    let mut next: i64 = 8;
                    for _ in 0..size {
                        if next != 0 {
                            let delta = r.se()?;
                            next = (last + delta + 256).rem_euclid(256);
                        }
                        if next != 0 {
                            last = next;
                        }
                    }
                }
            }
        }
    }
    r.ue()?; // log2_max_frame_num_minus4
    let poc_type = r.ue()?;
    if poc_type == 0 {
        r.ue()?;
    } else if poc_type == 1 {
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
    let w_mbs = r.ue()? as u64 + 1;
    let h_units = r.ue()? as u64 + 1;
    let frame_mbs_only = r.bit()? as u64;
    if frame_mbs_only == 0 {
        r.bit()?; // mb_adaptive_frame_field_flag
    }
    r.bit()?; // direct_8x8_inference_flag
    let mut w = w_mbs * 16;
    let mut h = (2 - frame_mbs_only) * h_units * 16;
    if r.bit()? == 1 {
        let left = r.ue()? as u64;
        let right = r.ue()? as u64;
        let top = r.ue()? as u64;
        let bottom = r.ue()? as u64;
        let chroma_array_type = if separate { 0 } else { chroma };
        let (cx, cy): (u64, u64) = if chroma_array_type == 0 {
            (1, 2 - frame_mbs_only)
        } else {
            let sub_w = if chroma_array_type == 1 || chroma_array_type == 2 { 2 } else { 1 };
            let sub_h = if chroma_array_type == 1 { 2 } else { 1 };
            (sub_w, sub_h * (2 - frame_mbs_only))
        };
        let cw = (left + right) * cx;
        let ch = (top + bottom) * cy;
        if cw >= w || ch >= h {
            return None;
        }
        w -= cw;
        h -= ch;
    }
    Some((u32::try_from(w).ok()?, u32::try_from(h).ok()?))
}
