//! RTP/RTCP handling for one session: depacketization (RFC 6184), loss tracking,
//! configuration (SPS/PPS), timing from the first sender report.

use crate::h264;
use crate::sink::{Config, Item, SinkHandle};
use std::sync::Arc;

const MAX_FRAME: usize = 8 * 1024 * 1024;

struct Building {
    ts: u32,
    nals: Vec<Vec<u8>>,
    fu: Option<Vec<u8>>,
    broken: bool,
    size: usize,
}

impl Building {
    fn new(ts: u32, broken: bool) -> Building {
        Building {
            ts,
            nals: Vec::new(),
            fu: None,
            broken,
            size: 0,
        }
    }

    fn push_nal(&mut self, nal: Vec<u8>) {
        self.size += nal.len();
        self.nals.push(nal);
    }

    fn depacketize(&mut self, pl: &[u8]) {
        if pl.is_empty() {
            return;
        }
        let t = pl[0] & 0x1f;
        match t {
            1..=23 => {
                if self.fu.take().is_some() {
                    self.broken = true;
                }
                self.push_nal(pl.to_vec());
            }
            24 => {
                if self.fu.take().is_some() {
                    self.broken = true;
                }
                let mut i = 1usize;
                while i < pl.len() {
                    if i + 2 > pl.len() {
                        self.broken = true;
                        break;
                    }
                    let n = u16::from_be_bytes([pl[i], pl[i + 1]]) as usize;
                    i += 2;
                    if n == 0 || i + n > pl.len() {
                        self.broken = true;
                        break;
                    }
                    let nal = &pl[i..i + n];
                    let nt = nal[0] & 0x1f;
                    if nt == 0 || nt >= 24 {
                        self.broken = true;
                    } else {
                        self.push_nal(nal.to_vec());
                    }
                    i += n;
                }
            }
            28 => {
                if pl.len() < 2 {
                    self.broken = true;
                    return;
                }
                let fh = pl[1];
                let start = fh & 0x80 != 0;
                let end = fh & 0x40 != 0;
                let nt = fh & 0x1f;
                if start {
                    if self.fu.is_some() {
                        self.broken = true;
                    }
                    if nt == 0 || nt >= 24 {
                        self.broken = true;
                    }
                    let mut v = Vec::with_capacity(pl.len() * 4);
                    v.push((pl[0] & 0xe0) | nt);
                    v.extend_from_slice(&pl[2..]);
                    self.size += pl.len() - 1;
                    self.fu = Some(v);
                } else {
                    match self.fu.as_mut() {
                        Some(v) => {
                            v.extend_from_slice(&pl[2..]);
                            self.size += pl.len() - 2;
                        }
                        None => {
                            self.broken = true;
                            return;
                        }
                    }
                }
                if end {
                    if let Some(v) = self.fu.take() {
                        self.nals.push(v);
                    }
                }
            }
            _ => self.broken = true,
        }
        if self.size > MAX_FRAME {
            // Runaway frame: it is lost; free the memory.
            self.broken = true;
            self.nals.clear();
            self.fu = None;
            self.size = 0;
        }
    }
}

pub struct Video {
    camera: String,
    pt: u8,
    ssrc: Option<u32>,
    last_seq: Option<u16>,
    cur: Option<Building>,
    lost_chain: bool,
    sps: Option<(Vec<u8>, u32, u32)>,
    pps: Option<Vec<u8>>,
    cfg: Option<Arc<Config>>,
    last_ext: Option<i64>,
    /// (unwrapped RTP timestamp, epoch in Unix ms) of the first sender report.
    sr: Option<(i64, i64)>,
    sink: SinkHandle,
    pub passed: bool,
}

impl Video {
    pub fn new(camera: String, pt: u8, sprop: &[Vec<u8>], sink_addr: String) -> Video {
        let sink = SinkHandle::new(camera.clone(), sink_addr);
        let mut v = Video {
            camera,
            pt,
            ssrc: None,
            last_seq: None,
            cur: None,
            lost_chain: false,
            sps: None,
            pps: None,
            cfg: None,
            last_ext: None,
            sr: None,
            sink,
            passed: false,
        };
        for nal in sprop {
            if nal.is_empty() {
                continue;
            }
            match nal[0] & 0x1f {
                7 => v.set_sps(nal.clone()),
                8 => v.set_pps(nal.clone()),
                _ => {}
            }
        }
        v
    }

    fn set_sps(&mut self, nal: Vec<u8>) {
        if let Some((s, _, _)) = &self.sps {
            if *s == nal {
                return;
            }
        }
        match h264::sps_dimensions(&nal) {
            Some((w, h)) => {
                self.sps = Some((nal, w, h));
                self.cfg = None;
            }
            None => {
                eprintln!("[{}] ignoring unparseable SPS", self.camera);
            }
        }
    }

    fn set_pps(&mut self, nal: Vec<u8>) {
        if let Some(p) = &self.pps {
            if *p == nal {
                return;
            }
        }
        self.pps = Some(nal);
        self.cfg = None;
    }

    fn config(&mut self) -> Option<Arc<Config>> {
        if self.cfg.is_none() {
            if let (Some((sps, w, h)), Some(pps)) = (&self.sps, &self.pps) {
                self.cfg = Some(Arc::new(Config {
                    sps: sps.clone(),
                    pps: pps.clone(),
                    width: *w,
                    height: *h,
                }));
            }
        }
        self.cfg.clone()
    }

    /// Extends a 32-bit RTP timestamp to the nearest value of the running timeline.
    fn unwrap_ts(&mut self, ts: u32) -> i64 {
        let v = match self.last_ext {
            None => ts as i64,
            Some(l) => l + (ts.wrapping_sub(l as u32) as i32 as i64),
        };
        self.last_ext = Some(v);
        v
    }

    /// Handles one packet from the RTP channel. Returns true if it was an RTP packet.
    pub fn on_rtp(&mut self, p: &[u8]) -> bool {
        if p.len() < 12 || p[0] >> 6 != 2 {
            return false;
        }
        let has_pad = p[0] & 0x20 != 0;
        let has_ext = p[0] & 0x10 != 0;
        let cc = (p[0] & 0x0f) as usize;
        let marker = p[1] & 0x80 != 0;
        let pt = p[1] & 0x7f;
        let seq = u16::from_be_bytes([p[2], p[3]]);
        let ts = u32::from_be_bytes([p[4], p[5], p[6], p[7]]);
        let ssrc = u32::from_be_bytes([p[8], p[9], p[10], p[11]]);
        let mut off = 12 + 4 * cc;
        let mut end = p.len();
        if off > end {
            return true;
        }
        if has_ext {
            if off + 4 > end {
                return true;
            }
            let words = u16::from_be_bytes([p[off + 2], p[off + 3]]) as usize;
            off += 4 + 4 * words;
            if off > end {
                return true;
            }
        }
        if has_pad {
            let pad = p[end - 1] as usize;
            if pad == 0 || pad > end - off {
                return true;
            }
            end -= pad;
        }
        if pt != self.pt {
            return true;
        }
        match self.ssrc {
            None => self.ssrc = Some(ssrc),
            Some(s) if s != ssrc => return true,
            _ => {}
        }
        self.on_packet(seq, ts, marker, &p[off..end]);
        true
    }

    fn on_packet(&mut self, seq: u16, ts: u32, marker: bool, payload: &[u8]) {
        let gap = match self.last_seq {
            None => false,
            Some(l) => {
                let d = seq.wrapping_sub(l.wrapping_add(1));
                if d == 0 {
                    false
                } else if d < 0x8000 {
                    true
                } else {
                    // duplicate or old packet
                    return;
                }
            }
        };
        self.last_seq = Some(seq);
        if gap {
            if let Some(c) = self.cur.as_mut() {
                c.broken = true;
            }
        }
        let other_ts = matches!(&self.cur, Some(c) if c.ts != ts);
        if other_ts {
            if let Some(c) = self.cur.take() {
                self.finish(c);
            }
        }
        if self.cur.is_none() {
            self.cur = Some(Building::new(ts, gap));
        }
        if let Some(c) = self.cur.as_mut() {
            c.depacketize(payload);
        }
        if marker {
            if let Some(c) = self.cur.take() {
                self.finish(c);
            }
        }
    }

    fn finish(&mut self, b: Building) {
        let ext = self.unwrap_ts(b.ts);
        let broken = b.broken || b.fu.is_some();
        let mut rest: Vec<Vec<u8>> = Vec::with_capacity(b.nals.len());
        let mut key = false;
        for n in b.nals {
            if n.is_empty() {
                continue;
            }
            match n[0] & 0x1f {
                7 => self.set_sps(n),
                8 => self.set_pps(n),
                t => {
                    if t == 5 {
                        key = true;
                    }
                    rest.push(n);
                }
            }
        }
        if broken {
            self.lost_chain = true;
            return;
        }
        if rest.is_empty() {
            return;
        }
        if self.lost_chain {
            if !key {
                return;
            }
            self.lost_chain = false;
        }
        let (sr_ext, epoch) = match self.sr {
            Some(x) => x,
            None => return,
        };
        let pts = ext - sr_ext;
        if pts < 0 {
            return;
        }
        let cfg = match self.config() {
            Some(c) => c,
            None => return,
        };
        let body_len: usize = 1 + 8 + rest.iter().map(|n| 4 + n.len()).sum::<usize>();
        let mut msg = Vec::with_capacity(5 + body_len);
        msg.push(b'F');
        msg.extend_from_slice(&(body_len as u32).to_be_bytes());
        msg.push(if key { 1 } else { 0 });
        msg.extend_from_slice(&(pts as u64).to_be_bytes());
        for n in &rest {
            msg.extend_from_slice(&(n.len() as u32).to_be_bytes());
            msg.extend_from_slice(n);
        }
        let item = Item {
            key,
            epoch,
            cfg,
            msg,
        };
        if self.sink.push(item) {
            self.passed = true;
        }
    }

    /// Handles one (possibly compound) RTCP packet; only the first sender report matters.
    pub fn on_rtcp(&mut self, p: &[u8]) {
        let mut off = 0usize;
        while off + 4 <= p.len() {
            if p[off] >> 6 != 2 {
                return;
            }
            let pt = p[off + 1];
            let len = (u16::from_be_bytes([p[off + 2], p[off + 3]]) as usize + 1) * 4;
            if off + len > p.len() {
                return;
            }
            if pt == 200 && len >= 28 && self.sr.is_none() {
                let be32 = |i: usize| u32::from_be_bytes([p[i], p[i + 1], p[i + 2], p[i + 3]]);
                let ssrc = be32(off + 4);
                if self.ssrc.map_or(true, |s| s == ssrc) {
                    let ntp_sec = be32(off + 8) as i64;
                    let ntp_frac = be32(off + 12) as u64;
                    let rtp_ts = be32(off + 16);
                    let ms = (ntp_sec - 2_208_988_800) * 1000 + ((ntp_frac * 1000) >> 32) as i64;
                    let ext = self.unwrap_ts(rtp_ts);
                    self.sr = Some((ext, ms));
                }
            }
            off += len;
        }
    }
}
