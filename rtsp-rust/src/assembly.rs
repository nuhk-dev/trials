//! RTP -> frame (access unit) assembly per RFC 3550 / RFC 6184.

use crate::h264;

#[derive(Debug, Clone, Default)]
pub struct Config {
    pub sps: Vec<u8>,
    pub pps: Option<Vec<u8>>,
}

impl Config {
    pub fn complete(&self) -> bool {
        !self.sps.is_empty() && self.pps.is_some()
    }
    pub fn dims(&self) -> Option<(u32, u32)> {
        h264::sps_dimensions(&self.sps)
    }
}

#[derive(Debug)]
pub struct Frame {
    pub ts: u32,
    pub nals: Vec<Vec<u8>>,
    pub key: bool,
}

#[derive(Debug)]
struct CurFrame {
    ts: u32,
    nals: Vec<Vec<u8>>,
    complete: bool,
    lost: bool,
}

pub struct Accum {
    last_seq: Option<u16>,
    /// The next frame to start is lost (it follows a sequence-number gap).
    next_lost: bool,
    cur: Option<CurFrame>,
    /// In-progress FU-A reassembly: (timestamp, partial NAL).
    fua: Option<(u32, Vec<u8>)>,
    drop_until_key: bool,
    pub cfg: Config,
}

impl Accum {
    pub fn new(cfg: Config) -> Self {
        Accum {
            last_seq: None,
            next_lost: false,
            cur: None,
            fua: None,
            drop_until_key: false,
            cfg,
        }
    }

    /// Feed one RTP packet payload; returns the frames completed by it (0..2).
    pub fn packet(&mut self, seq: u16, ts: u32, marker: bool, payload: &[u8]) -> Vec<Frame> {
        let mut out = Vec::new();
        if let Some(ls) = self.last_seq {
            if seq != ls.wrapping_add(1) {
                // A gap loses the in-progress frame (if incomplete) and the
                // frame started by the packet after the gap.
                self.next_lost = true;
                if let Some(c) = self.cur.as_mut() {
                    if !c.complete {
                        c.lost = true;
                    }
                }
            }
        }
        self.last_seq = Some(seq);

        if self.cur.as_ref().map_or(false, |c| c.ts != ts) {
            if let Some(c) = self.cur.take() {
                out.extend(self.finish(c));
            }
            // an FU-A that spanned the timestamp boundary is broken
            if matches!(self.fua.as_ref(), Some((fts, _)) if *fts != ts) {
                self.fua = None;
            }
        }
        if self.cur.is_none() {
            let lost = std::mem::take(&mut self.next_lost);
            self.cur = Some(CurFrame {
                ts,
                nals: Vec::new(),
                complete: false,
                lost,
            });
        }
        self.depayload(payload, ts);
        if marker {
            if let Some(mut c) = self.cur.take() {
                c.complete = true;
                out.extend(self.finish(c));
            }
        }
        out
    }

    fn depayload(&mut self, payload: &[u8], ts: u32) {
        let cur = match self.cur.as_mut() {
            Some(c) => c,
            None => return,
        };
        // Take the FU-A partial out so `cur` and `fua` do not borrow at once.
        let mut fua = self.fua.take();
        if !payload.is_empty() {
            let t = payload[0] & 0x1F;
            match t {
                1..=23 => cur.nals.push(payload.to_vec()),
                24 => {
                    // STAP-A: [2-byte len][NAL] ...
                    let mut i = 1usize;
                    let mut ok = true;
                    while ok && i + 2 <= payload.len() {
                        let l = u16::from_be_bytes([payload[i], payload[i + 1]]) as usize;
                        i += 2;
                        if l == 0 || i + l > payload.len() {
                            ok = false;
                            break;
                        }
                        let nal = &payload[i..i + l];
                        i += l;
                        let nt = nal[0] & 0x1F;
                        if (1..=23).contains(&nt) {
                            cur.nals.push(nal.to_vec());
                        } else {
                            ok = false;
                        }
                    }
                    if !ok || i != payload.len() {
                        cur.lost = true;
                    }
                }
                28 => {
                    // FU-A
                    if payload.len() < 2 {
                        cur.lost = true;
                    } else {
                        let fu = payload[1];
                        let start = fu & 0x80 != 0;
                        let end = fu & 0x40 != 0;
                        let nal_type = fu & 0x1F;
                        if start {
                            if fua.is_some() {
                                cur.lost = true;
                            } else {
                                let mut v = Vec::with_capacity(payload.len());
                                v.push((payload[0] & 0xE0) | nal_type);
                                v.extend_from_slice(&payload[2..]);
                                fua = Some((ts, v));
                            }
                        } else {
                            match fua.as_mut() {
                                Some((fts, v)) if *fts == ts => {
                                    v.extend_from_slice(&payload[2..])
                                }
                                _ => cur.lost = true,
                            }
                        }
                        if end {
                            if let Some((_, v)) = fua.take() {
                                cur.nals.push(v);
                            }
                        }
                    }
                }
                _ => {
                    // Any other payload type loses the frame it is in.
                    cur.lost = true;
                    fua = None;
                }
            }
        } else {
            cur.lost = true;
        }
        self.fua = fua;
    }

    fn finish(&mut self, c: CurFrame) -> Vec<Frame> {
        if c.lost {
            // A lost frame takes every frame after it with it, up to a
            // keyframe that is not lost.
            self.drop_until_key = true;
            return Vec::new();
        }
        let key = c.nals.iter().any(|n| !n.is_empty() && (n[0] & 0x1F) == 5);
        if self.drop_until_key {
            if key {
                self.drop_until_key = false;
            } else {
                return Vec::new();
            }
        }
        // SPS/PPS are configuration, not frame content.
        let mut nals = Vec::with_capacity(c.nals.len());
        for n in c.nals {
            if n.is_empty() {
                continue;
            }
            match n[0] & 0x1F {
                7 => {
                    self.cfg.sps = n;
                }
                8 => {
                    self.cfg.pps = Some(n);
                }
                _ => nals.push(n),
            }
        }
        if nals.is_empty() {
            return Vec::new();
        }
        vec![Frame {
            ts: c.ts,
            nals,
            key,
        }]
    }

    /// Drop the in-progress frame (used when the session ends).
    pub fn flush(&mut self) {
        self.cur = None;
        self.fua = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nal(t: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![0x40 | t];
        v.extend_from_slice(body);
        v
    }

    #[test]
    fn one_frame_two_packets_marker() {
        let mut a = Accum::new(Config::default());
        assert!(a.packet(0, 100, false, &nal(1, b"a")).is_empty());
        let f = a.packet(1, 100, true, &nal(1, b"b"));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].nals.len(), 2);
        assert!(!f[0].key);
    }

    #[test]
    fn frame_ends_on_new_timestamp() {
        let mut a = Accum::new(Config::default());
        assert!(a.packet(0, 100, false, &nal(1, b"a")).is_empty());
        let f = a.packet(1, 200, false, &nal(1, b"b"));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].ts, 100);
    }

    #[test]
    fn gap_loses_frames_until_key() {
        let mut a = Accum::new(Config::default());
        // f1 completes
        assert!(a.packet(0, 100, true, &nal(5, b"k")).is_empty()); // marker completes
        let f = a.packet(1, 100, false, &[]); // marker already flushed; new frame on same ts? (see below)
        assert!(f.is_empty());
        // Simpler chain: complete f2, then gap, then f3 (non-key), then f4.
        let mut a = Accum::new(Config::default());
        a.packet(0, 100, true, &nal(5, b"k")); // frame A emitted (key)
        a.packet(1, 200, true, &nal(1, b"x")); // frame B emitted
                                               // gap from 2 -> 4: loses frame in progress and frame of packet 4.
        let out = a.packet(4, 300, true, &nal(5, b"z")); // C lost (after gap)
        assert!(out.is_empty());
        let out = a.packet(5, 400, true, &nal(1, b"w")); // D non-key, lost chain -> dropped
        assert!(out.is_empty());
        let out = a.packet(6, 500, true, &nal(5, b"y")); // E key -> recovers
        assert_eq!(out.len(), 1);
        assert!(out[0].key);
    }

    #[test]
    fn gap_marks_inprogress_and_next() {
        let mut a = Accum::new(Config::default());
        a.packet(0, 100, true, &nal(5, b"k")); // A ok
        a.packet(1, 200, false, &nal(1, b"x")); // B in progress
                                                // gap: 2 missing, next is 4
        let out = a.packet(4, 200, true, &nal(1, b"y")); // continues B's ts but B lost
        assert!(out.is_empty());
    }

    #[test]
    fn sps_pps_extracted_and_required() {
        let mut a = Accum::new(Config::default());
        // frame with only SPS -> not a frame, but updates config
        let s = nal(7, b"sps");
        let out = a.packet(0, 100, true, &s);
        assert!(out.is_empty());
        assert_eq!(a.cfg.sps, s);
        assert!(!a.cfg.complete());
        let p = nal(8, b"pps");
        let out = a.packet(1, 200, true, &p);
        assert!(out.is_empty());
        assert!(a.cfg.complete());
    }

    #[test]
    fn stap_a_splits() {
        let mut a = Accum::new(Config::default());
        let mut pl = vec![0x60u8 | 24];
        let s = nal(7, b"s");
        let p = nal(8, b"p");
        let i = nal(5, b"idr");
        for n in [&s, &p, &i] {
            pl.extend_from_slice(&(n.len() as u16).to_be_bytes());
            pl.extend_from_slice(n);
        }
        let out = a.packet(0, 100, true, &pl);
        assert_eq!(out.len(), 1);
        assert!(out[0].key);
        assert_eq!(out[0].nals.len(), 1);
        assert_eq!(a.cfg.sps, s);
        assert_eq!(a.cfg.pps.as_ref().unwrap(), &p);
    }

    #[test]
    fn fu_a_reassembles() {
        let mut a = Accum::new(Config::default());
        let fu = |s: bool, e: bool, b: &[u8]| {
            let mut v = vec![0x60u8 | 28, (if s { 0x80 } else { 0 }) | (if e { 0x40 } else { 0 }) | 5];
            v.extend_from_slice(b);
            v
        };
        assert!(a.packet(0, 100, false, &fu(true, false, b"ab")).is_empty());
        assert!(a.packet(1, 100, false, &fu(false, false, b"cd")).is_empty());
        let out = a.packet(2, 100, true, &fu(false, true, b"ef"));
        assert_eq!(out.len(), 1);
        assert!(out[0].key);
        assert_eq!(out[0].nals[0][0] & 0x1F, 5);
        assert_eq!(out[0].nals[0], vec![0x60u8 | 5, b'a', b'b', b'c', b'd', b'e', b'f']);
    }

    #[test]
    fn unknown_type_and_lost_chain() {
        let mut a = Accum::new(Config::default());
        let out = a.packet(0, 100, true, &[0x60 | 25]); // STAP-B: loses frame
        assert!(out.is_empty());
        // frame after a lost one is also lost until a key
        let out = a.packet(1, 200, true, &nal(5, b"k"));
        assert_eq!(out.len(), 1);
    }
}
