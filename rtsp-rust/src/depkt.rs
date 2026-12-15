use crate::rtpraw::Rtp;

/// A completed access unit: the NAL units of one RTP timestamp, in order.
#[derive(Debug, Clone, PartialEq)]
pub struct Finalized {
    pub ts: u32,
    pub nals: Vec<Vec<u8>>,
    /// this frame is lost (sequence gap, bad payload type, ...)
    pub lost: bool,
    /// contains a NAL unit of type 5 (IDR slice)
    pub has_key: bool,
}

struct OpenFrame {
    ts: u32,
    nals: Vec<Vec<u8>>,
    lost: bool,
    complete: bool,
}

struct Fu {
    ts: u32,
    /// NRI bits of the NAL unit header (from the FU indicator)
    nri: u8,
    /// NAL type of the NAL unit header (from the FU header)
    ty: u8,
    last_seq: u16,
    buf: Vec<u8>,
}

/// Turns RTP packets (RFC 6184: single NAL, STAP-A, FU-A) into frames,
/// tracking sequence gaps.
pub struct Depacketizer {
    pt: u8,
    ssrc: Option<u32>,
    expect: Option<u16>,
    cur: Option<OpenFrame>,
    fu: Option<Fu>,
}

impl Depacketizer {
    pub fn new(pt: u8) -> Depacketizer {
        Depacketizer { pt, ssrc: None, expect: None, cur: None, fu: None }
    }

    /// Consume one RTP packet (version must be 2; padding must already be
    /// stripped). Returns frames that completed with this packet.
    pub fn on_packet(&mut self, h: &Rtp) -> Vec<Finalized> {
        let mut out = Vec::new();
        // filter: payload type, then SSRC
        if h.pt != self.pt {
            return out;
        }
        match self.ssrc {
            None => self.ssrc = Some(h.ssrc),
            Some(s) if s != h.ssrc => return out,
            Some(_) => {}
        }

        let gap = self.expect.map_or(false, |e| e != h.seq);
        self.expect = Some(h.seq.wrapping_add(1));

        // a gap loses the frame in progress, if it was not complete
        if gap {
            if let Some(f) = self.cur.as_mut() {
                if !f.complete {
                    f.lost = true;
                }
            }
        }
        // a packet with another timestamp completes the frame in progress
        let ts_change = self.cur.as_ref().map(|f| f.ts != h.ts).unwrap_or(false);
        if ts_change {
            self.flush_fu();
            let f = self.cur.take().unwrap();
            out.push(finalize(f));
        }
        self.cur.get_or_insert_with(|| OpenFrame {
            ts: h.ts,
            nals: Vec::new(),
            lost: gap, // the frame of the packet after a gap is lost
            complete: false,
        });

        let p = h.payload;
        if p.is_empty() {
            if h.marker {
                if let Some(c) = self.cur.as_mut() {
                    c.complete = true;
                }
                self.flush_fu();
                let f = self.cur.take().unwrap();
                out.push(finalize(f));
            }
            return out;
        }
        let t = p[0] & 0x1F;
        match t {
            1..=23 => {
                let nal = p.to_vec();
                self.flush_fu();
                self.push_nal(nal);
            }
            24 => {
                // STAP-A: 2-byte size, NAL unit, repeated
                let mut nals = Vec::new();
                let mut i = 1usize;
                while i + 2 <= p.len() {
                    let n = u16::from_be_bytes([p[i], p[i + 1]]) as usize;
                    i += 2;
                    if i + n > p.len() {
                        break;
                    }
                    nals.push(p[i..i + n].to_vec());
                    i += n;
                }
                self.flush_fu();
                for nal in nals {
                    self.push_nal(nal);
                }
            }
            28 => {
                // FU-A
                if p.len() < 2 {
                    self.set_lost();
                } else {
                    let contiguous = self
                        .fu
                        .as_ref()
                        .map(|f| f.ts == h.ts && f.last_seq.wrapping_add(1) == h.seq)
                        .unwrap_or(false);
                    if contiguous {
                        if let Some(f) = self.fu.as_mut() {
                            f.last_seq = h.seq;
                            f.buf.extend_from_slice(&p[2..]);
                        }
                    } else {
                        self.flush_fu();
                        self.fu = Some(Fu {
                            ts: h.ts,
                            nri: p[0] & 0x60,
                            ty: p[1] & 0x1F,
                            last_seq: h.seq,
                            buf: p[2..].to_vec(),
                        });
                    }
                }
            }
            _ => {
                // any other payload type loses the frame it is in
                self.flush_fu();
                self.set_lost();
            }
        }

        if h.marker {
            if let Some(c) = self.cur.as_mut() {
                c.complete = true;
            }
            self.flush_fu();
            let f = self.cur.take().unwrap();
            out.push(finalize(f));
        }
        out
    }

    fn push_nal(&mut self, nal: Vec<u8>) {
        if let Some(c) = self.cur.as_mut() {
            c.nals.push(nal);
        }
    }

    fn set_lost(&mut self) {
        if let Some(c) = self.cur.as_mut() {
            c.lost = true;
        }
    }

    fn flush_fu(&mut self) {
        if let Some(fu) = self.fu.take() {
            let mut nal = Vec::with_capacity(fu.buf.len() + 1);
            nal.push(fu.nri | fu.ty);
            nal.extend_from_slice(&fu.buf);
            if let Some(cur) = self.cur.as_mut() {
                if cur.ts == fu.ts {
                    cur.nals.push(nal);
                }
            }
        }
    }

    /// A session ends: any frame in progress is never completed, drop it.
    pub fn end(&mut self) {
        self.cur = None;
        self.fu = None;
    }
}

fn finalize(f: OpenFrame) -> Finalized {
    let has_key = f.nals.iter().any(|n| !n.is_empty() && (n[0] & 0x1F) == 5);
    Finalized { ts: f.ts, nals: f.nals, lost: f.lost, has_key }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rtp(seq: u16, ts: u32, marker: bool, payload: &[u8]) -> Rtp<'_> {
        Rtp {
            version: 2,
            marker,
            pt: 96,
            seq,
            ts,
            ssrc: 7,
            payload,
        }
    }

    fn nal(t: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![(t & 0x1F) | 0x60];
        v.extend_from_slice(body);
        v
    }

    fn stapa(items: &[Vec<u8>]) -> Vec<u8> {
        let mut v = vec![24 << 0 | 0x60 & 0xE0];
        v[0] = 0x60 | 24;
        for it in items {
            v.extend_from_slice(&(it.len() as u16).to_be_bytes());
            v.extend_from_slice(it);
        }
        v
    }

    #[test]
    fn single_nal_frame_with_marker() {
        let mut d = Depacketizer::new(96);
        assert!(d.on_packet(&rtp(0, 100, false, &nal(1, b"a"))).is_empty());
        let fs = d.on_packet(&rtp(1, 100, true, &nal(1, b"b")));
        assert_eq!(fs.len(), 1);
        assert_eq!(fs[0].nals.len(), 2);
        assert!(!fs[0].lost);
    }

    #[test]
    fn complete_on_new_timestamp() {
        let mut d = Depacketizer::new(96);
        d.on_packet(&rtp(0, 100, false, &nal(1, b"a")));
        // the ts-200 packet completes the ts-100 frame; its marker completes ts-200 too
        let fs = d.on_packet(&rtp(1, 200, true, &nal(1, b"b")));
        assert_eq!(fs.len(), 2);
        assert_eq!(fs[0].ts, 100);
        assert_eq!(fs[0].nals.len(), 1);
        assert_eq!(fs[1].ts, 200);
    }

    #[test]
    fn stap_a_splits() {
        let mut d = Depacketizer::new(96);
        let s = stapa(&[nal(7, b"S"), nal(8, b"P"), nal(5, b"K")]);
        let fs = d.on_packet(&rtp(0, 100, true, &s));
        assert_eq!(fs[0].nals, vec![nal(7, b"S"), nal(8, b"P"), nal(5, b"K")]);
        assert!(fs[0].has_key);
    }

    #[test]
    fn fu_a_assembles() {
        let mut d = Depacketizer::new(96);
        // FU-A start/cont/end of a type-5 NAL
        let mk = |s: bool, e: bool, t: u8, body: &[u8]| -> Vec<u8> {
            let mut v = vec![0x60 | 28, (if s { 0x80 } else { 0 }) | (if e { 0x40 } else { 0 }) | (t & 0x1F)];
            v.extend_from_slice(body);
            v
        };
        d.on_packet(&rtp(0, 100, false, &mk(true, false, 5, b"ab")));
        d.on_packet(&rtp(1, 100, false, &mk(false, false, 5, b"cd")));
        let fs = d.on_packet(&rtp(2, 100, true, &mk(false, true, 5, b"ef")));
        assert_eq!(fs.len(), 1);
        assert_eq!(fs[0].nals, vec![nal(5, b"abcdef")]);
        assert!(fs[0].has_key);
    }

    #[test]
    fn gap_loses_inprogress_and_next() {
        let mut d = Depacketizer::new(96);
        // frame 1: seq0 (incomplete); gap; frame 2 starts at seq2
        d.on_packet(&rtp(0, 100, false, &nal(1, b"a")));
        // seq2: gap -> ts-100 (in progress) is lost, completes on ts change;
        // the ts-200 frame is lost as the frame of the packet after the gap.
        let fs = d.on_packet(&rtp(2, 200, true, &nal(1, b"b")));
        assert_eq!(fs.len(), 2);
        assert_eq!(fs[0].ts, 100);
        assert!(fs[0].lost, "frame in progress at the gap is lost");
        assert_eq!(fs[1].ts, 200);
        assert!(fs[1].lost, "frame of the packet after the gap is lost");
        // a later, gapless frame is not lost
        let fs = d.on_packet(&rtp(3, 300, true, &nal(1, b"c")));
        assert_eq!(fs[0].ts, 300);
        assert!(!fs[0].lost);
    }

    #[test]
    fn gap_does_not_lose_a_complete_frame() {
        let mut d = Depacketizer::new(96);
        let f1 = d.on_packet(&rtp(0, 100, true, &nal(1, b"a"))); // complete
        assert!(!f1[0].lost);
        let f2 = d.on_packet(&rtp(2, 200, true, &nal(1, b"b"))); // gap
        assert!(f2[0].lost);
    }

    #[test]
    fn fub_single_packet_loses_its_frame() {
        // type 29 (FU-B) is not allowed: the frame it is in is lost, and that
        // frame carries no NAL units (it must still count as a lost frame).
        let mut d = Depacketizer::new(96);
        let fub = vec![0x60 | 29, 0x85, 1, 2];
        let fs = d.on_packet(&rtp(0, 100, true, &fub));
        assert_eq!(fs.len(), 1);
        assert!(fs[0].lost);
        assert!(fs[0].nals.is_empty());
        // the next frame is fine on its own (the caller drops it as
        // contaminated by the lost frame)
        let n = nal(1, b"x");
        let fs = d.on_packet(&rtp(1, 200, true, &n));
        assert!(!fs[0].lost);
    }

    #[test]
    fn bad_payload_type_and_ssrc_ignored() {
        let mut d = Depacketizer::new(96);
        d.on_packet(&rtp(0, 100, true, &nal(5, b"a")));
        let b1 = nal(5, b"b");
        let mut p = rtp(1, 200, true, &b1);
        p.pt = 97;
        assert!(d.on_packet(&p).is_empty()); // other PT: ignored, no gap
        let b2 = nal(5, b"b");
        let mut p2 = rtp(1, 200, true, &b2);
        p2.ssrc = 8;
        assert!(d.on_packet(&p2).is_empty()); // other SSRC: ignored
    }

    #[test]
    fn other_type_loses_frame() {
        let mut d = Depacketizer::new(96);
        let x = nal(27, b"x");
        let p = rtp(0, 100, true, &x); // type 27 not allowed
        let fs = d.on_packet(&p);
        assert!(fs[0].lost);
    }
}
