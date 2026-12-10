//! Recorder wire format and the send-side queue with the 8 MB drop rule.
//!
//! Message: 1 byte type, 4-byte big-endian body length, body.

use std::collections::VecDeque;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    H,
    C,
    F,
}

#[derive(Debug)]
pub struct Out {
    pub kind: Kind,
    pub key: bool,
    pub bytes: Vec<u8>,
    /// Bytes already handed to the socket (front of the queue only).
    pub off: usize,
}

impl Out {
    pub fn new(kind: Kind, key: bool, bytes: Vec<u8>) -> Self {
        Out {
            kind,
            key,
            bytes,
            off: 0,
        }
    }
    fn remaining(&self) -> usize {
        self.bytes.len() - self.off
    }
}

pub const LIMIT: usize = 8 * 1024 * 1024;

pub struct SinkQueue {
    pub q: VecDeque<Out>,
    pub total: usize,
}

impl Default for SinkQueue {
    fn default() -> Self {
        SinkQueue {
            q: VecDeque::new(),
            total: 0,
        }
    }
}

impl SinkQueue {
    pub fn push(&mut self, o: Out) {
        self.total += o.remaining();
        self.q.push_back(o);
    }

    pub fn prepend(&mut self, o: Out) {
        self.total += o.remaining();
        self.q.push_front(o);
    }

    pub fn clear(&mut self) {
        self.q.clear();
        self.total = 0;
    }

    pub fn has_c(&self) -> bool {
        self.q.iter().any(|o| o.kind == Kind::C)
    }

    pub fn has_h(&self) -> bool {
        self.q.iter().any(|o| o.kind == Kind::H)
    }

    pub fn has_key(&self) -> bool {
        self.q.iter().any(|o| o.kind == Kind::F && o.key)
    }

    /// If more than 8 MB is waiting, drop frames until a keyframe that fits.
    pub fn trim(&mut self) {
        while self.total > LIMIT {
            let mut suffix = 0usize;
            let mut idx: Option<usize> = None;
            for (i, o) in self.q.iter().enumerate().rev() {
                suffix += o.remaining();
                if o.kind == Kind::F && o.key && suffix <= LIMIT {
                    idx = Some(i);
                }
            }
            if let Some(i) = idx {
                for _ in 0..i {
                    let o = self.q.pop_front().unwrap();
                    self.total -= o.remaining();
                }
                break;
            }
            if self.q.len() <= 1 {
                break; // a single message that cannot fit: nothing else to drop
            }
            let o = self.q.pop_front().unwrap();
            self.total -= o.remaining();
        }
    }
}

fn framed(t: u8, body: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(5 + body.len());
    v.push(t);
    v.extend_from_slice(&(body.len() as u32).to_be_bytes());
    v.extend_from_slice(body);
    v
}

/// `H` body: JSON header. Sent once per recorder connection, first.
pub fn h_msg(camera: &str, epoch: i64, width: u32, height: u32) -> Out {
    let json = format!(
        "{{\"camera\":\"{}\",\"epoch\":{},\"width\":{},\"height\":{}}}",
        camera, epoch, width, height
    );
    Out::new(Kind::H, false, framed(b'H', json.as_bytes()))
}

/// `C` body: 2-byte len + SPS, 2-byte len + PPS.
pub fn c_msg(sps: &[u8], pps: &[u8]) -> Out {
    let mut body = Vec::with_capacity(4 + sps.len() + pps.len());
    body.extend_from_slice(&(sps.len() as u16).to_be_bytes());
    body.extend_from_slice(sps);
    body.extend_from_slice(&(pps.len() as u16).to_be_bytes());
    body.extend_from_slice(pps);
    Out::new(Kind::C, false, framed(b'C', &body))
}

/// `F` body: flags, 8-byte PTS, then NALs each with a 4-byte length.
pub fn f_msg(key: bool, pts: u64, nals: &[Vec<u8>]) -> Out {
    let mut body = Vec::new();
    body.push(if key { 1 } else { 0 });
    body.extend_from_slice(&pts.to_be_bytes());
    for n in nals {
        body.extend_from_slice(&(n.len() as u32).to_be_bytes());
        body.extend_from_slice(n);
    }
    Out::new(Kind::F, key, framed(b'F', &body))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(key: bool, size: usize) -> Out {
        // total size bytes: 1 type + 4 len + 1 flag + 8 pts + (4 + n) per nal
        let mut nals = vec![vec![0x21u8; size.saturating_sub(18)]];
        if nals[0].is_empty() {
            nals = vec![vec![0x21u8]];
        }
        f_msg(key, 5, &nals)
    }

    #[test]
    fn message_shapes() {
        let h = h_msg("cam1", 1700000000123, 640, 480);
        let s = String::from_utf8(h.bytes[5..].to_vec()).unwrap();
        assert_eq!(
            s,
            "{\"camera\":\"cam1\",\"epoch\":1700000000123,\"width\":640,\"height\":480}"
        );
        assert_eq!(h.bytes[0], b'H');
        assert_eq!(
            u32::from_be_bytes([h.bytes[1], h.bytes[2], h.bytes[3], h.bytes[4]]) as usize,
            s.len()
        );

        let c = c_msg(&[0x67, 0xAA], &[0x68, 0xBB]);
        assert_eq!(c.bytes[0], b'C');
        assert_eq!(
            &c.bytes[5..],
            &[0x00, 0x02, 0x67, 0xAA, 0x00, 0x02, 0x68, 0xBB]
        );

        let fl = f_msg(true, 0x0102030405060708, &[vec![0x41, 0x02], vec![0x03]]);
        assert_eq!(fl.bytes[0], b'F');
        let b = &fl.bytes[5..];
        assert_eq!(b[0], 1);
        assert_eq!(&b[1..9], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&b[9..], &[0, 0, 0, 2, 0x41, 0x02, 0, 0, 0, 1, 0x03]);
    }

    #[test]
    fn trim_to_keyframe() {
        let big = LIMIT / 4 + 1;
        let mut q = SinkQueue::default();
        q.push(f(false, big));
        q.push(f(false, big));
        q.push(f(true, big)); // key, fits with itself+one after
        q.push(f(false, big));
        assert!(q.total > LIMIT);
        q.trim();
        // kept from the keyframe onward: key + 1 non-key
        assert_eq!(q.q.len(), 2);
        assert_eq!(q.q[0].kind, Kind::F);
        assert!(q.q[0].key);
        assert!(q.total <= LIMIT);
    }

    #[test]
    fn trim_no_key_drops_front() {
        let big = LIMIT / 2 + 1;
        let mut q = SinkQueue::default();
        q.push(f(false, big));
        q.push(f(false, big));
        q.push(f(false, 100));
        q.trim();
        assert!(q.total <= LIMIT);
        assert_eq!(q.q.len(), 2); // oldest dropped, remainder fits
    }

    #[test]
    fn trim_single_oversized_keeps_it() {
        let mut q = SinkQueue::default();
        q.push(f(true, LIMIT + 10));
        q.trim();
        assert_eq!(q.q.len(), 1);
    }
}
