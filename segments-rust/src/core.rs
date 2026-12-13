//! The segment state machine, shared by the live connection path and by
//! journal replay during recovery, so both produce byte-identical segments.

pub const PTS_RATE: u64 = 90_000;
pub const SEG_MIN_TICKS: u64 = 180_000; // 2 s
pub const SEG_MAX_TICKS: u64 = 5_400_000; // 60 s
pub const PTS_JUMP_TICKS: u64 = 450_000; // 5 s
pub const DEFAULT_DUR: u64 = 3600; // one frame at 25 fps

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub sps: Vec<u8>,
    pub pps: Vec<u8>,
}

#[derive(Clone, Copy, Debug)]
pub struct Meta {
    pub pts: u64,
    pub key: bool,
    pub au_off: u64, // byte offset of the access unit (journal file)
    pub au_len: u64,
}

#[derive(Clone, Debug)]
pub struct Seg {
    pub first: u64,
    pub cfg: Config,
    pub metas: Vec<Meta>,
}

pub struct Core {
    pub epoch: u64,
    pub width: u32,
    pub height: u32,
    pub cfg: Option<Config>,
    pub cfg_dirty: bool,
    pub seg: Option<Seg>,
    pub last_pts: Option<u64>,
}

impl Core {
    pub fn new(epoch: u64, width: u32, height: u32) -> Core {
        Core {
            epoch,
            width,
            height,
            cfg: None,
            cfg_dirty: false,
            seg: None,
            last_pts: None,
        }
    }

    /// One frame of the stream. `recorded` is false when the frame's bytes
    /// could not be persisted (disk full), in which case it is not stored.
    /// Returns the segment closed by this frame, if any.
    pub fn frame(&mut self, pts: u64, key: bool, au_off: u64, au_len: u64, recorded: bool) -> Option<Seg> {
        let mut closed = None;
        if let Some(l) = self.last_pts {
            if pts <= l || pts - l > PTS_JUMP_TICKS {
                closed = self.seg.take();
            }
        }
        self.last_pts = Some(pts);
        if self.seg.is_none() && !self.cfg_dirty && key {
            self.cfg_dirty = false;
            self.seg = Some(Seg {
                first: pts,
                cfg: self.cfg.clone().unwrap(),
                metas: Vec::new(),
            });
        }
        if let Some(s) = self.seg.as_mut() {
            if key && pts - s.first >= SEG_MIN_TICKS {
                let old = self.seg.take().unwrap();
                closed = Some(old);
                self.seg = Some(Seg {
                    first: pts,
                    cfg: self.cfg.clone().unwrap(),
                    metas: Vec::new(),
                });
            } else if pts - s.first >= SEG_MAX_TICKS {
                let old = self.seg.take().unwrap();
                closed = Some(old);
                if key {
                    self.seg = Some(Seg {
                        first: pts,
                        cfg: self.cfg.clone().unwrap(),
                        metas: Vec::new(),
                    });
                }
            }
        }
        if recorded {
            if let Some(s) = self.seg.as_mut() {
                s.metas.push(Meta { pts, key, au_off, au_len });
            }
        }
        closed
    }

    /// A change of configuration. Returns the segment closed, if any.
    pub fn cfg_change(&mut self, c: Config) -> Option<Seg> {
        self.cfg = Some(c);
        self.cfg_dirty = true;
        self.seg.take()
    }

    pub fn take_seg(&mut self) -> Option<Seg> {
        self.seg.take()
    }

    /// Durations of the segment's samples: next pts minus this pts; the last
    /// frame takes the duration of the frame before it, or DEFAULT_DUR.
    pub fn durations(metas: &[Meta]) -> Vec<u32> {
        let n = metas.len();
        let mut d = Vec::with_capacity(n);
        for i in 0..n.saturating_sub(1) {
            d.push((metas[i + 1].pts - metas[i].pts) as u32);
        }
        let last = if n >= 2 {
            (metas[n - 1].pts - metas[n - 2].pts) as u32
        } else {
            DEFAULT_DUR as u32
        };
        d.push(last);
        d
    }

    /// File name for a segment: `<start>-<length>.mp4`.
    pub fn seg_name(&self, metas: &[Meta], durs: &[u32]) -> String {
        let first = metas[0].pts;
        let end = metas[metas.len() - 1].pts + durs[durs.len() - 1] as u64;
        let start = self.epoch + first / 90;
        let len_ms = (end - first) / 90;
        format!("{:013}-{}.mp4", start, len_ms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn core() -> Core {
        let mut c = Core::new(1000, 64, 64);
        c.cfg = Some(Config { sps: vec![1], pps: vec![2] });
        c
    }

    #[test]
    fn starts_only_on_keyframe() {
        let mut c = core();
        assert!(c.frame(0, false, 0, 10, true).is_none());
        assert!(c.seg.is_none());
        assert!(c.frame(3600, true, 10, 10, true).is_none());
        assert_eq!(c.seg.as_ref().unwrap().first, 3600);
        assert_eq!(c.seg.as_ref().unwrap().metas.len(), 1);
    }

    #[test]
    fn splits_on_keyframe_after_2s() {
        let mut c = core();
        c.frame(0, true, 0, 10, true);
        let mut pts = 3600;
        while pts < 144_000 {
            c.frame(pts, false, 0, 10, true);
            pts += 3600;
        }
        assert!(c.frame(144_000, true, 0, 10, true).is_none()); // 1.6s, not yet
        let closed = c.frame(288_000, true, 0, 10, true).unwrap(); // 3.2s >= 2s
        assert_eq!(closed.metas.len(), 41);
        assert_eq!(c.seg.as_ref().unwrap().first, 288_000);
        assert_eq!(c.seg.as_ref().unwrap().metas.len(), 1);
    }

    #[test]
    fn pts_rules_close() {
        let mut c = core();
        c.frame(0, true, 0, 10, true);
        c.frame(3600, false, 0, 10, true);
        // pts not greater: closes, frame dropped (not key)
        let closed = c.frame(3600, false, 0, 10, true).unwrap();
        assert_eq!(closed.metas.len(), 2);
        assert!(c.seg.is_none());
        // jump > 5s from last received pts (3600): new segment on keyframe
        let closed = c.frame(500_000, true, 0, 10, true);
        assert!(closed.is_none());
        assert_eq!(c.seg.as_ref().unwrap().first, 500_000);
    }

    #[test]
    fn cfg_change_closes_and_gates_until_key() {
        let mut c = core();
        c.frame(0, true, 0, 10, true);
        c.frame(3600, false, 0, 10, true);
        let closed = c.cfg_change(Config { sps: vec![9], pps: vec![8] }).unwrap();
        assert_eq!(closed.metas.len(), 2);
        // non-key dropped
        assert!(c.frame(7200, false, 0, 10, true).is_none());
        assert!(c.seg.is_none());
        assert!(c.frame(10_800, true, 0, 10, true).is_none());
        let s = c.seg.as_ref().unwrap();
        assert_eq!(s.first, 10_800);
        assert_eq!(s.cfg.sps, vec![9]);
    }

    #[test]
    fn max_60s_any_frame() {
        let mut c = core();
        c.frame(0, true, 0, 10, true);
        let closed = c.frame(5_400_000, false, 0, 10, true).unwrap();
        assert_eq!(closed.metas.len(), 1);
        assert!(c.seg.is_none());
    }

    #[test]
    fn durations_and_name() {
        let mut c = core();
        c.epoch = 1_700_000_000_000;
        let closed = {
            c.frame(0, true, 0, 10, true);
            c.frame(3600, false, 0, 10, true);
            c.take_seg().unwrap()
        };
        let d = Core::durations(&closed.metas);
        assert_eq!(d, vec![3600, 3600]);
        assert_eq!(c.seg_name(&closed.metas, &d), "1700000000000-80.mp4");
        // single frame: duration 3600 -> 40 ms
        c.frame(90_000, true, 0, 10, true);
        let s = c.take_seg().unwrap();
        let d = Core::durations(&s.metas);
        assert_eq!(d, vec![3600]);
        assert_eq!(c.seg_name(&s.metas, &d), "1700000001000-40.mp4");
    }
}
