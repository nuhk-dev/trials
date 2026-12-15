//! The segment state machine, shared by the live connection path and by
//! journal replay during recovery, so both produce byte-identical segments.

pub const PTS_RATE: u64 = 90_000;
pub const SEG_MIN_TICKS: u64 = 2 * PTS_RATE; // 2 s
pub const SEG_MAX_TICKS: u64 = 60 * PTS_RATE; // 60 s
pub const PTS_JUMP_TICKS: u64 = 5 * PTS_RATE; // 5 s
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
    /// PTS of the frame that closed this segment, when that frame continues
    /// the same timeline (the 2 s keyframe cut and the 60 s cap): the last
    /// sample's duration is then that frame's pts difference. None for every
    /// other close (pts rule, config change, end of connection): the last
    /// sample takes the previous sample's duration.
    pub next_pts: Option<u64>,
}

pub struct Core {
    pub epoch: u64,
    pub width: u32,
    pub height: u32,
    pub cfg: Option<Config>,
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
        if self.seg.is_none() && key {
            let Some(cfg) = self.cfg.clone() else {
                return closed;
            };
            self.seg = Some(Seg {
                first: pts,
                cfg,
                metas: Vec::new(),
                next_pts: None,
            });
        }
        if let Some(s) = self.seg.as_mut() {
            if key && pts - s.first >= SEG_MIN_TICKS {
                let mut old = self.seg.take().unwrap();
                old.next_pts = Some(pts); // the cutting frame continues the timeline
                closed = Some(old);
                let cfg = self.cfg.clone().unwrap();
                self.seg = Some(Seg {
                    first: pts,
                    cfg,
                    metas: Vec::new(),
                    next_pts: None,
                });
            } else if pts - s.first >= SEG_MAX_TICKS {
                let mut old = self.seg.take().unwrap();
                old.next_pts = Some(pts);
                closed = Some(old);
                if key {
                    let cfg = self.cfg.clone().unwrap();
                    self.seg = Some(Seg {
                        first: pts,
                        cfg,
                        metas: Vec::new(),
                        next_pts: None,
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

    /// A change of configuration. Returns the segment closed, if any. The
    /// first keyframe after it starts the next segment (rule 1 gates the rest).
    pub fn cfg_change(&mut self, c: Config) -> Option<Seg> {
        self.cfg = Some(c);
        self.seg.take()
    }

    pub fn take_seg(&mut self) -> Option<Seg> {
        self.seg.take()
    }

    /// Durations of the segment's samples: next pts minus this pts. The last
    /// frame: the pts difference to the frame that closed the segment when it
    /// continues the timeline (`next_pts`), else the duration of the frame
    /// before it, or DEFAULT_DUR.
    pub fn durations(metas: &[Meta], next_pts: Option<u64>) -> Vec<u32> {
        let n = metas.len();
        let mut d = Vec::with_capacity(n);
        for i in 0..n.saturating_sub(1) {
            d.push((metas[i + 1].pts - metas[i].pts) as u32);
        }
        let last = match next_pts {
            Some(np) if np > metas[n - 1].pts && np - metas[n - 1].pts <= PTS_JUMP_TICKS => {
                (np - metas[n - 1].pts) as u32
            }
            _ => {
                if n >= 2 {
                    (metas[n - 1].pts - metas[n - 2].pts) as u32
                } else {
                    DEFAULT_DUR as u32
                }
            }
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
        let d = Core::durations(&closed.metas, closed.next_pts);
        assert_eq!(d, vec![3600, 3600]);
        assert_eq!(c.seg_name(&closed.metas, &d), "1700000000000-80.mp4");
        // single frame: duration 3600 -> 40 ms
        c.frame(90_000, true, 0, 10, true);
        let s = c.take_seg().unwrap();
        let d = Core::durations(&s.metas, s.next_pts);
        assert_eq!(d, vec![3600]);
        assert_eq!(c.seg_name(&s.metas, &d), "1700000001000-40.mp4");
    }

    #[test]
    fn cut_at_keyframe_last_duration_is_gap_to_next() {
        // pts steps vary; the segment is cut by a keyframe >= 2 s in: the
        // last sample's duration is the pts difference to that keyframe.
        let mut c = core();
        c.frame(0, true, 0, 10, true);
        c.frame(3000, false, 0, 10, true);
        c.frame(7503, false, 0, 10, true);
        let closed = c.frame(181_000, true, 0, 10, true).unwrap(); // keyframe >= 2 s in
        let d = Core::durations(&closed.metas, closed.next_pts);
        assert_eq!(d, vec![3000, 4503, 173_497]);
        assert_eq!(closed.next_pts, Some(181_000));
    }

    #[test]
    fn pts_rule_close_last_duration_is_previous() {
        // pts does not increase: the last sample keeps the previous duration.
        let mut c = core();
        c.frame(0, true, 0, 10, true);
        c.frame(4500, false, 0, 10, true);
        let closed = c.frame(4500, true, 0, 10, true).unwrap();
        let d = Core::durations(&closed.metas, closed.next_pts);
        assert_eq!(d, vec![4500, 4500]);
    }
}
