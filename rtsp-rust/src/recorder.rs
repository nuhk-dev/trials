use crate::sink::Sink;
use std::sync::atomic::Ordering;

const MAX_PENDING: u64 = 8 * 1024 * 1024;

fn msg(t: u8, body: Vec<u8>) -> Vec<u8> {
    let mut v = Vec::with_capacity(5 + body.len());
    v.push(t);
    v.extend_from_slice(&(body.len() as u32).to_be_bytes());
    v.extend_from_slice(&body);
    v
}

pub fn build_h(camera: &str, epoch: i64, width: u32, height: u32) -> Vec<u8> {
    let j = serde_json::json!({
        "camera": camera,
        "epoch": epoch,
        "width": width,
        "height": height,
    });
    msg(b'H', j.to_string().into_bytes())
}

pub fn build_c(sps: &[u8], pps: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(4 + sps.len() + pps.len());
    body.extend_from_slice(&(sps.len() as u16).to_be_bytes());
    body.extend_from_slice(sps);
    body.extend_from_slice(&(pps.len() as u16).to_be_bytes());
    body.extend_from_slice(pps);
    msg(b'C', body)
}

pub fn build_f(key: bool, pts: u64, nals: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    body.push(if key { 1 } else { 0 });
    body.extend_from_slice(&pts.to_be_bytes());
    for n in nals {
        body.extend_from_slice(&(n.len() as u32).to_be_bytes());
        body.extend_from_slice(n);
    }
    msg(b'F', body)
}

/// Producer-side recorder policy for one camera session: nothing before
/// the first connection is up, then H, C on (re)connect and on
/// configuration change, frames from keyframes, drop over 8 MB pending
/// until a keyframe that fits.
pub struct Recorder {
    sink: Sink,
    camera: String,
    epoch: Option<i64>,
    sps: Option<Vec<u8>>,
    pps: Option<Vec<u8>>,
    dims: Option<(u32, u32)>,
    last_cfg: Option<(Vec<u8>, Vec<u8>)>,
    /// a recorder connection has been established at least once (the writer
    /// raises `resync` on every first successful connection); frames are
    /// dropped before that, so H, C and the keyframe all land on a live
    /// connection and never sit in a queue ahead of it
    conn_up: bool,
    h_sent: bool,
    need_key: bool,
    dropping: bool,
}

impl Recorder {
    pub fn new(sink: Sink, camera: String) -> Recorder {
        Recorder {
            sink,
            camera,
            epoch: None,
            sps: None,
            pps: None,
            dims: None,
            last_cfg: None,
            conn_up: false,
            h_sent: false,
            need_key: true,
            dropping: false,
        }
    }

    pub fn delivered(&self) -> bool {
        self.sink.delivered.load(Ordering::Relaxed)
    }

    pub fn set_sr(&mut self, epoch_ms: i64) {
        if self.epoch.is_none() {
            self.epoch = Some(epoch_ms);
        }
    }

    /// A new SPS: parse dimensions; a frame-size change closes and reopens
    /// the recorder connection (rule 2).
    pub fn set_sps(&mut self, sps: Vec<u8>) {
        if self.sps.as_deref() == Some(sps.as_slice()) {
            return;
        }
        let nd = crate::h264dim::dims(&sps);
        let size_change = match (self.dims, nd) {
            (Some(old), Some(new)) => old != new,
            (Some(_), None) => false,
            (None, _) => false,
        };
        self.sps = Some(sps);
        if let Some(d) = nd {
            self.dims = Some(d);
        }
        if size_change {
            self.reset_conn();
        }
    }

    pub fn set_pps(&mut self, pps: Vec<u8>) {
        if self.pps.as_deref() == Some(pps.as_slice()) {
            return;
        }
        self.pps = Some(pps);
    }

    fn reset_conn(&mut self) {
        self.sink.reset();
        self.h_sent = false;
        self.need_key = true;
        self.last_cfg = None;
        self.dropping = false;
    }

    pub fn submit(&mut self, key: bool, lost: bool, pts: u64, nals: Vec<Vec<u8>>) {
        if self.sink.resync.swap(false, Ordering::Relaxed) {
            self.conn_up = true;
            self.h_sent = false;
            self.need_key = true;
            self.last_cfg = None;
            self.dropping = false;
        }
        if !self.conn_up {
            return; // no recorder connection yet: the camera is read, frames drop
        }
        if lost {
            return;
        }
        if self.need_key && !key {
            return;
        }
        let (epoch, sps, pps) = match (&self.epoch, &self.sps, &self.pps) {
            (Some(e), Some(s), Some(p)) => (*e, s.clone(), p.clone()),
            _ => return, // nothing passes before the first SR / full config
        };
        let cfg_changed = self
            .last_cfg
            .as_ref()
            .map(|c| c.0 != sps || c.1 != pps)
            .unwrap_or(true);
        if !self.h_sent {
            let (w, h) = self.dims.unwrap_or((0, 0));
            self.sink.send(build_h(&self.camera, epoch, w, h));
            self.h_sent = true;
            self.sink.send(build_c(&sps, &pps));
            self.last_cfg = Some((sps, pps));
        } else if cfg_changed {
            self.sink.send(build_c(&sps, &pps));
            self.last_cfg = Some((sps, pps));
        }
        let f = build_f(key, pts, &nals);
        let sz = f.len() as u64;
        let p = self.sink.pending.load(Ordering::Relaxed);
        if p > MAX_PENDING {
            self.dropping = true;
        }
        if self.dropping {
            if key && p + sz <= MAX_PENDING {
                self.dropping = false;
            } else {
                return;
            }
        }
        self.sink.send(f);
        self.sink.delivered.store(true, Ordering::Relaxed);
        self.need_key = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn h_json_shape() {
        let m = build_h("cam-1", 1700000000000, 1920, 1080);
        assert_eq!(m[0], b'H');
        assert_eq!(&m[1..5], &[0, 0, 0, (m.len() - 5) as u8]);
        let j: serde_json::Value = serde_json::from_slice(&m[5..]).unwrap();
        assert_eq!(j["camera"], "cam-1");
        assert_eq!(j["epoch"], 1700000000000i64);
        assert_eq!(j["width"], 1920);
        assert_eq!(j["height"], 1080);
    }

    #[test]
    fn c_shape() {
        let m = build_c(&[0x67, 1, 2], &[0x68, 3]);
        assert_eq!(m[0], b'C');
        // body: 2+3 (SPS) + 2+2 (PPS) = 9
        assert_eq!(&m[1..5], &[0, 0, 0, 9]);
        assert_eq!(&m[5..], &[0, 3, 0x67, 1, 2, 0, 2, 0x68, 3]);
    }

    #[test]
    fn f_shape() {
        let m = build_f(true, 0x0102030405060708, &[vec![0x65, 9], vec![1, 2]]);
        assert_eq!(m[0], b'F');
        let l = u32::from_be_bytes([m[1], m[2], m[3], m[4]]) as usize;
        assert_eq!(l, m.len() - 5);
        assert_eq!(m[5], 1); // key flag
        assert_eq!(&m[6..14], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&m[14..18], &[0, 0, 0, 2]);
        assert_eq!(&m[18..20], &[0x65, 9]);
        assert_eq!(&m[20..24], &[0, 0, 0, 2]);
        assert_eq!(&m[24..], &[1, 2]);
    }

    #[test]
    fn f_nonkey_flags_zero() {
        let m = build_f(false, 5, &[vec![1]]);
        assert_eq!(m[5], 0);
    }
}
