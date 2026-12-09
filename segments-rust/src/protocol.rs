use serde_json::Value;

pub const MAX_BODY: usize = 4 * 1024 * 1024;

pub fn u16be(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}
pub fn u32be(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}
pub fn u64be(b: &[u8]) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[0..8]);
    u64::from_be_bytes(a)
}

#[derive(Clone)]
pub struct Hello {
    pub camera: String,
    pub epoch: u64,
    pub width: u64,
    pub height: u64,
}

pub fn camera_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 40
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub fn parse_hello(body: &[u8]) -> Option<Hello> {
    let v: Value = serde_json::from_slice(body).ok()?;
    let camera = v.get("camera")?.as_str()?;
    if !camera_ok(camera) {
        return None;
    }
    let epoch = v.get("epoch")?.as_u64()?;
    let width = v.get("width")?.as_u64()?;
    let height = v.get("height")?.as_u64()?;
    if width < 16 || width > 8192 || height < 16 || height > 8192 {
        return None;
    }
    Some(Hello {
        camera: camera.to_string(),
        epoch,
        width,
        height,
    })
}

#[derive(Clone, PartialEq, Eq)]
pub struct Cfg {
    pub sps: Vec<u8>,
    pub pps: Vec<u8>,
}

pub fn parse_cfg(body: &[u8]) -> Option<Cfg> {
    if body.len() < 4 {
        return None;
    }
    let l1 = u16be(&body[0..2]) as usize;
    if 2 + l1 + 2 > body.len() {
        return None;
    }
    let l2 = u16be(&body[2 + l1..4 + l1]) as usize;
    if 2 + l1 + 2 + l2 != body.len() {
        return None;
    }
    if l1 < 1 || l2 < 1 {
        return None;
    }
    Some(Cfg {
        sps: body[2..2 + l1].to_vec(),
        pps: body[4 + l1..].to_vec(),
    })
}

pub struct Frame {
    pub key: bool,
    pub pts: u64,
    /// access unit exactly as received (4-byte length + NAL for each NAL unit)
    pub au: Vec<u8>,
}

pub fn parse_frame(body: &[u8]) -> Option<Frame> {
    if body.len() < 9 + 5 {
        return None;
    }
    let flags = body[0];
    if flags & !1 != 0 {
        return None;
    }
    let pts = u64be(&body[1..9]);
    let mut p = 9usize;
    let mut nals = 0usize;
    while p < body.len() {
        if p + 4 > body.len() {
            return None;
        }
        let n = u32be(&body[p..p + 4]) as usize;
        if n == 0 || p + 4 + n > body.len() {
            return None;
        }
        p += 4 + n;
        nals += 1;
    }
    if nals == 0 {
        return None;
    }
    Some(Frame {
        key: flags & 1 != 0,
        pts,
        au: body[9..].to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_ok() {
        let h = parse_hello(br#"{"camera":"cam-1","epoch":1700000000000,"width":1920,"height":1080}"#).unwrap();
        assert_eq!(h.camera, "cam-1");
        assert_eq!(h.epoch, 1700000000000);
        assert_eq!(h.width, 1920);
    }

    #[test]
    fn hello_bad() {
        assert!(parse_hello(br#"{"camera":"CAM","epoch":0,"width":16,"height":16}"#).is_none()); // uppercase
        assert!(parse_hello(br#"{"camera":"","epoch":0,"width":16,"height":16}"#).is_none()); // empty
        assert!(parse_hello(br#"{"camera":"a_x","epoch":0,"width":16,"height":16}"#).is_none()); // underscore
        assert!(parse_hello(br#"{"camera":"a","epoch":-1,"width":16,"height":16}"#).is_none()); // negative epoch
        assert!(parse_hello(br#"{"camera":"a","epoch":0,"width":15,"height":16}"#).is_none()); // width low
        assert!(parse_hello(br#"{"camera":"a","epoch":0,"width":16,"height":8193}"#).is_none()); // height high
        assert!(parse_hello(br#"{"camera":"a","epoch":0.5,"width":16,"height":16}"#).is_none()); // float epoch
        assert!(parse_hello(b"not json").is_none());
        let long = format!(r#"{{"camera":"{}","epoch":0,"width":16,"height":16}}"#, "a".repeat(41));
        assert!(parse_hello(long.as_bytes()).is_none());
        let ok40 = format!(r#"{{"camera":"{}","epoch":0,"width":16,"height":16}}"#, "a".repeat(40));
        assert!(parse_hello(ok40.as_bytes()).is_some());
    }

    #[test]
    fn cfg_ok_bad() {
        let sps = [0x67u8, 0x42, 0x00, 0x1e, 0xab];
        let pps = [0x68u8, 0xce, 0x3c, 0x80];
        let mut body = Vec::new();
        body.extend((sps.len() as u16).to_be_bytes());
        body.extend(sps);
        body.extend((pps.len() as u16).to_be_bytes());
        body.extend(pps);
        let c = parse_cfg(&body).unwrap();
        assert_eq!(c.sps, sps);
        assert_eq!(c.pps, pps);
        let mut extra = body.clone();
        extra.push(0);
        assert!(parse_cfg(&extra).is_none()); // trailing bytes
        assert!(parse_cfg(&body[..3]).is_none());
        let mut trunc = vec![0, 10];
        trunc.extend(&sps);
        trunc.extend(&[0, 4]);
        trunc.extend(&pps[..2]);
        assert!(parse_cfg(&trunc).is_none());
    }

    #[test]
    fn frame_ok_bad() {
        let mut body = Vec::new();
        body.push(1);
        body.extend(12345u64.to_be_bytes());
        body.extend(3u32.to_be_bytes());
        body.extend([0x65, 1, 2]);
        let f = parse_frame(&body).unwrap();
        assert!(f.key);
        assert_eq!(f.pts, 12345);
        assert_eq!(f.au.len(), 7);
        body[0] = 2; // reserved flag bits set
        assert!(parse_frame(&body).is_none());
        body[0] = 0;
        // zero-length NAL
        let mut b2 = vec![0u8];
        b2.extend(7u64.to_be_bytes());
        b2.extend(0u32.to_be_bytes());
        b2.push(9);
        assert!(parse_frame(&b2).is_none());
        // truncated NAL length
        let mut b3 = vec![1u8];
        b3.extend(7u64.to_be_bytes());
        b3.extend([0, 0, 10]);
        b3.push(9);
        assert!(parse_frame(&b3).is_none());
        // no NALs at all
        let mut b4 = vec![1u8];
        b4.extend(7u64.to_be_bytes());
        assert!(parse_frame(&b4).is_none());
    }
}
