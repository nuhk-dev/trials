//! H.264 (RFC 6184) helpers: emulation-prevention handling and SPS parsing
//! for the coded frame size after cropping.

/// Remove emulation-prevention bytes (`00 00 03` -> `00 00`).
pub fn remove_ep(n: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(n.len());
    let mut i = 0usize;
    while i < n.len() {
        if i + 2 < n.len() && n[i] == 0 && n[i + 1] == 0 && n[i + 2] == 3 {
            out.push(0);
            out.push(0);
            i += 3;
        } else {
            out.push(n[i]);
            i += 1;
        }
    }
    out
}

/// Add emulation-prevention bytes to an RBSP (used to build valid test NALs).
pub fn add_ep(rbsp: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(rbsp.len() + 8);
    let mut zeros = 0usize;
    for &b in rbsp {
        if zeros >= 2 && b <= 3 {
            out.push(3);
            zeros = 0;
        }
        out.push(b);
        if b == 0 {
            zeros += 1;
        } else {
            zeros = 0;
        }
    }
    out
}

pub struct BitReader<'a> {
    d: &'a [u8],
    pos: usize,
}

impl<'a> BitReader<'a> {
    pub fn new(d: &'a [u8]) -> Self {
        BitReader { d, pos: 0 }
    }
    pub fn u(&mut self, n: u32) -> Option<u32> {
        if n > 32 || self.pos + n as usize > self.d.len() * 8 {
            return None;
        }
        let mut v = 0u32;
        for i in 0..n {
            let bit = self.d[(self.pos + i as usize) / 8] >> (7 - (self.pos + i as usize) % 8) & 1;
            v = (v << 1) | bit as u32;
        }
        self.pos += n as usize;
        Some(v)
    }
    pub fn u1(&mut self) -> Option<u32> {
        self.u(1)
    }
    /// Unsigned Exp-Golomb.
    pub fn ue(&mut self) -> Option<u32> {
        let mut z = 0u32;
        while self.u1()? == 0 {
            z += 1;
            if z > 31 {
                return None;
            }
        }
        let v = self.u(z)?;
        Some((1u32 << z) - 1 + v)
    }
    /// Signed Exp-Golomb.
    pub fn se(&mut self) -> Option<i32> {
        let k = self.ue()?;
        Some(if k % 2 == 1 {
            ((k + 1) / 2) as i32
        } else {
            -((k / 2) as i32)
        })
    }
}

fn scaling_list(b: &mut BitReader, size: usize) -> Option<()> {
    let mut last: i32 = 8;
    let mut next: i32 = 8;
    for i in 0..size {
        if i != 0 {
            let d = b.se()?;
            if d != 0 {
                next = (last + d + 256) % 256;
            }
        }
        if next != 0 {
            last = next;
        }
    }
    Some(())
}

/// Width and height in pixels from a full SPS NAL unit, after cropping.
pub fn sps_dimensions(nal: &[u8]) -> Option<(u32, u32)> {
    if nal.len() < 4 {
        return None;
    }
    if nal[0] & 0x1F != 7 {
        return None;
    }
    let rbsp = remove_ep(&nal[1..]);
    let mut b = BitReader::new(&rbsp);
    let profile = b.u(8)?;
    b.u(8)?; // constraint flags
    b.u(8)?; // level_idc
    b.ue()?; // seq_parameter_set_id
    let mut chroma = 1u32;
    let mut sep_plane = false;
    const HIGH: [u32; 13] = [100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135];
    if HIGH.contains(&profile) {
        chroma = b.ue()?;
        if chroma == 3 {
            sep_plane = b.u1()? == 1;
        }
        b.ue()?; // bit_depth_luma_minus8
        b.ue()?; // bit_depth_chroma_minus8
        b.u1()?; // qpprime_yuv_transformed
        if b.u1()? == 1 {
            let n = if chroma == 3 { 12 } else { 8 };
            for i in 0..n {
                if b.u1()? == 1 {
                    scaling_list(&mut b, if i < 6 { 16 } else { 64 })?;
                }
            }
        }
    }
    b.ue()?; // log2_max_frame_num_minus4
    match b.ue()? {
        // pic_order_cnt_type
        0 => {
            b.ue()?;
        }
        1 => {
            b.u1()?;
            b.se()?;
            b.se()?;
            let n = b.ue()?;
            for _ in 0..n {
                b.se()?;
            }
        }
        _ => {}
    }
    b.ue()?; // max_num_ref_frames
    b.u1()?; // gaps_in_frame_num_value_allowed_flag
    let pw = b.ue()?; // pic_width_in_mbs_minus1
    let ph = b.ue()?; // pic_height_in_map_units_minus1
    let mbs_only = b.u1()?; // frame_mbs_only_flag
    if mbs_only == 0 {
        b.u1()?; // mb_adaptive_frame_field_flag
    }
    b.u1()?; // direct_8x8_inference_flag
    // frame_crop_*_offset are ue(v) (unsigned Exp-Golomb), H.264 7.3.2.1.1.1.
    let mut crop = [0i64; 4];
    if b.u1()? == 1 {
        crop = [
            b.ue()? as i64,
            b.ue()? as i64,
            b.ue()? as i64,
            b.ue()? as i64,
        ];
    }
    let mut w = (pw as i64 + 1) * 16;
    let mut h = (ph as i64 + 1) * 16 * (2 - mbs_only as i64);
    let unit_x: i64 = if chroma == 0 || chroma == 3 || sep_plane {
        1
    } else {
        2
    };
    // CropUnitY: ChromaArrayType==0 -> 2-frame_mbs_only_flag, else
    // SubHeightC*(2-frame_mbs_only_flag); SubHeightC is 2 for 4:2:0, 1 for
    // 4:2:2 and 4:4:4 (H.264 Table 6-1).
    let mbs_factor = 2 - mbs_only as i64;
    let unit_y: i64 = match chroma {
        0 | 3 => mbs_factor,
        1 => 2 * mbs_factor,
        _ => mbs_factor,
    };
    w -= (crop[0] + crop[2]) * unit_x;
    h -= (crop[1] + crop[3]) * unit_y;
    if w <= 0 || h <= 0 {
        return None;
    }
    Some((w as u32, h as u32))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct BW {
        v: Vec<u8>,
        cur: u8,
        n: u32,
    }
    impl BW {
        fn new() -> Self {
            BW {
                v: Vec::new(),
                cur: 0,
                n: 0,
            }
        }
        fn u(&mut self, bits: u32, val: u32) {
            for i in (0..bits).rev() {
                self.cur = (self.cur << 1) | ((val >> i) & 1) as u8;
                self.n += 1;
                if self.n == 8 {
                    self.v.push(self.cur);
                    self.cur = 0;
                    self.n = 0;
                }
            }
        }
        fn ue(&mut self, val: u32) {
            let v = val + 1;
            let mut bits = 0u32;
            let mut t = v;
            while t > 0 {
                bits += 1;
                t >>= 1;
            }
            self.u(bits - 1, 0);
            self.u(bits, v);
        }
        fn se(&mut self, val: i32) {
            self.ue(if val > 0 {
                2 * val as u32 - 1
            } else {
                (-2 * val) as u32
            });
        }
        fn done(mut self) -> Vec<u8> {
            if self.n > 0 {
                self.cur <<= 8 - self.n;
                self.v.push(self.cur);
            }
            self.v
        }
    }

    fn sps(profile: u32, pw_m1: u32, ph_m1: u32, crop: Option<[u32; 4]>) -> Vec<u8> {
        sps_full(profile, pw_m1, ph_m1, true, crop)
    }

    fn sps_full(
        profile: u32,
        pw_m1: u32,
        ph_m1: u32,
        mbs_only: bool,
        crop: Option<[u32; 4]>,
    ) -> Vec<u8> {
        let mut b = BW::new();
        b.u(8, profile);
        b.u(8, 0);
        b.u(8, 30);
        b.ue(0); // sps id
        if profile >= 100 {
            b.ue(1); // chroma 4:2:0
            b.ue(0); // bit_depth_luma_minus8
            b.ue(0); // bit_depth_chroma_minus8
            b.u(1, 0); // qpprime
            b.u(1, 0); // no scaling lists
        }
        b.ue(3); // log2_max_frame_num
        b.ue(0); // poc type 0
        b.ue(3); // log2_max_poc_lsb
        b.ue(1); // max_num_ref_frames
        b.u(1, 0); // gaps
        b.ue(pw_m1);
        b.ue(ph_m1);
        b.u(1, if mbs_only { 1 } else { 0 }); // frame_mbs_only
        if !mbs_only {
            b.u(1, 1); // mb_adaptive_frame_field_flag
        }
        b.u(1, 1); // direct_8x8
        // frame_crop_*_offset are ue(v), not se(v)
        match crop {
            None => b.u(1, 0),
            Some(c) => {
                b.u(1, 1);
                for v in c {
                    b.ue(v);
                }
            }
        }
        let mut nal = vec![0x67u8];
        nal.extend_from_slice(&add_ep(&b.done()));
        nal
    }

    #[test]
    fn baseline_no_crop() {
        let s = sps(66, 19, 14, None); // 20x15 MBs -> 320x240
        assert_eq!(sps_dimensions(&s), Some((320, 240)));
    }

    #[test]
    fn crop_reduces_size() {
        // crop left=1, top=2 -> -2 width, -4 height (4:2:0, progressive, crop unit 2)
        let s = sps(66, 19, 14, Some([1, 2, 0, 0]));
        assert_eq!(sps_dimensions(&s), Some((318, 236)));
    }

    #[test]
    fn high_profile_no_crop() {
        let s = sps(100, 119, 67, None); // 120x68 -> 1920x1088
        assert_eq!(sps_dimensions(&s), Some((1920, 1088)));
    }

    #[test]
    fn high_profile_with_scaling_lists() {
        let mut b = BW::new();
        b.u(8, 100);
        b.u(8, 0);
        b.u(8, 40);
        b.ue(0);
        b.ue(1); // chroma
        b.ue(0);
        b.ue(0);
        b.u(1, 0);
        b.u(1, 1); // seq_scaling_matrix_present
        for i in 0..8 {
            if i == 0 {
                b.u(1, 1);
                // 15 delta entries (all zero); the first entry is not in the bitstream
                for _ in 1..16 {
                    b.se(0);
                }
            } else {
                b.u(1, 0);
            }
        }
        b.ue(3);
        b.ue(0);
        b.ue(3);
        b.ue(1);
        b.u(1, 0);
        b.ue(79);
        b.ue(44);
        b.u(1, 1);
        b.u(1, 1);
        b.u(1, 1); // crop flag
        b.ue(2);
        b.ue(0);
        b.ue(1);
        b.ue(0);
        let mut nal = vec![0x67u8];
        nal.extend_from_slice(&b.done());
        // 80x45 -> 1280x720; crop (2+1)*2=6 width, 0 height -> 1274x720
        assert_eq!(sps_dimensions(&nal), Some((1274, 720)));
    }

    #[test]
    fn baseline_1280x720() {
        // 80x45 MBs, no crop
        let s = sps(66, 79, 44, None);
        assert_eq!(sps_dimensions(&s), Some((1280, 720)));
    }

    #[test]
    fn baseline_1920x1080_with_bottom_crop() {
        // A real 1080p SPS: 120x68 MBs -> coded 1920x1088; frame_crop_bottom
        // _offset=4 (ue!) removes 4*2=8 lines -> 1920x1080.
        let s = sps(66, 119, 67, Some([0, 0, 0, 4]));
        assert_eq!(sps_dimensions(&s), Some((1920, 1080)));
    }

    #[test]
    fn high_1920x1080_with_bottom_crop() {
        let s = sps(100, 119, 67, Some([0, 0, 0, 4]));
        assert_eq!(sps_dimensions(&s), Some((1920, 1080)));
    }

    #[test]
    fn high_2560x1440_no_crop() {
        let s = sps(100, 159, 89, None); // 160x90 MBs
        assert_eq!(sps_dimensions(&s), Some((2560, 1440)));
    }

    #[test]
    fn high_1920x1080_interlaced_with_crop() {
        // frame_mbs_only_flag=0: 34 map rows -> FrameHeightInMbs 68 -> coded
        // 1088 lines; CropUnitY = SubHeightC*2 = 4, bottom offset 2 -> 1080.
        let s = sps_full(100, 119, 33, false, Some([0, 0, 0, 2]));
        assert_eq!(sps_dimensions(&s), Some((1920, 1080)));
    }

    #[test]
    fn baseline_1366x768_with_right_crop() {
        // 86x48 MBs -> coded 1376x768; frame_crop_right_offset=5 (ue)
        // removes 5*2=10 columns -> 1366x768.
        let s = sps(66, 85, 47, Some([0, 0, 5, 0]));
        assert_eq!(sps_dimensions(&s), Some((1366, 768)));
    }

    #[test]
    fn baseline_640x480() {
        let s = sps(66, 39, 29, None);
        assert_eq!(sps_dimensions(&s), Some((640, 480)));
    }

    #[test]
    fn crops_are_unsigned() {
        // Regression: frame_crop_*_offset are ue(v). With the old se(v)
        // reading, bottom=4 decoded to -2 and 1080p came out as 1092.
        for profile in [66u32, 77, 100] {
            let s = sps(profile, 119, 67, Some([0, 0, 0, 4]));
            assert_eq!(sps_dimensions(&s), Some((1920, 1080)), "profile {}", profile);
        }
    }

    #[test]
    fn ep_roundtrip() {
        let r = vec![0u8, 0, 0, 1, 0, 0, 0, 0, 2];
        let e = add_ep(&r);
        assert_eq!(remove_ep(&e), r);
        assert_eq!(remove_ep(&[0, 0, 3, 0]), vec![0, 0, 0]);
    }

    #[test]
    fn bitreader_se() {
        let mut b = BW::new();
        b.se(0);
        b.se(3);
        b.se(-3);
        let d = b.done();
        let mut r = BitReader::new(&d);
        assert_eq!(r.se(), Some(0));
        assert_eq!(r.se(), Some(3));
        assert_eq!(r.se(), Some(-3));
    }
}
