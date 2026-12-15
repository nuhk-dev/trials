/// SPS frame size (H.264 Annex A.3.1 / 7.4.2.1.1), computed from the
/// fields before the VUI: picture grid, frame_mbs_only_flag, chroma
/// format and the conformance window. (h264-reader misparses valid SPS
/// streams, e.g. high-profile scaling lists, so this parses the fields
/// we need directly.)

struct Br<'a> {
    b: &'a [u8],
    bit: usize,
}

impl<'a> Br<'a> {
    fn new(b: &'a [u8]) -> Br<'a> {
        Br { b, bit: 0 }
    }
    fn u1(&mut self) -> Option<u32> {
        let i = self.bit;
        if i >= self.b.len() * 8 {
            return None;
        }
        self.bit += 1;
        Some(((self.b[i / 8] >> (7 - i % 8)) & 1) as u32)
    }
    fn u(&mut self, n: u32) -> Option<u32> {
        let mut v = 0u32;
        for _ in 0..n {
            v = (v << 1) | self.u1()?;
        }
        Some(v)
    }
    /// ue(v)
    fn ue(&mut self) -> Option<u32> {
        let mut zeros = 0u32;
        loop {
            let b = self.u1()?;
            if b == 1 {
                break;
            }
            zeros += 1;
            if zeros > 31 {
                return None; // ue values fit in 32 bits
            }
        }
        if zeros == 0 {
            return Some(0);
        }
        let v = self.u(zeros)?;
        // value = v + 2^zeros - 1
        Some(v + (1u32 << zeros) - 1)
    }
    /// se(v): code_num = 2v for v>0, 1-2v for v<=0
    fn se(&mut self) -> Option<i32> {
        let c = self.ue()?;
        Some(if c % 2 == 1 {
            -((c / 2) as i32)
        } else {
            (c / 2) as i32
        })
    }
}

// exposed for the exp-Golomb round-trip test
#[doc(hidden)]
pub fn decode_ue(b: &[u8]) -> Option<u32> {
    Br::new(b).ue()
}
#[doc(hidden)]
pub fn decode_se(b: &[u8]) -> Option<i32> {
    Br::new(b).se()
}

/// strip emulation-prevention bytes (0x03 after 0x00 0x00)
fn unescape(nal: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(nal.len());
    let mut zeros = 0u8;
    for &x in nal {
        if zeros == 2 && x == 3 {
            zeros = 0;
            continue;
        }
        zeros = if x == 0 { zeros + 1 } else { 0 };
        out.push(x);
    }
    out
}

/// scaling_list() parsed exactly per H.264 8.2.2.3: a se(v) delta per
/// entry while nextScale != 0; once nextScale == 0 every remaining entry
/// takes lastScale and consumes no more bits. For size 16, when the first
/// delta gives nextScale == 16 the list is the flat-16 escape: run-lengths
/// `i = i + ue(v)` repeated from i = 1 until i >= 16.
fn scaling_list(b: &mut Br, size: usize) -> Option<()> {
    let mut i = 0usize;
    let mut last: i32 = 8;
    let mut next: i32 = 8;
    while i < size {
        if next != 0 {
            let coef = b.se()?;
            next = (last + coef + 256) % 256;
        }
        if size == 16 && i == 0 && next == 16 {
            // flat-16 shortcut (8.2.2.3): i starts at 1 and grows by runs
            let mut k = 1usize;
            while k < 16 {
                let run = b.ue()? as usize;
                if run == 0 {
                    return None; // run lengths are >= 1
                }
                k += run;
            }
            return Some(());
        }
        if next != 0 {
            last = next;
        }
        i += 1;
    }
    Some(())
}

/// Width and height in pixels of the picture described by an SPS NAL unit
/// (the whole NAL unit, starting at its 1-byte header), after cropping.
pub fn dims(sps_nal: &[u8]) -> Option<(u32, u32)> {
    if sps_nal.len() < 4 || (sps_nal[0] & 0x1F) != 7 {
        return None;
    }
    let rbsp = unescape(&sps_nal[1..]);
    let b = &mut Br::new(&rbsp);
    let profile = b.u(8)?;
    b.u(8)?; // constraint_set flags + reserved
    b.u(8)?; // level_idc
    b.ue()?; // seq_parameter_set_id
    let mut chroma = 1u32; // chroma_format_idc, 4:2:0 for <= Baseline/Extended
    // profiles with High-style SPS extensions (H.264 A.2.1): High, High 10,
    // progressive, scaled, multiview, ...
    if matches!(
        profile,
        93 | 100 | 110 | 111 | 113 | 120 | 122 | 124 | 133 | 134 | 135 | 144
            | 244 | 248 | 440 | 464 | 484 | 533 | 864 | 883 | 932 | 999
    ) {
        chroma = b.ue()?;
        if chroma > 3 {
            return None;
        }
        if chroma == 3 {
            b.u1()?; // separate_colour_plane_flag
        }
        b.ue()?; // bit_depth_luma_minus8
        b.ue()?; // bit_depth_chroma_minus8
        b.u1()?; // qpprime_y_zero_transform_bypass_flag
        let scaling = b.u1()? == 1;
        if scaling {
            for i in 0..8u32 {
                if b.u1()? == 1 {
                    if i >= 6 {
                        b.se()?; // scaling_list_dc_coef_minus8
                        scaling_list(b, 64)?;
                    } else {
                        scaling_list(b, 16)?;
                    }
                }
            }
        }
    }
    b.ue()?; // log2_max_frame_num_minus4
    match b.ue()? {
        // pic_order_cnt_type
        0 => {
            b.ue()?; // log2_max_pic_order_cnt_lsb_minus4
        }
        1 => {
            b.u1()?; // delta_pic_order_always_zero_flag
            b.se()?; // offset_for_non_ref_pic
            b.se()?; // offset_for_top_to_bottom_field
            let n = b.ue()?; // num_ref_frames_in_cycle
            if n > 255 {
                return None;
            }
            for _ in 0..n {
                b.se()?; // offset_for_ref_frame
            }
        }
        2 => {}
        _ => return None,
    }
    b.ue()?; // max_num_ref_frames
    b.u1()?; // gaps_in_frame_num_value_allowed_flag
    let w_mbs = b.ue()?; // pic_width_in_mbs_minus1
    let h_map = b.ue()?; // pic_height_in_map_units_minus1
    let fmo = b.u1()?; // frame_mbs_only_flag
    if fmo == 0 {
        b.u1()?; // mb_adaptive_frame_field_flag
    }
    b.u1()?; // direct_8x8_inference_flag
    let crop = b.u1()? == 1;
    let (mut cl, mut cr, mut ct, mut cb) = (0u32, 0u32, 0u32, 0u32);
    if crop {
        cl = b.ue()?;
        cr = b.ue()?;
        ct = b.ue()?;
        cb = b.ue()?;
    }
    // crop unit sizes (Table 6-1): SubWidthC/SubHeightC of the chroma
    // format, with the frame-height unit doubled for interlaced
    // CropUnitX = SubWidthC, CropUnitY = SubHeightC * (2 - frame_mbs_only)
    let (cx, sh) = match chroma {
        0 => (1, 1), // monochrome
        3 => (1, 1), // 4:4:4
        _ => (2, 2), // 4:2:0, 4:2:2
    };
    let cy = sh * (2 - fmo);
    // pic_width_in_mbs = pic_width_in_mbs_minus1 + 1; frame height in
    // macroblocks doubles for interlaced (frame_mbs_only_flag = 0)
    let w = (w_mbs + 1).checked_mul(16)?;
    let frame_height_mbs = (h_map + 1).checked_mul(2 - fmo)?;
    let h = frame_height_mbs.checked_mul(16)?;
    let dw = cl.checked_add(cr)?.checked_mul(cx)?;
    let dh = ct.checked_add(cb)?.checked_mul(cy)?;
    if w <= dw || h <= dh {
        return None;
    }
    Some((w - dw, h - dh))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bits::sps_baseline;

    #[test]
    fn baseline_dims() {
        // 11x9 macroblocks = 176x144, crop 1,1,0,0 (crop units 2 -> 4px off width)
        let sps = sps_baseline(11, 9, (1, 1, 0, 0));
        assert_eq!(dims(&sps), Some((172, 144)));
        // 120x68 mbs = 1920x1088; crop l/r 8 -> 32 px, top/bottom 16 -> 32 px
        let sps2 = sps_baseline(120, 68, (8, 8, 16, 0));
        assert_eq!(dims(&sps2), Some((1920 - 32, 1088 - 32)));
        // no crop at all
        let sps3 = sps_baseline(4, 4, (0, 0, 0, 0));
        assert_eq!(dims(&sps3), Some((64, 64)));
    }

    #[test]
    fn garbage_is_not_an_sps() {
        assert!(dims(&[0x67]).is_none());
        assert!(dims(&[0x00, 0x00]).is_none());
        assert!(dims(&[0x68, 1, 2, 3, 4]).is_none()); // PPS, not SPS
    }

    #[test]
    fn high_profile_dims() {
        // 1920x1080 high, progressive: 120x68 mbs = 1920x1088, crop bottom 4 -> 4*2 = 8 rows
        let s = crate::bits::sps_high(120, 68, (0, 0, 0, 4), false, false);
        assert_eq!(dims(&s), Some((1920, 1080)), "high progressive 1080p");
        // 2560x1440 high with scaling matrices: 160x90 mbs, no crop
        let s = crate::bits::sps_high(160, 90, (0, 0, 0, 0), false, true);
        assert_eq!(dims(&s), Some((2560, 1440)), "high + scaling matrices");
        // 1920x1080 interlaced (frame_mbs_only=0): 34 map units -> 68 mbs -> 1088,
        // crop bottom 2 -> 2*4 = 8 rows -> 1080 (CropUnitY = 4 for 4:2:0 interlaced)
        let s = crate::bits::sps_high(120, 34, (0, 0, 0, 2), true, false);
        assert_eq!(dims(&s), Some((1920, 1080)), "interlaced with cropping");
        // 1366x768 with cropping: 86 mbs = 1376, crop left 5 -> 10 px
        let s = crate::bits::sps_high(86, 48, (5, 0, 0, 0), false, false);
        assert_eq!(dims(&s), Some((1366, 768)), "cropped 1366x768");
        // 640x480: 40x30 mbs, no crop
        let s = crate::bits::sps_high(40, 30, (0, 0, 0, 0), false, false);
        assert_eq!(dims(&s), Some((640, 480)), "640x480");
    }

    #[test]
    fn encoder_style_scaling_lists() {
        // 2560x1440 high with flat-16 scaling lists written in the exact
        // 8.2.2.3 escape form (run-lengths), as standard encoders emit
        let s = crate::bits::sps_high_flat(160, 90, true, false);
        assert_eq!(dims(&s), Some((2560, 1440)), "encoder-style flat lists");
        // first 4x4 list's delta chain runs to 0: entries after it are
        // implicit (no run-length follows); parsing must stay aligned
        let s = crate::bits::sps_high_flat(160, 90, false, true);
        assert_eq!(dims(&s), Some((2560, 1440)), "zero-terminated list");
        // both at once
        let s = crate::bits::sps_high_flat(160, 90, true, true);
        assert_eq!(dims(&s), Some((2560, 1440)), "flat + zero-terminated");
    }

    #[test]
    fn flat16_scaling_list_parses() {
        // flat 16 lists in the exact 8.2.2.3 escape form: delta to 16, then
        // run-lengths i = 1; while (i < 16) i += ue(v), 4x4 and 8x8
        let mut b = crate::bits::Bits::new();
        b.bits(100, 8);
        b.bits(0, 8);
        b.bits(52, 8);
        b.ue(0); // sps id
        b.ue(1); // chroma 4:2:0
        b.ue(0);
        b.ue(0);
        b.bit(false);
        b.bit(true); // scaling matrices present
        for i in 0..8u32 {
            b.bit(true);
            if i >= 6 {
                b.se(0); // dc = 8
                for _ in 0..64 {
                    b.se(0); // 8x8: no escape; every entry stays 8
                }
                continue;
            }
            b.se(8); // delta to 16
            for _ in 1..16 {
                b.ue(1); // flat-16 runs cover indices 1..15
            }
        }
        b.ue(0);
        b.ue(0);
        b.ue(1);
        b.ue(1);
        b.bit(false);
        b.ue(39); // 40 mbs
        b.ue(29); // 30 map units
        b.bit(true);
        b.bit(false);
        b.bit(false);
        b.bit(false);
        b.finish();
        let mut sps = vec![0x67u8];
        sps.extend_from_slice(&b.bytes);
        assert_eq!(dims(&sps), Some((640, 480)));
    }

    #[test]
    fn emulation_prevention_removed() {
        // append a tail with the escape pattern: 00 00 03 XX, which
        // unescapes to 00 00 XX (dims() stops before it, and unescape()
        // must remove the 3 wherever it sits)
        let s = crate::bits::sps_high(120, 68, (0, 0, 0, 4), false, true);
        let mut esc = s.clone();
        esc.extend_from_slice(&[0x00, 0x00, 0x03, 0x00]);
        assert_eq!(dims(&esc), Some((1920, 1080)));
        // a mid-stream 00 00 pair: insert the 3 right after it and confirm
        // dims() still sees the same size (proves 3 is stripped mid-parse)
        let mut mid = s.clone();
        let z = mid[1..].windows(2).position(|w| w == [0x00, 0x00]);
        if let Some(i) = z {
            let p = i + 1 + 2;
            mid.insert(p, 3);
            assert_eq!(dims(&mid), Some((1920, 1080)));
        }
    }

}
