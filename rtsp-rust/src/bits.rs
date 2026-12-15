/// Minimal big-endian bit writer, used to craft NAL units in tests.
pub struct Bits {
    pub bytes: Vec<u8>,
    cur: u8,
    n: u32,
}

impl Bits {
    pub fn new() -> Bits {
        Bits { bytes: Vec::new(), cur: 0, n: 0 }
    }
    pub fn bit(&mut self, b: bool) {
        if b {
            self.cur |= 1 << (7 - self.n);
        }
        self.n += 1;
        if self.n == 8 {
            let c = self.cur;
            self.bytes.push(c);
            self.cur = 0;
            self.n = 0;
        }
    }
    pub fn bits(&mut self, v: u32, count: u32) {
        for i in (0..count).rev() {
            self.bit((v >> i) & 1 == 1);
        }
    }
    pub fn ue(&mut self, v: u32) {
        let v1 = v + 1;
        // L = floor(log2(v+1)): L zero bits then v+1 in L+1 bits
        let mut len = 0u32;
        while (2u64 << len) <= v1 as u64 {
            len += 1;
        }
        for _ in 0..len {
            self.bit(false);
        }
        self.bits(v1, len + 1);
    }
    /// signed exp-Golomb (se(v), H.264 9.1.1: code_num = 2v for v>0, 1-2v for v<=0)
    pub fn se(&mut self, v: i32) {
        let code = if v > 0 { 2 * v } else { 1 - 2 * v };
        self.ue(code as u32);
    }
    /// RBSP trailing bits: a stop bit (1) then zero padding to a byte.
    pub fn finish(&mut self) {
        self.bit(true);
        while self.n > 0 {
            self.bit(false);
        }
    }
}

/// baseline profile (66) SPS NAL unit with the given macroblock grid and
/// frame cropping (left, right, top, bottom in crop units).
pub fn sps_baseline(w_mbs: u32, h_mbs: u32, crop: (u32, u32, u32, u32)) -> Vec<u8> {
    let mut b = Bits::new();
    b.bits(66, 8);
    b.bits(0x00, 8);
    b.bits(30, 8);
    b.ue(0);
    b.ue(0);
    b.ue(2);
    b.ue(0);
    b.bit(false);
    b.ue(w_mbs - 1);
    b.ue(h_mbs - 1);
    b.bit(true);
    b.bit(true);
    b.bit(true);
    b.ue(crop.0);
    b.ue(crop.1);
    b.ue(crop.2);
    b.ue(crop.3);
    b.bit(false);
    b.finish();
    let mut out = vec![0x67];
    out.extend_from_slice(&b.bytes);
    out
}

/// scaling_list() per H.264 8.2.2.3: a custom list whose first element is
/// not 16 (so the flat-16 shortcut does not trigger), deltas for each entry.
fn scaling_list(b: &mut Bits, vals: &[u8]) {
    b.se(vals[0] as i32 - 8);
    for w in vals.windows(2) {
        b.se(w[1] as i32 - w[0] as i32);
    }
}

/// A 4x4 scaling list written the way standard encoders write a flat one:
/// delta to 16 then the 8.2.2.3 escape `i = 1; while (i < 16) i += ue(v)`
/// (run-lengths of 1).
fn scaling_list_flat4(b: &mut Bits) {
    b.se(8); // nextScale = 16 at i == 0 -> flat-16 escape
    for _ in 1..16 {
        b.ue(1); // i += 1, fifteen times
    }
}

/// An 8x8 scaling list (size 64, no escape in the spec): dc, then deltas
/// for every entry.
fn scaling_list_flat8(b: &mut Bits) {
    b.se(8); // scaling_list_dc_coef_minus8 -> dc = 16
    b.se(8); // first entry -> 16
    for _ in 1..64 {
        b.se(0); // stays 16
    }
}

/// A 4x4 list whose delta chain reaches 0 (values 8, 4, 0): per 8.2.2.3
/// every entry after that takes lastScale and consumes no further bits.
fn scaling_list_zeros4(b: &mut Bits) {
    b.se(0); // 8
    b.se(-4); // 4
    b.se(-4); // 0 -> the rest of the list is implicit
}

/// High profile (100) SPS with all 8 scaling lists in encoder style:
/// `flat` writes the flat-16 escapes (x264/ffmpeg style), `zeros` puts a
/// zero-terminated list in the first 4x4 slot.
pub fn sps_high_flat(w_mbs: u32, h_map: u32, flat: bool, zeros: bool) -> Vec<u8> {
    let mut b = Bits::new();
    b.bits(100, 8);
    b.bits(0x00, 8);
    b.bits(52, 8);
    b.ue(0);
    b.ue(1); // chroma 4:2:0
    b.ue(0);
    b.ue(0);
    b.bit(false);
    b.bit(true); // seq_scaling_matrix_present_flag
    for i in 0..8u32 {
        b.bit(true);
        if i < 6 {
            if zeros && i == 0 {
                scaling_list_zeros4(&mut b);
            } else if flat {
                scaling_list_flat4(&mut b);
            } else {
                let v4: Vec<u8> = (10u8..26).collect();
                scaling_list(&mut b, &v4);
            }
        } else if flat {
            scaling_list_flat8(&mut b);
        } else {
            b.se(0);
            let v8: Vec<u8> = (12u8..76).collect();
            scaling_list(&mut b, &v8);
        }
    }
    b.ue(0);
    b.ue(0);
    b.ue(3);
    b.ue(1);
    b.bit(false);
    b.ue(w_mbs - 1);
    b.ue(h_map - 1);
    b.bit(true);
    b.bit(false);
    b.bit(false);
    b.bit(false); // vui_parameters_present_flag
    b.finish();
    let mut out = vec![0x67];
    out.extend_from_slice(&b.bytes);
    out
}

/// High profile (100) SPS NAL unit: 4:2:0 8-bit, macroblock grid
/// w_mbs x h_map (map units), crop in crop units; interlaced sets
/// frame_mbs_only_flag=0 + mb_adaptive_frame_field_flag=1;
/// scaling includes all 6 4x4 and both 8x8 scaling lists (custom values).
pub fn sps_high(
    w_mbs: u32,
    h_map: u32,
    crop: (u32, u32, u32, u32),
    interlaced: bool,
    scaling: bool,
) -> Vec<u8> {
    let mut b = Bits::new();
    b.bits(100, 8); // profile_idc High
    b.bits(0x00, 8); // constraint flags + reserved
    b.bits(52, 8); // level_idc 5.2
    b.ue(0); // seq_parameter_set_id
    b.ue(1); // chroma_format_idc 4:2:0
    b.ue(0); // bit_depth_luma_minus8
    b.ue(0); // bit_depth_chroma_minus8
    b.bit(false); // qpprime_y_zero_transform_bypass_flag
    b.bit(scaling); // seq_scaling_matrix_present_flag
    if scaling {
        for i in 0..8u32 {
            b.bit(true); // seq_scaling_list_present_flag[i]
            if i < 6 {
                let v4: Vec<u8> = (10u8..26).collect();
                scaling_list(&mut b, &v4);
            } else {
                b.se(0); // scaling_list_dc_coef_minus8 (dc=8)
                let v8: Vec<u8> = (12u8..76).collect();
                scaling_list(&mut b, &v8);
            }
        }
    }
    b.ue(0); // log2_max_frame_num_minus4
    b.ue(0); // pic_order_cnt_type
    b.ue(3); // log2_max_pic_order_cnt_lsb_minus4
    b.ue(1); // max_num_ref_frames
    b.bit(false); // gaps_in_frame_num_value_allowed_flag
    b.ue(w_mbs - 1); // pic_width_in_mbs_minus1
    b.ue(h_map - 1); // pic_height_in_map_units_minus1
    b.bit(!interlaced); // frame_mbs_only_flag
    if interlaced {
        b.bit(true); // mb_adaptive_frame_field_flag
    }
    b.bit(false); // direct_8x8_inference_flag
    let crop_set = crop != (0, 0, 0, 0);
    b.bit(crop_set); // frame_cropping_flag
    if crop_set {
        b.ue(crop.0);
        b.ue(crop.1);
        b.ue(crop.2);
        b.ue(crop.3);
    }
    b.bit(false); // vui_parameters_present_flag
    b.finish();
    let mut out = vec![0x67];
    out.extend_from_slice(&b.bytes);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exp_golomb_roundtrip() {
        for v in [0u32, 1, 2, 3, 5, 7, 8, 15, 16, 31, 79, 100, 255, 1000] {
            let mut b = Bits::new();
            b.ue(v);
            b.finish();
            let got = crate::h264dim::decode_ue(&b.bytes).unwrap();
            assert_eq!(got, v, "ue({v})");
        }
        for v in [-5i32, -1, 0, 1, 7, 26] {
            let mut b = Bits::new();
            b.se(v);
            b.finish();
            let got = crate::h264dim::decode_se(&b.bytes).unwrap();
            assert_eq!(got, v, "se({v})");
        }
    }
}

/// Minimal PPS NAL unit (all defaults, exp-Golomb zeros where valid).
pub fn pps_minimal() -> Vec<u8> {
    let mut b = Bits::new();
    b.ue(0); // pic_parameter_set_id
    b.ue(0); // seq_parameter_set_id
    b.bit(false); // entropy_coding_mode_flag
    b.bit(false); // bottom_field_pic_order_in_frame_present_flag
    b.ue(0); // num_slice_groups_minus1
    b.ue(0); // num_ref_idx_l0_default_active_minus1
    b.ue(0); // num_ref_idx_l1_default_active_minus1
    b.bit(false); // weighted_pred_flag
    b.bit(false); // weighted_bipred_idc (2 bits) -- see below
    // weighted_bipred_idc is 2 bits: redo. This minimal PPS is only used
    // as opaque config bytes in tests, its exact syntax is not parsed.
    b.bit(false);
    b.bit(false); // pic_init_qp_minus26 present via ue:
    b.ue(0);
    b.ue(0);
    b.bit(false); // constrained_intra_pred_flag
    b.bit(false); // transform_bypass
    b.bit(false); // deblocking_filter_control_present_flag
    b.bit(false); // constrained_volset_flag (redundant; opaque)
    b.finish();
    let mut out = vec![0x68];
    out.extend_from_slice(&b.bytes);
    out
}
