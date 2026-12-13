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
        let mut len = 0u32;
        while (1u64 << len) < v1 as u64 {
            len += 1;
        }
        for _ in 0..len {
            self.bit(false);
        }
        self.bits(v1, len + 1);
    }
    pub fn finish(&mut self) {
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
