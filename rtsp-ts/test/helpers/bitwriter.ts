// MSB-first bit writer with Exp-Golomb codes, used to encode SPS test vectors.

export class BitWriter {
  private bits: number[] = [];

  u(value: number, bits: number): void {
    for (let i = bits - 1; i >= 0; i--) this.bits.push((value >>> i) & 1);
  }

  u1(v: number): void {
    this.bits.push(v & 1);
  }

  ue(v: number): void {
    const n = v + 1;
    const L = 32 - Math.clz32(n);
    this.u(0, L - 1);
    this.u(n, L);
  }

  se(v: number): void {
    this.ue(v > 0 ? 2 * v - 1 : -2 * v);
  }

  toBytes(): Buffer {
    const out = Buffer.alloc(Math.ceil(this.bits.length / 8));
    for (let i = 0; i < this.bits.length; i++) {
      if (this.bits[i]) out[i >> 3] |= 0x80 >>> (i & 7);
    }
    return out;
  }
}

export interface SpsOptions {
  profileIdc: number;
  levelIdc: number;
  spsId: number;
  chromaFormatIdc?: number; // only for High-family profiles
  scalingMatrixPresent?: boolean; // High-family: present flag + 8 empty lists
  log2MaxFrameNumMinus4: number;
  ppsId: number;
  frameMbsOnly: boolean;
  picWidthInMbs: number;
  picHeightInMapUnits: number;
  crop?: [left: number, right: number, top: number, bottom: number];
}

const HIGH_FAMILY = [100, 110, 122, 244, 44, 83, 86, 118];

export function encodeSps(o: SpsOptions): Buffer {
  const bw = new BitWriter();
  const high = HIGH_FAMILY.includes(o.profileIdc);
  bw.u(o.profileIdc, 8);
  bw.u(0, 8); // constraint flags + reserved
  bw.u(o.levelIdc, 8);
  bw.ue(o.spsId);
  let chroma = 1;
  if (high) {
    chroma = o.chromaFormatIdc ?? 1;
    bw.ue(chroma);
    if (chroma === 3) bw.u1(0); // separate_colour_plane_flag
    bw.ue(0); // bit_depth_luma_minus8
    bw.ue(0); // bit_depth_chroma_minus8
    bw.u1(0); // qpprime_y_zero_transform_bypass_flag
    bw.u1(o.scalingMatrixPresent ? 1 : 0);
    if (o.scalingMatrixPresent) {
      const count = chroma === 3 ? 12 : 8;
      for (let i = 0; i < count; i++) bw.u1(0); // no scaling lists
    }
  }
  bw.ue(0); // pic_order_cnt_type
  bw.ue(o.log2MaxFrameNumMinus4);
  bw.ue(o.ppsId);
  bw.ue(o.picWidthInMbs); // pic_width_in_mbs_minus1
  bw.ue(o.picHeightInMapUnits); // pic_height_in_map_units_minus1
  bw.u1(o.frameMbsOnly ? 1 : 0);
  if (!o.frameMbsOnly) bw.u1(0); // mb_adaptive_frame_field_flag
  if (high) bw.u1(1); // direct_8x8_inference_flag (present for High-family)
  bw.u1(o.crop ? 1 : 0);
  if (o.crop) {
    bw.ue(o.crop[0]);
    bw.ue(o.crop[1]);
    bw.ue(o.crop[2]);
    bw.ue(o.crop[3]);
  }
  bw.u1(0); // vui_parameters_present_flag
  const nal = Buffer.concat([Buffer.from([0x67]), bw.toBytes()]);
  return nal;
}

export function expectedDims(o: SpsOptions): { width: number; height: number } {
  const width0 = (o.picWidthInMbs + 1) * 16;
  const height0 = (o.frameMbsOnly ? 1 : 2) * (o.picHeightInMapUnits + 1) * 16;
  const chroma = o.chromaFormatIdc ?? 1;
  const subW = chroma === 0 ? 1 : chroma === 3 ? 4 : 2;
  const subH = chroma === 0 ? 1 : chroma === 2 ? 4 : 2;
  const crop = o.crop ?? [0, 0, 0, 0];
  return {
    width: width0 - (crop[0] + crop[1]) * subW,
    height: height0 - (crop[2] + crop[3]) * subH,
  };
}

export function encodePps(ppsId: number): Buffer {
  const bw = new BitWriter();
  bw.ue(ppsId);
  bw.ue(0); // seq_parameter_set_id
  bw.u1(0); // entropy_coding_mode_flag
  bw.u1(0); // bottom_field_pic_order_in_frame_present_flag
  bw.ue(0); // num_slice_groups_minus1
  bw.ue(0); // num_ref_idx_l0_default_active_minus1
  bw.ue(0); // num_ref_idx_l1_default_active_minus1
  bw.u1(0); // weighted_pred_flag
  bw.u(0, 2); // weighted_bipred_idc
  bw.se(0); // pic_init_qp_minus26
  bw.se(0); // pic_init_qs_minus26
  bw.se(0); // chroma_qp_index_offset
  bw.u1(1); // deblocking_filter_control_present_flag
  bw.u1(0); // constrained_intra_pred_flag
  bw.u1(0); // redundant_pic_cnt_present_flag
  return Buffer.concat([Buffer.from([0x68]), bw.toBytes()]);
}
