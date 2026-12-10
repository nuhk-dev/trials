// H.264 SPS parsing (ITU-T Rec. H.264, 7.3.2.1.1): only what is needed for
// the coded frame size after cropping. VUI data sits after the fields we read,
// so it never needs to be parsed.

class BitReader {
  private pos = 0;
  private readonly b: Buffer;
  constructor(b: Buffer) {
    this.b = b;
  }

  bit(): number {
    const byte = this.b[this.pos >>> 3] ?? 0;
    const v = (byte >>> (7 - (this.pos & 7))) & 1;
    this.pos += 1;
    return v;
  }

  u(n: number): number {
    let v = 0;
    for (let i = 0; i < n; i++) v = (v << 1) | this.bit();
    return v;
  }

  ue(): number {
    let zeros = 0;
    while (this.bit() === 0) {
      zeros += 1;
      if (zeros > 32) throw new Error('bad exp-golomb');
    }
    if (zeros === 0) return 0;
    return 2 ** zeros - 1 + this.u(zeros);
  }

  se(): number {
    const k = this.ue();
    return k % 2 === 1 ? (k + 1) / 2 : -k / 2;
  }
}

// Remove emulation-prevention bytes (00 00 03 -> 00 00).
function rbsp(data: Buffer): Buffer {
  const out = Buffer.allocUnsafe(data.length);
  let j = 0;
  for (let i = 0; i < data.length; i++) {
    if (i + 2 < data.length && data[i] === 0 && data[i + 1] === 0 && data[i + 2] === 3) {
      out[j++] = 0;
      out[j++] = 0;
      i += 2;
    } else {
      out[j++] = data[i];
    }
  }
  return out.subarray(0, j);
}

function skipScalingList(br: BitReader, size: number): void {
  let last = 8;
  let next = 8;
  for (let j = 0; j < size; j++) {
    if (next !== 0) next = (last + br.se() + 256) % 256;
    if (next !== 0) last = next;
  }
}

const HIGH_PROFILES = new Set([100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135]);

export function parseSps(nal: Buffer): { width: number; height: number } | null {
  try {
    if (nal.length < 4) return null;
    const br = new BitReader(rbsp(nal.subarray(1)));
    const profile = br.u(8);
    br.u(8); // constraint flags
    br.u(8); // level
    br.ue(); // seq_parameter_set_id
    let chroma = 1;
    if (HIGH_PROFILES.has(profile)) {
      chroma = br.ue();
      if (chroma === 3) br.bit(); // separate_colour_plane_flag
      br.ue(); // bit_depth_luma_minus8
      br.ue(); // bit_depth_chroma_minus8
      br.bit(); // qpprime_y_zero_transform_bypass_flag
      if (br.bit()) {
        // seq_scaling_matrix_present_flag
        const n = chroma === 3 ? 12 : 8;
        for (let i = 0; i < n; i++) {
          if (br.bit()) skipScalingList(br, i < 6 ? 16 : 64);
        }
      }
    }
    br.ue(); // log2_max_frame_num_minus4
    const pocType = br.ue();
    if (pocType === 0) {
      br.ue(); // log2_max_pic_order_cnt_lsb_minus4
    } else if (pocType === 1) {
      br.bit(); // delta_pic_order_always_zero_flag
      br.se(); // offset_for_non_ref_pic
      br.se(); // offset_for_top_to_bottom_field
      const n = br.ue(); // num_ref_frames_in_pic_order_cnt_cycle
      for (let i = 0; i < n; i++) br.ue();
    }
    br.ue(); // max_num_ref_frames
    br.bit(); // gaps_in_frame_num_value_allowed_flag
    const width0 = (br.ue() + 1) * 16; // pic_width_in_mbs_minus1
    let height0 = (br.ue() + 1) * 16; // pic_height_in_map_units_minus1
    const mbsOnly = br.bit() === 1; // frame_mbs_only_flag
    if (!mbsOnly) br.bit(); // mb_adaptive_frame_field_flag
    if (!mbsOnly) height0 *= 2;
    br.bit(); // direct_8x8_inference_flag
    let cl = 0;
    let cr = 0;
    let ct = 0;
    let cb = 0;
    if (br.bit()) {
      cl = br.ue();
      cr = br.ue();
      ct = br.ue();
      cb = br.ue();
    }
    const sw = chroma === 3 ? 1 : chroma === 2 ? 2 : 2;
    const sh = chroma === 3 ? 1 : chroma === 2 ? 1 : 2;
    const width = width0 - (cl + cr) * sw;
    const height = height0 - (ct + cb) * sh * (mbsOnly ? 1 : 2);
    if (!Number.isFinite(width) || !Number.isFinite(height) || width <= 0 || height <= 0) return null;
    return { width, height };
  } catch {
    return null;
  }
}
