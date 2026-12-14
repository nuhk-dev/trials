// SPS parsing (H.264 7.3.2.1.1): frame size in pixels after cropping.
// sdp-transform covers SDP; for SPS bitstreams no suitable library was found
// (h264-interp-utils expects a non-standard input and is too permissive), so
// this is the standard field walk with a bit reader.

function stripEmulationPrevention(rbsp: Uint8Array): Uint8Array {
  const out = new Uint8Array(rbsp.length);
  let zeros = 0;
  let n = 0;
  for (const b of rbsp) {
    if (zeros === 2 && b === 3) {
      zeros = 0;
      continue;
    }
    out[n++] = b;
    zeros = b === 0 ? zeros + 1 : 0;
  }
  return out.subarray(0, n);
}

class BitReader {
  private pos = 0;
  eof = false;
  private data: Uint8Array;

  constructor(data: Uint8Array) {
    this.data = data;
  }

  u(n: number): number {
    let v = 0;
    for (let i = 0; i < n; i++) {
      const byte = Math.floor(this.pos / 8);
      if (byte >= this.data.length) {
        this.eof = true;
        return v;
      }
      v = v * 2 + ((this.data[byte] >>> (7 - (this.pos % 8))) & 1);
      this.pos++;
    }
    return v;
  }

  ue(): number {
    let zeros = 0;
    while (zeros < 32 && this.u(1) === 0) zeros++;
    if (this.eof) return 0;
    return (1 << zeros) - 1 + this.u(zeros);
  }

  se(): number {
    const k = this.ue();
    return k % 2 === 1 ? (k + 1) >> 1 : -k / 2;
  }
}

function scalingList(br: BitReader, size: number): void {
  let last = 8;
  let next = 8;
  for (let i = 0; i < size; i++) {
    if (next !== 0) {
      next = (last + br.se() + 256) % 256;
    }
    if (next !== 0) last = next;
  }
}

export interface FrameSize {
  width: number;
  height: number;
}

// nal: an SPS NAL unit starting with the NAL header byte.
export function spsFrameSize(nal: Buffer): FrameSize | null {
  if (nal.length < 4) return null;
  if ((nal[0] & 0x1f) !== 7) return null;
  try {
    const br = new BitReader(stripEmulationPrevention(nal.subarray(1)));
    const profile = br.u(8);
    br.u(8); // constraint_set flags, reserved_zero_2bits, reserved_zero_6bits
    br.u(8); // level_idc
    br.ue(); // seq_parameter_set_id
    const HIGH = [100, 110, 122, 244, 44, 83, 86, 118];
    let chroma = 1;
    if (HIGH.includes(profile)) {
      chroma = br.ue();
      if (chroma === 3) br.u(1); // separate_colour_plane_flag
      br.ue(); // bit_depth_luma_minus8
      br.ue(); // bit_depth_chroma_minus8
      br.u(1); // qpprime_y_zero_transform_bypass_flag
      if (br.u(1) === 1) {
        const count = chroma === 3 ? 12 : 8;
        for (let i = 0; i < count; i++) {
          if (br.u(1) === 1) scalingList(br, i < 6 ? 16 : 64);
        }
      }
    }
    const pocType = br.ue();
    if (pocType === 0) {
      br.ue(); // log2_max_frame_num_minus4
    } else if (pocType === 1) {
      br.u(1); // pic_order_cnt_cycle
      if (br.u(1) === 0) {
        br.se(); // offset_for_non_ref_pic
        br.se(); // offset_for_top_to_bottom_field
        const n = br.ue(); // num_ref_frames_in_pic_order_cnt_cycle
        for (let i = 0; i < n; i++) br.se();
      }
    }
    br.ue(); // pic_parameter_set_id
    const picWidthInMbs = br.ue();
    const picHeightInMapUnits = br.ue();
    const frameMbsOnly = br.u(1);
    if (frameMbsOnly === 0) br.u(1); // mb_adaptive_frame_field_flag
    if ([77, 88, 100, 110, 118, 122, 44, 83, 86].includes(profile)) br.u(1); // direct_8x8_inference_flag
    let left = 0;
    let right = 0;
    let top = 0;
    let bottom = 0;
    if (br.u(1) === 1) {
      left = br.ue();
      right = br.ue();
      top = br.ue();
      bottom = br.ue();
    }
    if (br.eof) return null;
    const width0 = (picWidthInMbs + 1) * 16;
    const height0 = (2 - frameMbsOnly) * (picHeightInMapUnits + 1) * 16;
    const subW = chroma === 0 ? 1 : chroma === 3 ? 1 : 2;
    const subH = chroma === 1 ? 2 : 1;
    const width = width0 - (left + right) * subW;
    const height = height0 - (top + bottom) * subH;
    if (width <= 0 || height <= 0) return null;
    return { width, height };
  } catch {
    return null;
  }
}
