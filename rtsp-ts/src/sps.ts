// SPS frame-size parsing via h264-interp-utils (MIT).
import h264tools from 'h264-interp-utils';

export interface FrameSize {
  width: number;
  height: number;
}

// nal: an SPS NAL unit (starting with the NAL header byte, emulation-prevention bytes intact).
export function spsFrameSize(nal: Buffer): FrameSize | null {
  const cands: Uint8Array[] = [new Uint8Array(nal)];
  if (nal.length > 1) cands.push(new Uint8Array(nal.subarray(1)));
  for (const c of cands) {
    let sps;
    try {
      sps = new h264tools.SPS(c);
    } catch {
      continue;
    }
    if (!sps.success) continue;
    let w: number = sps.picWidth;
    let h: number = sps.picHeight;
    const cr = sps.cropRect;
    if (cr && cr.width > 0 && cr.height > 0) {
      w = cr.width;
      h = cr.height;
    }
    if (w > 0 && h > 0) return { width: w, height: h };
  }
  return null;
}
