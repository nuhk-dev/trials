// Builders for tests: crafted SPS NALs, RTP/RTCP packets, interleaved frames.

import crypto from 'node:crypto';
import net from 'node:net';

export class BitWriter {
  private bits: number[] = [];

  u(n: number, v: number): this {
    for (let i = n - 1; i >= 0; i--) this.bits.push((v >>> i) & 1);
    return this;
  }

  bit(v: number): this {
    this.bits.push(v & 1);
    return this;
  }

  ue(v: number): this {
    const val = v + 1;
    const nbits = val.toString(2).length;
    this.u(nbits - 1, 0);
    this.u(nbits, val);
    return this;
  }

  se(v: number): this {
    return this.ue(v > 0 ? 2 * v - 1 : -2 * v);
  }

  bytes(): Buffer {
    while (this.bits.length % 8 !== 0) this.bits.push(0);
    const out = Buffer.alloc(this.bits.length / 8);
    for (let i = 0; i < this.bits.length; i++) {
      if (this.bits[i]) out[i >> 3] |= 1 << (7 - (i & 7));
    }
    return out;
  }
}

export interface SpsSpec {
  profile: number;
  high?: boolean; // use the high-profile field set
  scalingLists?: boolean; // with high: seq_scaling_matrix_present_flag
  widthInMbs: number;
  heightInMapUnits: number;
  mbsOnly?: boolean;
  crop?: { left?: number; right?: number; top?: number; bottom?: number };
}

export function makeSps(o: SpsSpec): Buffer {
  const w = new BitWriter();
  w.u(8, o.profile);
  w.u(8, 0); // constraint flags
  w.u(8, 40); // level
  w.ue(0); // seq_parameter_set_id
  if (o.high) {
    w.ue(1); // chroma_format_idc = 4:2:0
    w.ue(0); // bit_depth_luma_minus8
    w.ue(0); // bit_depth_chroma_minus8
    w.bit(0); // qpprime_y_zero_transform_bypass_flag
    w.bit(o.scalingLists ? 1 : 0); // seq_scaling_matrix_present_flag
    if (o.scalingLists) {
      w.bit(1); // seq_scaling_list_present_flag[0]
      const target = [16, 17, 18, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16];
      let last = 8;
      for (let j = 0; j < 16; j++) {
        w.se(target[j] - last);
        last = target[j];
      }
      for (let i = 1; i < 8; i++) w.bit(0);
    }
  }
  w.ue(3); // log2_max_frame_num_minus4
  w.ue(0); // pic_order_cnt_type
  w.ue(4); // log2_max_pic_order_cnt_lsb_minus4
  w.ue(2); // max_num_ref_frames
  w.bit(0); // gaps_in_frame_num_value_allowed_flag
  w.ue(o.widthInMbs - 1); // pic_width_in_mbs_minus1
  w.ue(o.heightInMapUnits - 1); // pic_height_in_map_units_minus1
  w.bit(o.mbsOnly === false ? 0 : 1); // frame_mbs_only_flag
  if (o.mbsOnly === false) w.bit(0); // mb_adaptive_frame_field_flag
  w.bit(1); // direct_8x8_inference_flag
  if (o.crop) {
    w.bit(1); // frame_cropping_flag
    w.ue(o.crop.left ?? 0);
    w.ue(o.crop.right ?? 0);
    w.ue(o.crop.top ?? 0);
    w.ue(o.crop.bottom ?? 0);
  } else {
    w.bit(0);
  }
  w.bit(0); // vui_parameters_present_flag
  return Buffer.concat([Buffer.from([0x67]), w.bytes()]); // NAL header: type 7
}

export function makePps(): Buffer {
  return Buffer.concat([Buffer.from([0x68, 0xce, 0x3c, 0x80])]); // header + arbitrary body, type 8
}

export function nalSingle(type: number, fill: number, size: number): Buffer {
  return Buffer.concat([Buffer.from([(0x60 | type) & 0xff]), Buffer.alloc(size, fill)]);
}

export function rtpPacket(o: {
  pt: number;
  seq: number;
  ts: number;
  ssrc: number;
  marker?: boolean;
  payload: Buffer;
}): Buffer {
  const h = Buffer.alloc(12);
  h[0] = 0x80;
  h[1] = ((o.marker ? 0x80 : 0) | o.pt) & 0xff;
  h.writeUInt16BE(o.seq & 0xffff, 2);
  h.writeUInt32BE(o.ts >>> 0, 4);
  h.writeUInt32BE(o.ssrc >>> 0, 8);
  return Buffer.concat([h, o.payload]);
}

export function stapA(nals: Buffer[]): Buffer {
  const parts: Buffer[] = [Buffer.from([0x78])]; // NAL header: type 24, nri 3
  for (const n of nals) {
    const l = Buffer.alloc(2);
    l.writeUInt16BE(n.length, 0);
    parts.push(l, n);
  }
  return Buffer.concat(parts);
}

// Split a NAL into FU-A payload payloads (indicator + FU header + data).
export function fuaParts(nal: Buffer, chunk: number): Buffer[] {
  const type = nal[0] & 0x1f;
  const nri = nal[0] & 0x60;
  const body = nal.subarray(1);
  const out: Buffer[] = [];
  for (let off = 0; off < body.length; off += chunk) {
    const last = off + chunk >= body.length;
    const fu = ((off === 0 ? 0x80 : 0) | (last ? 0x40 : 0) | type) & 0xff;
    out.push(Buffer.concat([Buffer.from([(nri | 28) & 0xff, fu]), body.subarray(off, off + chunk)]));
  }
  return out;
}

export function senderReport(ssrc: number, ntpMsw: number, ntpLsw: number, rtpTs: number): Buffer {
  const b = Buffer.alloc(28);
  b[0] = 0x80;
  b[1] = 200;
  b.writeUInt16BE(6, 2); // 28-byte packet: length in 32-bit words minus one
  b.writeUInt32BE(ssrc >>> 0, 4);
  b.writeUInt32BE(ntpMsw >>> 0, 8);
  b.writeUInt32BE(ntpLsw >>> 0, 12);
  b.writeUInt32BE(rtpTs >>> 0, 16);
  // packet count / octet count
  b.writeUInt32BE(1, 20);
  b.writeUInt32BE(100, 24);
  return b;
}

export function interleave(channel: number, packet: Buffer): Buffer {
  const h = Buffer.alloc(4);
  h[0] = 0x24;
  h[1] = channel & 0xff;
  h.writeUInt16BE(packet.length, 2);
  return Buffer.concat([h, packet]);
}

export function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.on('error', reject);
    s.listen(0, '127.0.0.1', () => {
      const p = (s.address() as net.AddressInfo).port;
      s.close(() => resolve(p));
    });
  });
}

export function md5hex(s: string): string {
  return crypto.createHash('md5').update(s, 'utf8').digest('hex');
}

// Server-side check of an Authorization: Digest header we challenge'd.
export function verifyDigest(
  header: string,
  method: string,
  opts: { realm: string; nonce: string; qop: boolean; user: string; pass: string },
): boolean {
  if (!/^Digest\s/i.test(header.trim())) return false;
  const fields = new Map<string, string>();
  const re = /([A-Za-z][A-Za-z0-9_-]*)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^,]*))/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(header)) !== null) {
    fields.set(m[1].toLowerCase(), m[2] !== undefined ? m[2] : (m[3] ?? '').trim());
  }
  const uri = fields.get('uri') ?? '';
  const ha1 = md5hex(`${opts.user}:${opts.realm}:${opts.pass}`);
  const ha2 = md5hex(`${method}:${uri}`);
  const expected = opts.qop
    ? md5hex(`${ha1}:${opts.nonce}:${fields.get('nc')}:${fields.get('cnonce')}:auth:${ha2}`)
    : md5hex(`${ha1}:${opts.nonce}:${ha2}`);
  return fields.get('response') === expected;
}
