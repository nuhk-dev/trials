// RFC 3550 RTP header parsing (with CSRC list, header extension and padding).

export interface RtpPacket {
  marker: boolean;
  pt: number;
  seq: number;
  timestamp: number;
  ssrc: number;
  payload: Buffer;
}

export function parseRtp(b: Buffer): RtpPacket | null {
  if (b.length < 12) return null;
  if ((b[0] >>> 6) !== 2) return null;
  const hasPadding = (b[0] & 0x20) !== 0;
  const hasExt = (b[0] & 0x10) !== 0;
  const cc = b[0] & 0x0f;
  const marker = (b[1] & 0x80) !== 0;
  const pt = b[1] & 0x7f;
  const seq = b.readUInt16BE(2);
  const timestamp = b.readUInt32BE(4);
  const ssrc = b.readUInt32BE(8);
  let off = 12 + cc * 4;
  if (off > b.length) return null;
  if (hasExt) {
    if (off + 4 > b.length) return null;
    const words = b.readUInt16BE(off + 2);
    off += 4 + words * 4;
    if (off > b.length) return null;
  }
  let end = b.length;
  if (hasPadding) {
    const pad = b[b.length - 1];
    if (pad <= 0 || off + pad > end) return null;
    end -= pad;
  }
  return { marker, pt, seq, timestamp, ssrc, payload: b.subarray(off, end) };
}
