// RTP (RFC 3550) fixed-header parsing. Version 2; CSRCs, extension and padding supported.

export interface RtpPacket {
  pt: number;
  marker: boolean;
  seq: number;
  timestamp: number;
  ssrc: number;
  payload: Buffer;
}

export function parseRtp(buf: Buffer): RtpPacket | null {
  if (buf.length < 12) return null;
  const b0 = buf[0];
  const version = b0 >>> 6;
  if (version !== 2) return null;
  const hasPadding = (b0 & 0x20) !== 0;
  const hasExtension = (b0 & 0x10) !== 0;
  const csrcCount = b0 & 0x0f;
  const b1 = buf[1];
  const marker = (b1 & 0x80) !== 0;
  const pt = b1 & 0x7f;
  const seq = buf.readUInt16BE(2);
  const timestamp = buf.readUInt32BE(4);
  const ssrc = buf.readUInt32BE(8);
  let off = 12 + 4 * csrcCount;
  if (off > buf.length) return null;
  if (hasExtension) {
    if (off + 4 > buf.length) return null;
    const extLenWords = buf.readUInt16BE(off + 2);
    off += 4 + 4 * extLenWords;
    if (off > buf.length) return null;
  }
  let end = buf.length;
  if (hasPadding) {
    const padLen = buf[buf.length - 1];
    if (padLen === 0 || off + padLen > end) return null;
    end -= padLen;
  }
  if (off > end) return null;
  return { pt, marker, seq, timestamp, ssrc, payload: buf.subarray(off, end) };
}
