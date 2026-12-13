// RTCP (RFC 3550) compound-packet parsing; only Sender Reports matter here.

export interface SenderReport {
  ssrc: number;
  ntpSeconds: number; // 32-bit NTP seconds since 1900
  ntpFraction: number; // 32-bit NTP fraction
  rtpTimestamp: number;
}

// Returns parsed sender reports, or null when the packet is unreadable.
export function parseRtcpCompound(buf: Buffer): SenderReport[] | null {
  const out: SenderReport[] = [];
  let off = 0;
  while (off < buf.length) {
    if (buf.length - off < 8) return null;
    const b0 = buf[off];
    if (b0 >>> 6 !== 2) return null;
    const pt = buf[off + 1];
    const totalLen = (buf.readUInt16BE(off + 2) + 1) * 4;
    if (totalLen < 8 || off + totalLen > buf.length) return null;
    if (pt === 200 && totalLen >= 24) {
      out.push({
        ssrc: buf.readUInt32BE(off + 4),
        ntpSeconds: buf.readUInt32BE(off + 8),
        ntpFraction: buf.readUInt32BE(off + 12),
        rtpTimestamp: buf.readUInt32BE(off + 16),
      });
    }
    off += totalLen;
  }
  return out;
}

const NTP_UNIX_DELTA = 2208988800; // seconds between 1900-01-01 and 1970-01-01

export function ntpToUnixMs(ntpSeconds: number, ntpFraction: number): number {
  return (ntpSeconds - NTP_UNIX_DELTA) * 1000 + Math.floor((ntpFraction * 1000) / 4294967296);
}

export function buildSenderReport(ssrc: number, ntpSeconds: number, ntpFraction: number, rtpTimestamp: number): Buffer {
  const buf = Buffer.alloc(28);
  buf[0] = 0x80; // V=2, P=0, RC=0
  buf[1] = 200;
  buf.writeUInt16BE(6, 2); // length in 32-bit words minus one
  buf.writeUInt32BE(ssrc, 4);
  buf.writeUInt32BE(ntpSeconds, 8);
  buf.writeUInt32BE(ntpFraction, 12);
  buf.writeUInt32BE(rtpTimestamp, 16);
  buf.writeUInt32BE(0, 20); // sender packet count
  buf.writeUInt32BE(0, 24); // sender octet count
  return buf;
}
