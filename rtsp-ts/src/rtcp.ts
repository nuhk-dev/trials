// RFC 3550 RTCP: walk a compound packet and pick the first sender report (PT 200).

export interface RtcpSenderReport {
  ssrc: number;
  ntpMs: number; // NTP time as Unix milliseconds, rounded down
  rtpTs: number; // RTP timestamp of the same instant
}

export function firstSenderReport(b: Buffer): RtcpSenderReport | null {
  let off = 0;
  while (off + 8 <= b.length) {
    if ((b[off] >>> 6) !== 2) return null;
    const pt = b[off + 1];
    const words = b.readUInt16BE(off + 2);
    const total = (words + 1) * 4;
    if (total < 8 || off + total > b.length) return null;
    if (pt === 200 && total >= 28) {
      const ssrc = b.readUInt32BE(off + 4);
      const msw = b.readUInt32BE(off + 8);
      const lsw = b.readUInt32BE(off + 12);
      const rtpTs = b.readUInt32BE(off + 16);
      // NTP epoch 1900 -> Unix epoch 1970: 2208988800 seconds. Both terms are
      // integers in float64-exact range; the fraction floors independently.
      const ntpMs = (msw - 2208988800) * 1000 + Math.floor((lsw * 1000) / 4294967296);
      return { ssrc, ntpMs, rtpTs };
    }
    off += total;
  }
  return null;
}
