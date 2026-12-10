// RFC 6184 depacketization + access-unit assembly with loss bookkeeping.
//
// A frame is the NAL units of one RTP timestamp. It is complete at a marker
// packet or when a packet with another timestamp arrives. A sequence gap loses
// the frame in progress and the frame of the packet after the gap; a lost frame
// takes every later frame with it until a keyframe that is not lost.
// SPS/PPS NALs are taken out of frames and reported through onConfig; a frame
// with nothing else left in it is not a frame.

import type { RtpPacket } from './rtp.ts';

export interface AssembledFrame {
  ts: number; // RTP timestamp, unwrapped
  nals: Buffer[]; // content only (no SPS/PPS)
  isKey: boolean;
  lost: boolean;
}

interface CurFrame {
  ts: number;
  nals: Buffer[];
  hadGap: boolean;
  bad: boolean; // unknown payload type, malformed aggregation, or unfinished FU
  isKey: boolean;
  fu: Buffer[] | null; // open FU-A payload chunks
  fuType: number;
  fuNri: number;
}

export class FrameAssembler {
  onConfig: (nal: Buffer) => void = () => {};
  onFrame: (f: AssembledFrame) => void = () => {};

  private haveSeq = false;
  private expSeq = 0;
  private haveTs = false;
  private lastRawTs = 0;
  private tsWrap = 0;
  private cur: CurFrame | null = null;
  private prevLost = false;

  // Unwrapped timestamp of the most recent packet, or null before any packet.
  currentTs(): number | null {
    return this.haveTs ? this.tsWrap + this.lastRawTs : null;
  }

  packet(pkt: RtpPacket): void {
    let gap = false;
    if (this.haveSeq) {
      const diff = (pkt.seq - this.expSeq + 0x10000) & 0xffff;
      if (diff > 0x7fff) return; // late or duplicate: the stream only goes forward
      gap = diff > 0;
    }
    this.haveSeq = true;
    this.expSeq = (pkt.seq + 1) & 0xffff;

    const ts = this.unwrap(pkt.timestamp);

    if (gap && this.cur) {
      // gap: the frame in progress is lost
      this.cur = null;
      this.prevLost = true;
    }
    if (this.cur && this.cur.ts !== ts) this.complete(); // frame ends at a new timestamp
    if (!this.cur || this.cur.ts !== ts) {
      this.cur = { ts, nals: [], hadGap: gap, bad: false, isKey: false, fu: null, fuType: 0, fuNri: 0 };
    } else if (gap) {
      // the frame of the packet after the gap is lost too
      this.cur.hadGap = true;
    }

    this.payload(pkt);

    if (pkt.marker) this.complete();
  }

  private unwrap(raw: number): number {
    if (!this.haveTs) {
      this.haveTs = true;
      this.lastRawTs = raw;
      this.tsWrap = 0;
      return raw;
    }
    const delta = raw - this.lastRawTs;
    if (delta < -0x8000_0000) this.tsWrap += 0x1_0000_0000;
    else if (delta > 0x8000_0000) this.tsWrap -= 0x1_0000_0000;
    this.lastRawTs = raw;
    return this.tsWrap + raw;
  }

  private payload(pkt: RtpPacket): void {
    const cur = this.cur;
    if (!cur) return;
    const p = pkt.payload;
    if (p.length === 0) {
      cur.bad = true;
      return;
    }
    const t = p[0] & 0x1f;
    if (t >= 1 && t <= 23) {
      // single NAL unit: the payload is the NAL itself
      this.nal(cur, p, t);
      return;
    }
    if (t === 24) {
      // STAP-A: 2-byte big-endian size + NAL, repeated
      let off = 1;
      while (off + 2 <= p.length) {
        const nlen = p.readUInt16BE(off);
        off += 2;
        if (nlen < 2 || off + nlen > p.length) {
          cur.bad = true;
          return;
        }
        const nal = p.subarray(off, off + nlen);
        off += nlen;
        this.nal(cur, nal, nal[0] & 0x1f);
      }
      if (off !== p.length) cur.bad = true;
      return;
    }
    if (t === 28) {
      // FU-A
      if (p.length < 2) {
        cur.bad = true;
        return;
      }
      const fu = p[1];
      const start = (fu & 0x80) !== 0;
      const end = (fu & 0x40) !== 0;
      const ft = fu & 0x1f;
      const nri = p[0] & 0x60;
      const data = p.subarray(2);
      if (start) {
        cur.fu = [data];
        cur.fuType = ft;
        cur.fuNri = nri;
      } else if (cur.fu) {
        cur.fu.push(data);
      } else {
        cur.bad = true;
        return;
      }
      if (end) {
        const nal = Buffer.concat([Buffer.from([(cur.fuNri | cur.fuType) & 0xff]), ...cur.fu]);
        cur.fu = null;
        this.nal(cur, nal, cur.fuType);
      }
      return;
    }
    cur.bad = true; // any other payload type loses the frame it is in
  }

  private nal(cur: CurFrame, nal: Buffer, t: number): void {
    if (t === 7 || t === 8) {
      this.onConfig(nal); // SPS / PPS are taken out of frames
      return;
    }
    cur.nals.push(nal);
    if (t === 5) cur.isKey = true;
  }

  private complete(): void {
    const c = this.cur;
    if (!c) return;
    this.cur = null;
    if (c.fu) c.bad = true; // frame ended mid FU-A: broken
    // a frame with nothing but parameter sets is not a frame, unless it was
    // broken: a broken frame still takes the later ones with it
    if (c.nals.length === 0 && !c.bad) return;
    const lost = c.bad || c.hadGap || (this.prevLost && !c.isKey);
    this.prevLost = lost;
    this.onFrame({ ts: c.ts, nals: c.nals, isKey: c.isKey, lost });
  }
}
