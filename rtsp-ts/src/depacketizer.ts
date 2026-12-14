// H.264 RTP depacketizer (RFC 3550, RFC 6184): builds access units, applies the
// loss rules, extracts SPS/PPS, and turns frames into PTS-tagged output once a
// sender report has anchored the timeline.

import { parseRtp } from './rtp.ts';
import { parseRtcpCompound, ntpToUnixMs } from './rtcp.ts';

export interface OutFrame {
  pts: number; // RTP-clock ticks after the sender report
  key: boolean;
  nals: Buffer[];
}

interface CurFrame {
  ts: number;
  tsUw: number; // unwrapped timestamp (rollover tracked)
  nals: Buffer[];
  key: boolean;
  complete: boolean;
  lost: boolean;
}

export interface DepacketizerHandlers {
  onFrame: (f: OutFrame) => void;
  onConfig: (sps: Buffer | null, pps: Buffer | null) => void;
  onEpoch: (epochMs: number) => void;
  onUnreadable: (why: string) => void;
}

// Signed difference a-b under 32-bit wrap (the "unwrapped" difference).
function signedDiff(a: number, b: number): number {
  let d = (a - b) & 0xffffffff;
  if (d >= 0x80000000) d -= 0x100000000;
  return d;
}

export class Depacketizer {
  private pt: number;
  private h: DepacketizerHandlers;
  private ssrc: number | null = null;
  private expectedSeq: number | null = null;
  private cur: CurFrame | null = null;
  private dropping = false;
  private sps: Buffer | null = null;
  private pps: Buffer | null = null;
  private fua: Buffer | null = null;
  private srUw: number | null = null;
  private cycles = 0;
  private lastTsRaw: number | null = null;
  private preSr: { tsUw: number; nals: Buffer[]; key: boolean }[] = [];
  lastRtpAt = 0;

  constructor(pt: number, handlers: DepacketizerHandlers) {
    this.pt = pt;
    this.h = handlers;
  }

  setSprop(sps: Buffer | null, pps: Buffer | null): void {
    if (sps) this.sps = sps;
    if (pps) this.pps = pps;
    this.h.onConfig(this.sps, this.pps);
  }

  getConfig(): { sps: Buffer | null; pps: Buffer | null } {
    return { sps: this.sps, pps: this.pps };
  }

  onRtcp(buf: Buffer): void {
    const srs = parseRtcpCompound(buf);
    if (srs === null) {
      this.h.onUnreadable('unreadable RTCP');
      return;
    }
    if (this.srUw === null) {
      for (const sr of srs) {
        // Unwrap the SR timestamp against the frames seen so far.
        this.srUw =
          this.lastTsRaw === null
            ? sr.rtpTimestamp
            : this.cycles * 4294967296 + this.lastTsRaw + signedDiff(sr.rtpTimestamp, this.lastTsRaw);
        this.h.onEpoch(ntpToUnixMs(sr.ntpSeconds, sr.ntpFraction));
        const q = this.preSr;
        this.preSr = [];
        for (const f of q) {
          const pts = f.tsUw - this.srUw;
          if (pts >= 0) this.h.onFrame({ pts, key: f.key, nals: f.nals });
        }
        break;
      }
    }
  }

  onRtp(buf: Buffer): void {
    const r = parseRtp(buf);
    if (r === null) {
      this.h.onUnreadable('unreadable RTP');
      return;
    }
    // The session's SSRC is the first RTP packet's; packets of another payload
    // type are ignored, packets of another SSRC are ignored.
    if (this.ssrc === null) this.ssrc = r.ssrc;
    else if (r.ssrc !== this.ssrc) return;
    if (r.pt !== this.pt) return;
    this.lastRtpAt = Date.now();

    let f = this.cur;
    if (this.expectedSeq === null) {
      f = this.startFrame(r.timestamp);
    } else {
      const d = (r.seq - this.expectedSeq) & 0xffff;
      if (d !== 0) {
        if (d >= 0x8000) return; // old packet behind the window: ignore
        // Gap: the frame in progress (if not complete) is lost, and so is the
        // frame of the packet after the gap.
        if (this.cur !== null && !this.cur.complete) {
          this.dropping = true;
          this.cur = null;
        }
        f = this.startFrame(r.timestamp);
        f.lost = true;
      } else if (this.cur === null) {
        f = this.startFrame(r.timestamp);
      } else if (r.timestamp !== this.cur.ts) {
        // Frame boundary: the previous frame is complete when a packet with a
        // different timestamp arrives.
        this.finalize(this.cur);
        f = this.startFrame(r.timestamp);
      } else {
        f = this.cur;
      }
    }
    this.expectedSeq = (r.seq + 1) & 0xffff;
    this.appendPayload(f, r.payload);
    if (r.marker) {
      f.complete = true;
      this.finalize(f);
    }
  }

  private startFrame(ts: number): CurFrame {
    const f: CurFrame = { ts, tsUw: this.unwrapped(ts), nals: [], key: false, complete: false, lost: false };
    this.cur = f;
    this.fua = null;
    return f;
  }

  // 32-bit timestamps wrap; keep a rollover count so unwrapped values compare.
  private unwrapped(ts: number): number {
    if (this.lastTsRaw !== null) {
      const sd = signedDiff(ts, this.lastTsRaw);
      if (ts < this.lastTsRaw && sd > -0x80000000) this.cycles += 1;
      else if (ts > this.lastTsRaw && sd < -0x80000000) this.cycles -= 1;
    }
    this.lastTsRaw = ts;
    return this.cycles * 4294967296 + ts;
  }

  private appendPayload(f: CurFrame, payload: Buffer): void {
    if (payload.length === 0) {
      f.lost = true;
      return;
    }
    const type = payload[0] & 0x1f;
    if (type >= 1 && type <= 23) {
      this.appendNal(f, Buffer.from(payload));
      return;
    }
    if (type === 24) {
      // STAP-A: 2-byte size, NAL, ...
      let i = 1;
      while (i + 2 <= payload.length) {
        const nlen = payload.readUInt16BE(i);
        i += 2;
        if (nlen === 0 || i + nlen > payload.length) {
          f.lost = true;
          return;
        }
        this.appendNal(f, Buffer.from(payload.subarray(i, i + nlen)));
        i += nlen;
      }
      if (i !== payload.length) f.lost = true;
      return;
    }
    if (type === 28) {
      // FU-A fragmentation
      if (payload.length < 2) {
        f.lost = true;
        return;
      }
      const indicator = payload[0];
      const fu = payload[1];
      const start = (fu & 0x80) !== 0;
      const end = (fu & 0x40) !== 0;
      const nalType = fu & 0x1f;
      const nal = Buffer.concat([Buffer.from([(indicator & 0xe0) | nalType]), payload.subarray(2)]);
      if (start) {
        this.fua = nal;
      } else {
        if (this.fua === null) {
          f.lost = true; // fragment without a start
          return;
        }
        this.fua = Buffer.concat([this.fua, payload.subarray(2)]);
      }
      if (end) {
        this.appendNal(f, this.fua);
        this.fua = null;
      }
      return;
    }
    // Any other aggregation type loses the frame it is in.
    f.lost = true;
  }

  private appendNal(f: CurFrame, nal: Buffer): void {
    if (nal.length === 0) return;
    const type = nal[0] & 0x1f;
    if (type === 7) {
      this.sps = nal;
      this.h.onConfig(this.sps, this.pps);
      return;
    }
    if (type === 8) {
      this.pps = nal;
      this.h.onConfig(this.sps, this.pps);
      return;
    }
    f.nals.push(nal);
    if (type === 5) f.key = true;
  }

  private finalize(f: CurFrame): void {
    this.cur = null;
    if (f.nals.length === 0) return; // nothing left in it: not a frame
    if (f.lost) {
      this.dropping = true;
      return;
    }
    if (this.dropping) {
      if (!f.key) return; // a lost frame takes every frame after it with it...
      this.dropping = false; // ...up to a keyframe that is not lost
    }
    if (this.srUw === null) {
      this.preSr.push({ tsUw: f.tsUw, nals: f.nals, key: f.key });
      return;
    }
    const pts = f.tsUw - this.srUw;
    if (pts < 0) return; // a frame with a negative PTS is dropped
    this.h.onFrame({ pts, key: f.key, nals: f.nals });
  }
}
