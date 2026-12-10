// Recorder connection: one TCP connection per camera session, carrying
//   H  JSON {"camera","epoch","width","height"}   first on the connection
//   C  u16 len SPS, SPS, u16 len PPS, PPS         before the first frame and on config change
//   F  flags, u64 PTS, [u32 len + NAL]...         every passed frame
// Messages are 1 byte type, 4-byte big-endian body length, then the body.

import net from 'node:net';
import { parseSps } from './sps.ts';

export interface SinkFrame {
  pts: number; // RTP ticks since the sender report
  nals: Buffer[];
  isKey: boolean;
}

interface QItem {
  buf: Buffer;
  isKey: boolean | null; // null for H/C entries
}

const MAX_QUEUE = 8 * 1024 * 1024;
const END_CLOSE_MS = 1000;
const RETRY_MS = 1000;

function msg(type: string, body: Buffer): Buffer {
  const out = Buffer.alloc(5 + body.length);
  out.write(type, 0, 'latin1');
  out.writeUInt32BE(body.length, 1);
  body.copy(out, 5);
  return out;
}

function buildF(f: SinkFrame): Buffer {
  let len = 9;
  for (const n of f.nals) len += 4 + n.length;
  const body = Buffer.alloc(len);
  body[0] = f.isKey ? 1 : 0;
  body.writeBigUInt64BE(BigInt(Math.round(f.pts)), 1);
  let off = 9;
  for (const n of f.nals) {
    body.writeUInt32BE(n.length, off);
    off += 4;
    n.copy(body, off);
    off += n.length;
  }
  return body;
}

function buildC(sps: Buffer, pps: Buffer): Buffer {
  const body = Buffer.alloc(4 + sps.length + pps.length);
  let off = 0;
  body.writeUInt16BE(sps.length, off);
  off += 2;
  sps.copy(body, off);
  off += sps.length;
  body.writeUInt16BE(pps.length, off);
  off += 2;
  pps.copy(body, off);
  return body;
}

export class SinkClient {
  private sock: net.Socket | null = null;
  private queue: QItem[] = [];
  private queuedBytes = 0;
  private retryTimer: NodeJS.Timeout | null = null;
  private hardCloseTimer: NodeJS.Timeout | null = null;
  private ended = false;
  private reopening = false;
  private epoch: number | null = null;
  private sps: Buffer | null = null;
  private pps: Buffer | null = null;
  private dims: { width: number; height: number } | null = null;
  private sentH = false;
  private sentCfgKey: string | null = null;
  private needKey = true;
  private pacing = false;

  constructor(
    private camera: string,
    private host: string,
    private port: number,
    private maxQueue: number = MAX_QUEUE,
  ) {}

  open(): void {
    this.connect();
  }

  // Bytes waiting to be sent (queued + held by the kernel/node buffers).
  pending(): number {
    return this.queuedBytes + (this.sock ? this.sock.bufferedLength : 0);
  }

  private connect(): void {
    if (this.ended || this.retryTimer) return;
    const sock = net.connect({ host: this.host, port: this.port });
    sock.setNoDelay();
    this.sock = sock;
    sock.on('connect', () => {
      // a new connection always restarts with H, C and a keyframe
      this.sentH = false;
      this.sentCfgKey = null;
      this.pacing = false;
      this.pruneToKey();
      this.drain();
    });
    sock.on('drain', () => {
      this.pacing = false;
      this.drain();
    });
    sock.on('error', () => {
      // handled by 'close'
    });
    sock.on('close', () => {
      if (this.sock !== sock) return;
      this.sock = null;
      if (!this.ended && !this.reopening && !this.retryTimer) {
        this.retryTimer = setTimeout(() => {
          this.retryTimer = null;
          this.connect();
        }, RETRY_MS);
      }
    });
  }

  setEpoch(ms: number): void {
    if (this.ended) return;
    this.epoch = ms;
    this.drain();
  }

  // Report a fresh SPS and/or PPS. A change of coded size closes the recorder
  // connection and opens a new one, starting again with H.
  provideConfig(sps: Buffer | null, pps: Buffer | null): void {
    if (this.ended) return;
    let sizeChanged = false;
    if (sps) {
      this.sps = sps;
      const d = parseSps(sps);
      if (d) {
        if (this.dims !== null && (d.width !== this.dims.width || d.height !== this.dims.height)) {
          sizeChanged = true;
        }
        this.dims = d;
      }
    }
    if (pps) this.pps = pps;
    if (sizeChanged) {
      this.dropQueuedFrames();
      this.needKey = true;
      if (this.sock) {
        this.reopening = true;
        const s = this.sock;
        this.sock = null;
        s.destroy();
        this.reopening = false;
        this.connect();
      } else {
        this.sentH = false;
        this.sentCfgKey = null;
      }
    }
    this.drain();
  }

  pushFrame(f: SinkFrame): void {
    if (this.ended) return;
    if (this.needKey && !f.isKey) return; // first frame on a connection is a keyframe
    const entry: QItem = { buf: msg('F', buildF(f)), isKey: f.isKey };
    const queued = this.queuedBytes + (this.sock ? this.sock.bufferedLength : 0);
    if (queued + entry.buf.length > this.maxQueue) {
      // too much waiting to be sent: drop frames until a keyframe that fits
      this.dropQueuedFrames();
      this.needKey = true;
      const now = this.queuedBytes + (this.sock ? this.sock.bufferedLength : 0);
      if (!f.isKey || now + entry.buf.length > this.maxQueue) return;
    }
    if (f.isKey) this.needKey = false;
    this.queue.push(entry);
    this.queuedBytes += entry.buf.length;
    this.drain();
  }

  private dropQueuedFrames(): void {
    const kept: QItem[] = [];
    let bytes = 0;
    for (const it of this.queue) {
      if (it.isKey === null) {
        kept.push(it);
        bytes += it.buf.length;
      }
    }
    this.queue = kept;
    this.queuedBytes = bytes;
  }

  // On a new connection, drop everything queued up to the first keyframe.
  private pruneToKey(): void {
    let i = 0;
    while (i < this.queue.length && this.queue[i].isKey !== true) i++;
    const dropped = this.queue.splice(0, i);
    for (const d of dropped) this.queuedBytes -= d.buf.length;
    this.needKey = this.queue.length === 0;
  }

  private cfgKey(): string {
    if (!this.sps || !this.pps) return '';
    return this.sps.toString('hex') + ':' + this.pps.toString('hex');
  }

  private drain(): void {
    const sock = this.sock;
    if (!sock || this.pacing) return;
    for (;;) {
      if (this.queue.length === 0) break;
      const head = this.queue[0];
      if (head.isKey === null) {
        this.writeOne();
        if (this.pacing) break;
        continue;
      }
      // an F entry: make sure H and a current C precede it
      if (!this.sentH) {
        if (this.epoch === null || !this.dims || !this.sps || !this.pps) break;
        const h = { camera: this.camera, epoch: this.epoch, width: this.dims.width, height: this.dims.height };
        this.queue.unshift({ buf: msg('H', Buffer.from(JSON.stringify(h), 'utf8')), isKey: null });
        this.sentH = true;
        continue;
      }
      if (this.sentCfgKey !== this.cfgKey()) {
        if (!this.sps || !this.pps) break;
        this.queue.unshift({ buf: msg('C', buildC(this.sps, this.pps)), isKey: null });
        this.sentCfgKey = this.cfgKey();
        continue;
      }
      this.writeOne();
      if (this.pacing) break;
    }
    if (this.ended) this.closeIfFlushed();
  }

  private writeOne(): void {
    const it = this.queue.shift();
    if (!it || !this.sock) return;
    this.queuedBytes -= it.buf.length;
    const ok = this.sock.write(it.buf);
    if (!ok) this.pacing = true;
  }

  // When the session ended, close the recorder connection within 1 s,
  // after the queued frames are sent.
  end(): void {
    if (this.ended) return;
    this.ended = true;
    if (this.retryTimer) {
      clearTimeout(this.retryTimer);
      this.retryTimer = null;
    }
    if (!this.sock) return;
    this.drain();
    this.closeIfFlushed();
    if (!this.hardCloseTimer) {
      this.hardCloseTimer = setTimeout(() => {
        this.hardCloseTimer = null;
        this.closeNow();
      }, END_CLOSE_MS);
    }
  }

  private closeIfFlushed(): void {
    const sock = this.sock;
    if (!sock) return;
    if (this.queue.length === 0 && !this.pacing && sock.bufferedLength === 0) this.closeNow();
  }

  private closeNow(): void {
    const sock = this.sock;
    if (this.hardCloseTimer) {
      clearTimeout(this.hardCloseTimer);
      this.hardCloseTimer = null;
    }
    if (sock) {
      this.sock = null;
      sock.end();
      sock.destroy();
    }
  }
}
