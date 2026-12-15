// Recorder connection: one TCP connection per camera session.
// Messages: 1-byte type, 4-byte big-endian body length, body.
//   H: {"camera","epoch","width","height"}
//   C: u16 len SPS, SPS, u16 len PPS, PPS
//   F: flags, u64 PTS, [u32 len, NAL]...

import net from 'node:net';

const MAX_QUEUED = 8 * 1024 * 1024;

export function encodeH(camera: string, epoch: number, width: number, height: number): Buffer {
  const body = Buffer.from(JSON.stringify({ camera, epoch, width, height }), 'utf8');
  return withHeader('H', body);
}

export function encodeC(sps: Buffer, pps: Buffer): Buffer {
  const body = Buffer.alloc(4 + sps.length + pps.length);
  body.writeUInt16BE(sps.length, 0);
  sps.copy(body, 2);
  body.writeUInt16BE(pps.length, 2 + sps.length);
  pps.copy(body, 4 + sps.length);
  return withHeader('C', body);
}

export function encodeF(key: boolean, pts: number, nals: Buffer[]): Buffer {
  let size = 9;
  for (const n of nals) size += 4 + n.length;
  const body = Buffer.alloc(size);
  body[0] = key ? 1 : 0;
  body.writeBigUInt64BE(BigInt(pts), 1);
  let off = 9;
  for (const n of nals) {
    body.writeUInt32BE(n.length, off);
    n.copy(body, off + 4);
    off += 4 + n.length;
  }
  return withHeader('F', body);
}

function withHeader(type: string, body: Buffer): Buffer {
  const out = Buffer.alloc(5 + body.length);
  out[0] = type.charCodeAt(0);
  out.writeUInt32BE(body.length, 1);
  body.copy(out, 5);
  return out;
}

function frameSize(key: boolean, pts: number, nals: Buffer[]): number {
  let size = 9;
  for (const n of nals) size += 4 + n.length;
  return 5 + size;
}

export interface SinkAddress {
  host: string;
  port: number;
}

export class RecorderSink {
  camera: string;
  private addr: SinkAddress;
  private queue: Buffer[] = [];
  private queuedBytes = 0;
  private inflight = 0;
  private socket: net.Socket | null = null;
  private closed = false;
  private needKey = true;
  private headerSent = false;
  private configSentKey = '';
  private epoch: number | null = null;
  private width = 0;
  private height = 0;
  private sps: Buffer | null = null;
  private pps: Buffer | null = null;
  private configKey = '';
  private reconnectTimer: NodeJS.Timeout | null = null;
  private closeTimer: NodeJS.Timeout | null = null;

  constructor(camera: string, addr: SinkAddress) {
    this.camera = camera;
    this.addr = addr;
    this.connect();
  }

  waitingBytes(): number {
    return this.queuedBytes + this.inflight;
  }

  // Exposed for tests.
  state(): { msgs: number; queued: number; inflight: number; writable: boolean } {
    return {
      msgs: this.queue.length,
      queued: this.queuedBytes,
      inflight: this.inflight,
      writable: this.socket !== null && this.socket.writable,
    };
  }

  isClosed(): boolean {
    return this.closed;
  }

  setEpoch(epoch: number): void {
    this.epoch = epoch;
  }

  setConfig(sps: Buffer | null, pps: Buffer | null): void {
    this.sps = sps;
    this.pps = pps;
    this.configKey = sps === null ? '' : sps.toString('base64') + '|' + (pps === null ? '' : pps.toString('base64'));
  }

  setDims(width: number, height: number): void {
    this.width = width;
    this.height = height;
  }

  // Frame size changed: close this connection and open a new one, starting at H.
  renew(): void {
    if (this.closed) return;
    if (this.socket !== null) {
      this.detachSocket(this.socket);
      this.socket.destroy();
      this.socket = null;
    }
    this.queue = [];
    this.queuedBytes = 0;
    this.inflight = 0;
    this.needKey = true;
    this.headerSent = false;
    this.configSentKey = '';
    this.connect();
  }

  sendFrame(key: boolean, pts: number, nals: Buffer[]): boolean {
    if (this.closed) return false;
    if (this.waitingBytes() + frameSize(key, pts, nals) > MAX_QUEUED) {
      // More than 8 MB waiting: drop frames (queued and incoming) until a
      // keyframe that fits. Queued H/C stay so the stream on the wire stays
      // valid; the recorder resumes at the next keyframe.
      this.dropQueuedFrames();
      return false;
    }
    if (this.needKey && !key) return false;
    const msgs: Buffer[] = [];
    if (!this.headerSent) {
      if (this.epoch === null || this.width === 0) return false;
      msgs.push(encodeH(this.camera, this.epoch, this.width, this.height));
      this.headerSent = true;
    }
    if (this.configSentKey !== this.configKey) {
      if (this.sps === null || this.pps === null) return false; // cannot describe the stream
      msgs.push(encodeC(this.sps, this.pps));
      this.configSentKey = this.configKey;
    }
    msgs.push(encodeF(key, pts, nals));
    this.needKey = false;
    for (const m of msgs) this.enqueue(m);
    return true;
  }

  private dropQueuedFrames(): void {
    // Keep queued H/C (they are tiny and keep the stream valid); drop queued
    // frames. The next frame on the wire is a keyframe.
    const keep: Buffer[] = [];
    let bytes = 0;
    for (const m of this.queue) {
      if (m[0] !== 0x46) {
        keep.push(m);
        bytes += m.length;
      }
    }
    this.queue = keep;
    this.queuedBytes = bytes;
    this.needKey = true;
  }

  private enqueue(m: Buffer): void {
    this.queue.push(m);
    this.queuedBytes += m.length;
    this.pump();
  }

  private pump(): void {
    const s = this.socket;
    if (s === null || !s.writable) return;
    while (this.queue.length > 0) {
      const m = this.queue.shift() as Buffer;
      this.queuedBytes -= m.length;
      this.inflight += m.length;
      const ok = s.write(m, (err) => {
        this.inflight -= m.length;
        if (err && !this.closed) this.onConnectionLost(s);
      });
      if (!ok) break;
    }
  }

  private connect(): void {
    if (this.closed) return;
    const s = net.connect({ host: this.addr.host, port: this.addr.port });
    this.socket = s;
    s.on('connect', () => this.pump());
    s.on('drain', () => this.pump());
    s.on('data', () => {
      /* recorder sends nothing; keep reading to detect close */
    });
    s.on('close', () => this.onConnectionLost(s));
    s.on('error', () => {
      /* close follows */
    });
  }

  private detachSocket(s: net.Socket): void {
    s.removeAllListeners('connect');
    s.removeAllListeners('drain');
    s.removeAllListeners('data');
    s.removeAllListeners('close');
    s.removeAllListeners('error');
  }

  private onConnectionLost(s: net.Socket): void {
    if (this.closed || this.socket !== s) return;
    this.detachSocket(s);
    this.socket = null;
    s.destroy();
    if (this.closeTimer !== null) return; // flushing: done
    this.needKey = true;
    this.headerSent = false;
    this.configSentKey = '';
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      this.connect();
    }, 1000);
  }

  // Session ended: send what is queued, close the connection within 1 s.
  close(): void {
    if (this.closed) return;
    this.closed = true;
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    this.pump();
    this.closeTimer = setTimeout(() => {
      if (this.socket !== null) {
        this.detachSocket(this.socket);
        this.socket.destroy();
        this.socket = null;
      }
    }, 1000);
  }
}
