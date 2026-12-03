// Segments: records H.264 camera streams into fragmented MP4 segment files.
// Run as `node app.ts` (Node 24, types stripped). Env: PORT, VIDEO_DIR.

import * as net from 'node:net';
import * as fs from 'node:fs';
import * as fsp from 'node:fs/promises';
import * as path from 'node:path';
import * as crypto from 'node:crypto';
import type { FileHandle } from 'node:fs/promises';

if (process.env.UV_THREADPOOL_SIZE === undefined) process.env.UV_THREADPOOL_SIZE = '16';

const PORT = Number(process.env.PORT ?? '0');
const VIDEO_DIR = path.resolve(process.env.VIDEO_DIR ?? './video');

const MAX_BODY = 4 * 1024 * 1024;
const TWO_SEC = 2 * 90000;
const SIXTY_SEC = 60 * 90000;
const MAX_STEP = 5 * 90000;
const SOLO_DURATION = 3600;

const TICK_MS = 100; // queued frames are written at least this often
const SYNC_MS = 750; // dirty temp files are fsynced at least this often
const RETRY_MS = 250; // retry interval after a write/rename failure
const EARLY_WRITE_BYTES = 1024 * 1024;
const FAIL_CAP = 4 * 1024 * 1024; // max unwritten bytes kept while the disk refuses writes
const PAUSE_AT = 4 * 1024 * 1024;
const RESUME_AT = 1024 * 1024;

const CAMERA_RE = /^[a-z0-9-]{1,40}$/;
const TEMP_RE = /^\.(\d{1,16})-[0-9a-f]+\.tmp$/;

const T_HELLO = 0x48; // 'H'
const T_CONFIG = 0x43; // 'C'
const T_FRAME = 0x46; // 'F'

function log(...args: unknown[]): void {
  console.error('[segments]', ...args);
}

function pad13(n: number): string {
  return String(n).padStart(13, '0');
}

// ---------------------------------------------------------------- MP4 boxes

function u16(n: number): Buffer {
  const b = Buffer.alloc(2);
  b.writeUInt16BE(n & 0xffff, 0);
  return b;
}

function u32(n: number): Buffer {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n >>> 0, 0);
  return b;
}

function zeros(n: number): Buffer {
  return Buffer.alloc(n);
}

function box(type: string, ...parts: Buffer[]): Buffer {
  let len = 8;
  for (const p of parts) len += p.length;
  const h = Buffer.alloc(8);
  h.writeUInt32BE(len, 0);
  h.write(type, 4, 4, 'latin1');
  return Buffer.concat([h, ...parts], len);
}

function fullBox(type: string, version: number, flags: number, ...parts: Buffer[]): Buffer {
  const vf = Buffer.alloc(4);
  vf.writeUInt32BE((((version & 0xff) << 24) | (flags & 0xffffff)) >>> 0, 0);
  return box(type, vf, ...parts);
}

const MATRIX = Buffer.concat([
  u32(0x00010000), u32(0), u32(0),
  u32(0), u32(0x00010000), u32(0),
  u32(0), u32(0), u32(0x40000000),
]);

function initSegment(width: number, height: number, sps: Buffer, pps: Buffer): Buffer {
  const ftyp = box('ftyp', Buffer.from('isom', 'latin1'), u32(0x200),
    Buffer.from('isomiso6iso2avc1mp41', 'latin1'));

  const mvhd = fullBox('mvhd', 0, 0,
    u32(0), u32(0), u32(90000), u32(0),
    u32(0x00010000), u16(0x0100), zeros(10), MATRIX, zeros(24), u32(2));

  const tkhd = fullBox('tkhd', 0, 3,
    u32(0), u32(0), u32(1), u32(0), u32(0),
    zeros(8), u16(0), u16(0), u16(0), u16(0), MATRIX,
    u32(width * 65536), u32(height * 65536));

  const mdhd = fullBox('mdhd', 0, 0, u32(0), u32(0), u32(90000), u32(0), u16(0x55c4), u16(0));
  const hdlr = fullBox('hdlr', 0, 0, u32(0), Buffer.from('vide', 'latin1'), zeros(12),
    Buffer.from('VideoHandler\0', 'latin1'));

  const avcC = box('avcC',
    Buffer.from([1, sps[1] ?? 0, sps[2] ?? 0, sps[3] ?? 0, 0xff, 0xe1]),
    u16(sps.length), sps,
    Buffer.from([1]), u16(pps.length), pps);

  const avc1 = box('avc1',
    zeros(6), u16(1), // reserved, data_reference_index
    zeros(16), // pre_defined, reserved, pre_defined[3]
    u16(width), u16(height),
    u32(0x00480000), u32(0x00480000), u32(0),
    u16(1), zeros(32), u16(0x0018), u16(0xffff),
    avcC);

  const stbl = box('stbl',
    fullBox('stsd', 0, 0, u32(1), avc1),
    fullBox('stts', 0, 0, u32(0)),
    fullBox('stsc', 0, 0, u32(0)),
    fullBox('stsz', 0, 0, u32(0), u32(0)),
    fullBox('stco', 0, 0, u32(0)));

  const minf = box('minf',
    fullBox('vmhd', 0, 1, zeros(8)),
    box('dinf', fullBox('dref', 0, 0, u32(1), fullBox('url ', 0, 1))),
    stbl);

  const trak = box('trak', tkhd, box('mdia', mdhd, hdlr, minf));
  const mvex = box('mvex', fullBox('trex', 0, 0, u32(1), u32(1), u32(0), u32(0), u32(0)));
  const moov = box('moov', mvhd, trak, mvex);
  return Buffer.concat([ftyp, moov]);
}

interface Sample {
  data: Buffer;
  dur: number;
  key: boolean;
}

const FLAGS_SYNC = 0x02000000; // sample_depends_on = 2, is_non_sync = 0
const FLAGS_NON_SYNC = 0x01010000; // sample_depends_on = 1, is_non_sync = 1

// moof layout (fixed): moof(8) mfhd(16) traf(8) tfhd(16) tfdt(20) trun(20 + 12n) => 88 + 12n
function fragment(seq: number, baseTime: number, samples: Sample[]): Buffer[] {
  const n = samples.length;
  const moofSize = 88 + 12 * n;
  const head = Buffer.alloc(moofSize + 8);
  let o = 0;
  const w32 = (v: number): void => { head.writeUInt32BE(v >>> 0, o); o += 4; };
  const wt = (t: string): void => { head.write(t, o, 4, 'latin1'); o += 4; };
  w32(moofSize); wt('moof');
  w32(16); wt('mfhd'); w32(0); w32(seq);
  w32(64 + 12 * n); wt('traf');
  w32(16); wt('tfhd'); w32(0x020000); w32(1);
  w32(20); wt('tfdt'); w32(0x01000000); head.writeBigUInt64BE(BigInt(baseTime), o); o += 8;
  w32(20 + 12 * n); wt('trun'); w32(0x000701); w32(n); w32(moofSize + 8);
  let total = 0;
  for (const s of samples) {
    w32(s.dur);
    w32(s.data.length);
    w32(s.key ? FLAGS_SYNC : FLAGS_NON_SYNC);
    total += s.data.length;
  }
  w32(8 + total); wt('mdat');
  const out: Buffer[] = [head];
  for (const s of samples) out.push(s.data);
  return out;
}

// Parses one of our moof boxes. Returns total duration and mdat payload size, or null.
function parseMoof(m: Buffer, seq: number, baseTime: number): { dur: number; bytes: number } | null {
  if (m.length < 100 || (m.length - 88) % 12 !== 0) return null;
  const n = (m.length - 88) / 12;
  const t = (at: number): string => m.toString('latin1', at, at + 4);
  if (m.readUInt32BE(0) !== m.length || t(4) !== 'moof') return null;
  if (m.readUInt32BE(8) !== 16 || t(12) !== 'mfhd' || m.readUInt32BE(20) !== seq) return null;
  if (m.readUInt32BE(24) !== 64 + 12 * n || t(28) !== 'traf') return null;
  if (m.readUInt32BE(32) !== 16 || t(36) !== 'tfhd' || m.readUInt32BE(40) !== 0x020000 || m.readUInt32BE(44) !== 1) return null;
  if (m.readUInt32BE(48) !== 20 || t(52) !== 'tfdt' || m.readUInt32BE(56) !== 0x01000000) return null;
  if (m.readBigUInt64BE(60) !== BigInt(baseTime)) return null;
  if (m.readUInt32BE(68) !== 20 + 12 * n || t(72) !== 'trun' || m.readUInt32BE(76) !== 0x000701) return null;
  if (m.readUInt32BE(80) !== n || m.readUInt32BE(84) !== m.length + 8) return null;
  let dur = 0;
  let bytes = 0;
  for (let i = 0; i < n; i++) {
    const at = 88 + 12 * i;
    const d = m.readUInt32BE(at);
    const s = m.readUInt32BE(at + 4);
    const f = m.readUInt32BE(at + 8);
    if (d === 0 || s === 0) return null;
    if (f !== FLAGS_SYNC && f !== FLAGS_NON_SYNC) return null;
    if (seq === 1 && i === 0 && f !== FLAGS_SYNC) return null;
    dur += d;
    bytes += s;
  }
  return { dur, bytes };
}

// ---------------------------------------------------------------- fs helpers

let syncSlots = 3;
const syncWaiters: Array<() => void> = [];

// Limits concurrent fsyncs so plain writes always find a free threadpool thread.
async function withSyncSlot<T>(fn: () => Promise<T>): Promise<T> {
  if (syncSlots > 0) syncSlots--;
  else await new Promise<void>((resolve) => syncWaiters.push(resolve));
  try {
    return await fn();
  } finally {
    const next = syncWaiters.shift();
    if (next) next();
    else syncSlots++;
  }
}

async function fsyncDir(dir: string): Promise<void> {
  let fh: FileHandle | null = null;
  try {
    fh = await fsp.open(dir, 'r');
    await fh.sync();
  } catch {
    // best effort
  } finally {
    if (fh) await fh.close().catch(() => {});
  }
}

function fsyncDirSync(dir: string): void {
  let fd = -1;
  try {
    fd = fs.openSync(dir, 'r');
    fs.fsyncSync(fd);
  } catch {
    // best effort
  } finally {
    if (fd >= 0) {
      try { fs.closeSync(fd); } catch { /* ignore */ }
    }
  }
}

const readyDirs = new Set<string>();

async function ensureDir(dir: string): Promise<void> {
  if (readyDirs.has(dir)) return;
  const created = await fsp.mkdir(dir, { recursive: true });
  if (created !== undefined) await fsyncDir(path.dirname(dir));
  readyDirs.add(dir);
}

async function writeAll(fh: FileHandle, bufs: Buffer[], pos: number): Promise<number> {
  const buf = bufs.length === 1 ? bufs[0] : Buffer.concat(bufs);
  let off = 0;
  while (off < buf.length) {
    const { bytesWritten } = await fh.write(buf, off, buf.length - off, pos + off);
    if (bytesWritten <= 0) {
      const e = new Error('short write') as NodeJS.ErrnoException;
      e.code = 'ENOSPC';
      throw e;
    }
    off += bytesWritten;
  }
  return buf.length;
}

function errCode(e: unknown): string {
  return (e as NodeJS.ErrnoException)?.code ?? String(e);
}

// Gives the complete temp file its final name without ever replacing an existing segment.
// Returns false if it should be retried later.
async function placeFinal(tmp: string, fin: string): Promise<boolean> {
  try {
    await fsp.link(tmp, fin);
  } catch (e) {
    const code = errCode(e);
    if (code === 'EEXIST') {
      log('segment name already taken, dropping', fin);
    } else if (code === 'ENOSPC' || code === 'EDQUOT' || code === 'EIO' || code === 'EAGAIN') {
      return false;
    } else {
      // hard links unsupported here: rename if the name is free
      let exists = true;
      try { await fsp.access(fin); } catch { exists = false; }
      if (exists) {
        log('segment name already taken, dropping', fin);
      } else {
        try {
          await fsp.rename(tmp, fin);
          return true;
        } catch (e2) {
          log('rename failed', fin, errCode(e2));
          return false;
        }
      }
    }
  }
  try { await fsp.unlink(tmp); } catch { /* ignore */ }
  return true;
}

// ---------------------------------------------------------------- segments

const activeSegments = new Set<Segment>();

interface Target {
  len: number;
  dur: number;
  frags: number;
}

class Segment {
  dir: string;
  tmpPath: string;
  start: number;
  firstPts: number;
  width: number;
  height: number;
  sps: Buffer;
  pps: Buffer;

  fh: FileHandle | null = null;
  created = false;
  queue: Sample[] = [];
  queueBytes = 0;

  closed = false; // no more frames will come
  broken = false; // a write failed after data was on disk: keep what is there and stop
  discarded = false; // nothing worth keeping: remove
  failing = false; // nothing on disk yet and the disk refuses writes
  done = false;
  running = false;

  offset = 0; // bytes of valid file content written
  seq = 1; // next mfhd sequence number
  writtenDur = 0; // sum of written sample durations (= tfdt of next fragment)
  syncedOffset = 0;
  syncedDur = 0;
  syncedSeq = 1;
  syncFailed = false;
  dirty = false;
  lastSync: number;
  lastAttempt = 0;

  target: Target | null = null;
  dataCommitted = false;
  commitTried = false;

  constructor(camera: string, epoch: number, width: number, height: number,
    sps: Buffer, pps: Buffer, firstPts: number) {
    this.dir = path.join(VIDEO_DIR, camera);
    this.start = epoch + Math.floor(firstPts / 90);
    this.tmpPath = path.join(this.dir, `.${pad13(this.start)}-${crypto.randomBytes(6).toString('hex')}.tmp`);
    this.firstPts = firstPts;
    this.width = width;
    this.height = height;
    this.sps = sps;
    this.pps = pps;
    this.lastSync = Date.now();
    activeSegments.add(this);
  }

  hasWritten(): boolean {
    return this.seq > 1;
  }

  push(data: Buffer, dur: number, key: boolean): void {
    if (this.closed || this.broken || this.discarded || this.done) return;
    this.queue.push({ data, dur, key });
    this.queueBytes += data.length;
    if (this.queueBytes >= EARLY_WRITE_BYTES && !this.failing) this.kick();
  }

  close(): void {
    this.closed = true;
    this.kick();
  }

  discard(): void {
    this.discarded = true;
    this.queue = [];
    this.queueBytes = 0;
    this.kick();
  }

  kick(): void {
    if (this.running || this.done) return;
    this.running = true;
    this.step()
      .catch((e) => log('segment error', this.tmpPath, e))
      .finally(() => { this.running = false; });
  }

  async step(): Promise<void> {
    for (;;) {
      if (this.done) return;
      if (this.discarded) { await this.destroy(); return; }
      if (this.broken || (this.closed && this.queue.length === 0)) { await this.commit(); return; }
      if (this.queue.length > 0) {
        if (this.failing && Date.now() - this.lastAttempt < RETRY_MS) return;
        await this.writeQueue();
        continue;
      }
      if (this.dirty && Date.now() - this.lastSync >= SYNC_MS) await this.sync();
      return;
    }
  }

  async writeQueue(): Promise<void> {
    const samples = this.queue;
    const sampleBytes = this.queueBytes;
    this.queue = [];
    this.queueBytes = 0;
    this.lastAttempt = Date.now();
    let dur = 0;
    for (const s of samples) dur += s.dur;
    const bufs: Buffer[] = [];
    if (!this.hasWritten()) bufs.push(initSegment(this.width, this.height, this.sps, this.pps));
    for (const b of fragment(this.seq, this.writtenDur, samples)) bufs.push(b);
    let written = 0;
    try {
      if (!this.fh) {
        await ensureDir(this.dir);
        this.fh = await fsp.open(this.tmpPath, 'w');
        this.created = true;
        await fsyncDir(this.dir);
      }
      written = await writeAll(this.fh, bufs, this.offset);
    } catch (e) {
      if (!this.failing) log('write failed', this.tmpPath, errCode(e));
      if (this.fh) {
        try { await this.fh.truncate(this.offset); } catch { /* ignore */ }
      }
      if (this.hasWritten()) {
        this.broken = true;
      } else if (this.closed || this.discarded) {
        this.discarded = true;
      } else {
        this.failing = true;
        this.queue = samples.concat(this.queue);
        this.queueBytes += sampleBytes;
      }
      return;
    }
    this.offset += written;
    this.seq++;
    this.writtenDur += dur;
    this.dirty = true;
    if (this.failing) log('writing again', this.tmpPath);
    this.failing = false;
  }

  async sync(): Promise<void> {
    const fh = this.fh;
    if (!fh) return;
    const off = this.offset;
    const dur = this.writtenDur;
    const seq = this.seq;
    try {
      await withSyncSlot(() => fh.sync());
    } catch (e) {
      log('fsync failed', this.tmpPath, errCode(e));
      this.syncFailed = true;
      this.broken = true;
      return;
    }
    this.syncedOffset = off;
    this.syncedDur = dur;
    this.syncedSeq = seq;
    this.lastSync = Date.now();
    if (this.offset === off) this.dirty = false;
  }

  syncedTarget(): Target {
    return { len: this.syncedOffset, dur: this.syncedDur, frags: this.syncedSeq - 1 };
  }

  async commit(): Promise<void> {
    if (this.target === null) {
      this.target = this.syncFailed
        ? this.syncedTarget()
        : { len: this.offset, dur: this.writtenDur, frags: this.seq - 1 };
    }
    this.queue = [];
    this.queueBytes = 0;
    if (this.target.frags === 0) { await this.destroy(); return; }
    if (this.commitTried && Date.now() - this.lastAttempt < RETRY_MS) return;
    this.commitTried = true;
    this.lastAttempt = Date.now();

    if (!this.dataCommitted) {
      const fh = this.fh;
      if (!fh) { await this.destroy(); return; }
      try {
        await fh.truncate(this.target.len);
      } catch (e) {
        log('truncate failed', this.tmpPath, errCode(e));
        return;
      }
      try {
        await withSyncSlot(() => fh.sync());
      } catch (e) {
        log('fsync failed', this.tmpPath, errCode(e));
        // what was synced before is still good; fall back to it
        const st = this.syncedTarget();
        if (st.len !== this.target.len) {
          this.target = st;
          if (st.frags === 0) { await this.destroy(); return; }
        }
        return;
      }
      this.dataCommitted = true;
      this.fh = null;
      await fh.close().catch(() => {});
    }

    const fin = path.join(this.dir, `${pad13(this.start)}-${Math.floor(this.target.dur / 90)}.mp4`);
    if (!(await placeFinal(this.tmpPath, fin))) return;
    await fsyncDir(this.dir);
    this.finish();
  }

  async destroy(): Promise<void> {
    const fh = this.fh;
    this.fh = null;
    if (fh) await fh.close().catch(() => {});
    if (this.created) {
      try { await fsp.unlink(this.tmpPath); } catch { /* ignore */ }
    }
    this.finish();
  }

  finish(): void {
    this.done = true;
    this.queue = [];
    this.queueBytes = 0;
    activeSegments.delete(this);
  }
}

// ---------------------------------------------------------------- sessions

const sessions = new Set<Session>();
const cameras = new Map<string, Session>();

interface Pending {
  data: Buffer;
  pts: number;
  key: boolean;
}

function protocolError(msg: string): Error {
  return new Error(msg);
}

class Session {
  socket: net.Socket;
  chunks: Buffer[] = [];
  buffered = 0;
  hdrType = -1;
  hdrLen = 0;
  ended = false;
  paused = false;

  camera: string | null = null;
  epoch = 0;
  width = 0;
  height = 0;
  sps: Buffer | null = null;
  pps: Buffer | null = null;

  seg: Segment | null = null;
  pending: Pending | null = null; // last frame of seg, waiting for its duration
  lastPts: number | null = null; // previous frame of the current timeline
  lastDur: number | null = null; // duration of the frame before the newest one

  constructor(socket: net.Socket) {
    this.socket = socket;
    sessions.add(this);
    socket.on('data', (c: Buffer) => this.onData(c));
    socket.on('end', () => this.end());
    socket.on('error', () => this.end());
    socket.on('close', () => this.end());
  }

  onData(chunk: Buffer): void {
    if (this.ended) return;
    this.chunks.push(chunk);
    this.buffered += chunk.length;
    try {
      this.drain();
    } catch (e) {
      log('connection', this.camera ?? '?', 'ended:', (e as Error).message);
      this.end();
      return;
    }
    this.checkBackpressure();
  }

  drain(): void {
    while (!this.ended) {
      if (this.hdrType < 0) {
        if (this.buffered < 5) return;
        const h = this.take(5);
        const t = h[0];
        const len = h.readUInt32BE(1);
        if (t !== T_HELLO && t !== T_CONFIG && t !== T_FRAME) throw protocolError('unknown message type');
        if (len > MAX_BODY) throw protocolError('body too long');
        this.hdrType = t;
        this.hdrLen = len;
      }
      if (this.buffered < this.hdrLen) return;
      const body = this.take(this.hdrLen);
      const t = this.hdrType;
      this.hdrType = -1;
      this.handle(t, body);
    }
  }

  take(n: number): Buffer {
    const out = Buffer.allocUnsafe(n);
    let o = 0;
    while (o < n) {
      const c = this.chunks[0];
      const k = Math.min(c.length, n - o);
      c.copy(out, o, 0, k);
      o += k;
      if (k === c.length) this.chunks.shift();
      else this.chunks[0] = c.subarray(k);
    }
    this.buffered -= n;
    return out;
  }

  handle(t: number, body: Buffer): void {
    if (t === T_HELLO) {
      if (this.camera !== null) throw protocolError('second hello');
      this.onHello(body);
      return;
    }
    if (this.camera === null) throw protocolError('expected hello first');
    if (t === T_CONFIG) this.onConfig(body);
    else this.onFrame(body);
  }

  onHello(body: Buffer): void {
    let v: unknown;
    try {
      v = JSON.parse(body.toString('utf8'));
    } catch {
      throw protocolError('hello is not JSON');
    }
    if (v === null || typeof v !== 'object' || Array.isArray(v)) throw protocolError('bad hello');
    const h = v as Record<string, unknown>;
    const camera = h.camera;
    const epoch = h.epoch;
    const width = h.width;
    const height = h.height;
    if (typeof camera !== 'string' || !CAMERA_RE.test(camera)) throw protocolError('bad camera');
    if (typeof epoch !== 'number' || !Number.isSafeInteger(epoch) || epoch < 0) throw protocolError('bad epoch');
    const dimOk = (x: unknown): x is number =>
      typeof x === 'number' && Number.isInteger(x) && x >= 16 && x <= 8192;
    if (!dimOk(width) || !dimOk(height)) throw protocolError('bad size');
    this.camera = camera;
    this.epoch = epoch;
    this.width = width;
    this.height = height;
    const old = cameras.get(camera);
    if (old && old !== this) old.end();
    cameras.set(camera, this);
  }

  onConfig(body: Buffer): void {
    if (body.length < 2) throw protocolError('bad configuration');
    const a = body.readUInt16BE(0);
    if (body.length < 2 + a + 2) throw protocolError('bad configuration');
    const b = body.readUInt16BE(2 + a);
    if (body.length !== 4 + a + b || a === 0 || b === 0) throw protocolError('bad configuration');
    const sps = body.subarray(2, 2 + a);
    const pps = body.subarray(4 + a, 4 + a + b);
    if (this.sps && this.pps && this.sps.equals(sps) && this.pps.equals(pps)) return;
    this.breakTimeline();
    this.sps = sps;
    this.pps = pps;
  }

  onFrame(body: Buffer): void {
    if (!this.sps || !this.pps) throw protocolError('frame before configuration');
    if (body.length < 9 + 5) throw protocolError('bad frame');
    const flags = body[0];
    if ((flags & 0xfe) !== 0) throw protocolError('bad frame flags');
    const key = (flags & 1) === 1;
    const big = body.readBigUInt64BE(1);
    if (big > BigInt(Number.MAX_SAFE_INTEGER)) throw protocolError('pts out of range');
    const pts = Number(big);
    let o = 9;
    while (o < body.length) {
      if (body.length - o < 4) throw protocolError('bad NAL length');
      const n = body.readUInt32BE(o);
      o += 4;
      if (n === 0 || n > body.length - o) throw protocolError('bad NAL length');
      o += n;
    }
    const data = body.subarray(9);

    const seg0 = this.seg;
    if (seg0 && (seg0.broken || seg0.discarded || seg0.done)) {
      this.seg = null;
      this.pending = null;
    }

    if (this.lastPts !== null && pts > this.lastPts && pts - this.lastPts <= MAX_STEP) {
      const d = pts - this.lastPts;
      if (this.seg && this.pending) this.seg.push(this.pending.data, d, this.pending.key);
      this.pending = null;
      this.lastDur = d;
    } else if (this.lastPts !== null) {
      this.breakTimeline();
    }
    this.lastPts = pts;

    const seg = this.seg;
    if (seg) {
      const rel = pts - seg.firstPts;
      if (seg.failing && !seg.hasWritten() && (key || seg.queueBytes > FAIL_CAP)) {
        // disk refuses writes: keep only the newest keyframe onwards in memory
        seg.discard();
        this.seg = null;
      } else if ((key && rel >= TWO_SEC) || rel >= SIXTY_SEC) {
        seg.close();
        this.seg = null;
      }
    }
    if (!this.seg) {
      if (!key) return;
      this.seg = new Segment(this.camera!, this.epoch, this.width, this.height, this.sps, this.pps, pts);
    }
    this.pending = { data, pts, key };
  }

  // Ends the current timeline: the pending frame gets the previous frame's duration.
  breakTimeline(): void {
    if (this.seg) {
      if (this.pending) this.seg.push(this.pending.data, this.lastDur ?? SOLO_DURATION, this.pending.key);
      this.seg.close();
      this.seg = null;
    }
    this.pending = null;
    this.lastPts = null;
    this.lastDur = null;
  }

  checkBackpressure(): void {
    const seg = this.seg;
    if (!this.paused && seg && !seg.failing && seg.queueBytes > PAUSE_AT) {
      this.paused = true;
      this.socket.pause();
    }
  }

  maybeResume(): void {
    if (!this.paused || this.ended) return;
    const seg = this.seg;
    if (!seg || seg.failing || seg.queueBytes < RESUME_AT) {
      this.paused = false;
      this.socket.resume();
    }
  }

  end(): void {
    if (this.ended) return;
    this.ended = true;
    try {
      const seg = this.seg;
      if (seg && (seg.broken || seg.discarded || seg.done)) {
        this.seg = null;
        this.pending = null;
      }
      this.breakTimeline();
    } catch (e) {
      log('end error', e);
    }
    if (this.camera !== null && cameras.get(this.camera) === this) cameras.delete(this.camera);
    sessions.delete(this);
    this.chunks = [];
    this.buffered = 0;
    this.socket.destroy();
  }
}

// ---------------------------------------------------------------- recovery

function readFull(fd: number, buf: Buffer, len: number, pos: number): boolean {
  let o = 0;
  while (o < len) {
    const n = fs.readSync(fd, buf, o, len - o, pos + o);
    if (n <= 0) return false;
    o += n;
  }
  return true;
}

// Finds the longest valid prefix: ftyp, moov, then complete consecutive fragments.
function scanFile(fd: number, size: number): Target {
  const none: Target = { len: 0, dur: 0, frags: 0 };
  const hdr = Buffer.alloc(8);
  const boxAt = (pos: number): { size: number; type: string } | null => {
    if (pos + 8 > size) return null;
    if (!readFull(fd, hdr, 8, pos)) return null;
    const s = hdr.readUInt32BE(0);
    if (s < 8 || pos + s > size) return null;
    return { size: s, type: hdr.toString('latin1', 4, 8) };
  };
  const ftyp = boxAt(0);
  if (!ftyp || ftyp.type !== 'ftyp') return none;
  let pos = ftyp.size;
  const moov = boxAt(pos);
  if (!moov || moov.type !== 'moov') return none;
  pos += moov.size;
  let frags = 0;
  let dur = 0;
  let len = pos;
  for (;;) {
    const mb = boxAt(pos);
    if (!mb || mb.type !== 'moof' || mb.size > 64 * 1024 * 1024) break;
    const moof = Buffer.alloc(mb.size);
    if (!readFull(fd, moof, mb.size, pos)) break;
    const r = parseMoof(moof, frags + 1, dur);
    if (!r) break;
    const db = boxAt(pos + mb.size);
    if (!db || db.type !== 'mdat' || db.size !== 8 + r.bytes) break;
    pos += mb.size + db.size;
    dur += r.dur;
    frags++;
    len = pos;
  }
  return frags === 0 ? none : { len, dur, frags };
}

function placeFinalSync(tmp: string, fin: string): void {
  try {
    fs.linkSync(tmp, fin);
  } catch (e) {
    if (errCode(e) !== 'EEXIST') {
      if (fs.existsSync(fin)) {
        log('segment name already taken, dropping', fin);
      } else {
        fs.renameSync(tmp, fin);
        return;
      }
    }
  }
  try { fs.unlinkSync(tmp); } catch { /* ignore */ }
}

function recoverFile(dir: string, name: string): void {
  const p = path.join(dir, name);
  const st = fs.lstatSync(p);
  const m = TEMP_RE.exec(name);
  if (!st.isFile() || !m) {
    fs.rmSync(p, { recursive: true, force: true });
    return;
  }
  const start = Number(m[1]);
  const fd = fs.openSync(p, 'r+');
  let t: Target;
  try {
    t = scanFile(fd, st.size);
    if (t.frags > 0) {
      if (t.len < st.size) fs.ftruncateSync(fd, t.len);
      fs.fsyncSync(fd);
    }
  } finally {
    fs.closeSync(fd);
  }
  if (t.frags === 0) {
    fs.unlinkSync(p);
    return;
  }
  const fin = path.join(dir, `${pad13(start)}-${Math.floor(t.dur / 90)}.mp4`);
  placeFinalSync(p, fin);
  log('recovered', fin);
}

function recoverAll(): void {
  fs.mkdirSync(VIDEO_DIR, { recursive: true });
  for (const e of fs.readdirSync(VIDEO_DIR, { withFileTypes: true })) {
    if (!e.isDirectory() || !CAMERA_RE.test(e.name)) continue;
    const dir = path.join(VIDEO_DIR, e.name);
    let names: string[];
    try {
      names = fs.readdirSync(dir);
    } catch {
      continue;
    }
    let touched = false;
    for (const name of names) {
      if (!name.startsWith('.')) continue;
      touched = true;
      try {
        recoverFile(dir, name);
      } catch (err) {
        log('recovery failed', path.join(dir, name), errCode(err));
      }
    }
    if (touched) fsyncDirSync(dir);
    readyDirs.add(dir);
  }
}

// ---------------------------------------------------------------- main

process.on('uncaughtException', (e) => log('uncaught', e));
process.on('unhandledRejection', (e) => log('unhandled', e));

recoverAll();

const server = net.createServer((socket) => {
  socket.on('error', () => {});
  new Session(socket);
});
server.on('error', (e) => {
  log('server error', e);
  process.exit(1);
});
server.listen(PORT, '127.0.0.1', () => log('listening on 127.0.0.1:' + PORT, 'video dir', VIDEO_DIR));

setInterval(() => {
  for (const s of activeSegments) s.kick();
  for (const s of sessions) s.maybeResume();
}, TICK_MS);

let shuttingDown = false;
function shutdown(): void {
  if (shuttingDown) return;
  shuttingDown = true;
  server.close();
  for (const s of [...sessions]) s.end();
  const t0 = Date.now();
  setInterval(() => {
    if (activeSegments.size === 0 || Date.now() - t0 > 5000) process.exit(0);
  }, 50);
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
