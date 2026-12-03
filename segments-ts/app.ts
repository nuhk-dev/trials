'use strict';
// Segments: records H.264 camera streams into fragmented MP4 segment files.
// CommonJS on purpose: the thread pool size must be set before any fs work.
// Enough threads that slow fsyncs never hold up plain writes of other files.
process.env.UV_THREADPOOL_SIZE = process.env.UV_THREADPOOL_SIZE || '64';

const net = require('node:net');
const fsp = require('node:fs/promises');
const path = require('node:path');
const crypto = require('node:crypto');

const PORT = Number(process.env.PORT || 0);
const VIDEO_DIR: string = path.resolve(process.env.VIDEO_DIR || './video');

const MAX_BODY = 4 * 1024 * 1024;
const TIMESCALE = 90000;
const SEG_MIN = 2 * TIMESCALE; // keyframe at least 2 s after first PTS ends a segment
const SEG_MAX = 60 * TIMESCALE; // any frame at least 60 s after first PTS ends a segment
const JUMP_MAX = 5n * 90000n; // a PTS more than 5 s greater breaks the timeline
const DEFAULT_DUR = 3600;
const FLUSH_MS = 200; // pending samples are written as a fragment this often; syncs run beside the writes
const FLUSH_BYTES = 1 << 20;
const HIGH_WATER = 3 << 20; // per connection: pause the socket above this many unwritten bytes
const LOW_WATER = 1 << 20;
const CAMERA_RE = /^[a-z0-9-]{1,40}$/;
const TEMP_RE = /^\.(\d+)-([a-z0-9]+)\.tmp$/;
const RUN_ID: string = crypto.randomBytes(4).toString('hex');

type Sample = { data: Buffer; dur: number; key: boolean };
type Config = { sps: Buffer; pps: Buffer };
type Held = { pts: bigint; key: boolean; data: Buffer };

function logErr(what: string, e: any): void {
  console.error(`segments: ${what}: ${e && e.message ? e.message : String(e)}`);
}

// ---------------------------------------------------------------- MP4 boxes

function u8(v: number): Buffer {
  return Buffer.from([v & 255]);
}
function u16(v: number): Buffer {
  const b = Buffer.alloc(2);
  b.writeUInt16BE(v & 0xffff, 0);
  return b;
}
function u32(v: number): Buffer {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(v >>> 0, 0);
  return b;
}
function str(s: string): Buffer {
  return Buffer.from(s, 'latin1');
}
function zeros(n: number): Buffer {
  return Buffer.alloc(n);
}
function box(type: string, ...parts: Buffer[]): Buffer {
  const body = Buffer.concat(parts);
  const h = Buffer.alloc(8);
  h.writeUInt32BE(8 + body.length, 0);
  h.write(type, 4, 4, 'latin1');
  return Buffer.concat([h, body]);
}
function fullBox(type: string, version: number, flags: number, ...parts: Buffer[]): Buffer {
  return box(type, u32(((version & 255) << 24) | (flags & 0xffffff)), ...parts);
}

const MATRIX = Buffer.concat([
  u32(0x10000), u32(0), u32(0),
  u32(0), u32(0x10000), u32(0),
  u32(0), u32(0), u32(0x40000000),
]);

function buildInit(width: number, height: number, sps: Buffer, pps: Buffer): Buffer {
  const ftyp = box('ftyp', str('isom'), u32(0x200), str('isom'), str('iso6'), str('avc1'), str('mp41'));
  const mvhd = fullBox('mvhd', 0, 0,
    u32(0), u32(0), u32(TIMESCALE), u32(0), // creation, modification, timescale, duration
    u32(0x10000), u16(0x100), u16(0), u32(0), u32(0), // rate, volume, reserved
    MATRIX, zeros(24), u32(2)); // matrix, pre_defined, next_track_ID
  const tkhd = fullBox('tkhd', 0, 3,
    u32(0), u32(0), u32(1), u32(0), u32(0), // creation, modification, track_ID, reserved, duration
    zeros(8), u16(0), u16(0), u16(0), u16(0), // reserved, layer, alternate_group, volume, reserved
    MATRIX, u32(width * 65536), u32(height * 65536));
  const mdhd = fullBox('mdhd', 0, 0, u32(0), u32(0), u32(TIMESCALE), u32(0), u16(0x55c4), u16(0));
  const hdlr = fullBox('hdlr', 0, 0, u32(0), str('vide'), zeros(12), str('VideoHandler\0'));
  const vmhd = fullBox('vmhd', 0, 1, u16(0), zeros(6));
  const dinf = box('dinf', fullBox('dref', 0, 0, u32(1), fullBox('url ', 0, 1)));
  const avcC = box('avcC',
    u8(1),
    u8(sps.length > 1 ? sps[1] : 0x42),
    u8(sps.length > 2 ? sps[2] : 0),
    u8(sps.length > 3 ? sps[3] : 0x1e),
    u8(0xff), // reserved bits + lengthSizeMinusOne = 3
    u8(0xe1), // reserved bits + one SPS
    u16(sps.length), sps,
    u8(1), u16(pps.length), pps);
  const avc1 = box('avc1',
    zeros(6), u16(1), // reserved, data_reference_index
    u16(0), u16(0), zeros(12), // pre_defined, reserved, pre_defined
    u16(width), u16(height),
    u32(0x480000), u32(0x480000), u32(0), // resolutions, reserved
    u16(1), zeros(32), u16(0x18), u16(0xffff), // frame_count, compressorname, depth, pre_defined
    avcC);
  const stbl = box('stbl',
    fullBox('stsd', 0, 0, u32(1), avc1),
    fullBox('stts', 0, 0, u32(0)),
    fullBox('stsc', 0, 0, u32(0)),
    fullBox('stsz', 0, 0, u32(0), u32(0)),
    fullBox('stco', 0, 0, u32(0)));
  const minf = box('minf', vmhd, dinf, stbl);
  const mdia = box('mdia', mdhd, hdlr, minf);
  const trak = box('trak', tkhd, mdia);
  const mvex = box('mvex', fullBox('trex', 0, 0, u32(1), u32(1), u32(0), u32(0), u32(0)));
  const moov = box('moov', mvhd, trak, mvex);
  return Buffer.concat([ftyp, moov]);
}

// moof (88 + 12n bytes) followed by mdat. Layout must match scanFile below.
function buildFragment(seq: number, base: number, samples: Sample[]): Buffer {
  const n = samples.length;
  const moofSize = 88 + 12 * n;
  let dataLen = 0;
  for (const s of samples) dataLen += s.data.length;
  const b = Buffer.allocUnsafe(moofSize + 8 + dataLen);
  let o = 0;
  const w32 = (v: number) => { b.writeUInt32BE(v >>> 0, o); o += 4; };
  const wt = (t: string) => { b.write(t, o, 4, 'latin1'); o += 4; };
  w32(moofSize); wt('moof');
  w32(16); wt('mfhd'); w32(0); w32(seq);
  w32(64 + 12 * n); wt('traf');
  w32(16); wt('tfhd'); w32(0x020000); w32(1); // default-base-is-moof, track 1
  w32(20); wt('tfdt'); w32(0x01000000); b.writeBigUInt64BE(BigInt(base), o); o += 8;
  w32(20 + 12 * n); wt('trun'); w32(0x000701); w32(n); w32(moofSize + 8);
  for (const s of samples) {
    w32(s.dur);
    w32(s.data.length);
    w32(s.key ? 0x02000000 : 0x01010000); // sync: depends on none; else depends + non-sync
  }
  w32(8 + dataLen); wt('mdat');
  for (const s of samples) { s.data.copy(b, o); o += s.data.length; }
  return b;
}

// ---------------------------------------------------------------- file helpers

async function writeAll(fh: any, buf: Buffer, pos: number): Promise<void> {
  let off = 0;
  while (off < buf.length) {
    const r = await fh.write(buf, off, buf.length - off, pos + off);
    if (!r || r.bytesWritten <= 0) throw new Error('short write');
    off += r.bytesWritten;
  }
}

async function readAt(fh: any, pos: number, n: number): Promise<Buffer> {
  const b = Buffer.allocUnsafe(n);
  let got = 0;
  while (got < n) {
    const r = await fh.read(b, got, n - got, pos + got);
    if (!r || r.bytesRead <= 0) break;
    got += r.bytesRead;
  }
  return got === n ? b : b.subarray(0, got);
}

async function syncDir(dir: string): Promise<void> {
  let fh: any = null;
  try {
    fh = await fsp.open(dir, 'r');
    await fh.sync();
  } catch (e) {
    // some platforms cannot fsync a directory; nothing more can be done
  } finally {
    if (fh) await fh.close().catch(() => {});
  }
}

async function exists(p: string): Promise<boolean> {
  try {
    await fsp.lstat(p);
    return true;
  } catch (e: any) {
    if (e && e.code === 'ENOENT') return false;
    throw e;
  }
}

function validNals(b: Buffer, off: number, len: number): boolean {
  if (len <= 0) return false;
  let p = off;
  const end = off + len;
  while (p < end) {
    if (p + 4 > end) return false;
    const n = b.readUInt32BE(p);
    if (n === 0 || p + 4 + n > end) return false;
    p += 4 + n;
  }
  return true;
}

// Finds the longest valid prefix of a segment file written by this program:
// ftyp, moov, then complete fragments with consecutive sequence numbers,
// consistent decode times and well-formed access units.
async function scanFile(fh: any, size: number): Promise<{ frags: number; end: number; relEnd: number }> {
  const res = { frags: 0, end: 0, relEnd: 0 };
  let pos = 0;
  for (const t of ['ftyp', 'moov']) {
    if (pos + 8 > size) return res;
    const h = await readAt(fh, pos, 8);
    if (h.length < 8) return res;
    const s = h.readUInt32BE(0);
    if (s < 8 || pos + s > size || h.toString('latin1', 4, 8) !== t) return res;
    pos += s;
  }
  let seq = 1;
  let time = 0;
  while (pos + 8 <= size) {
    const h = await readAt(fh, pos, 8);
    if (h.length < 8) break;
    const ms = h.readUInt32BE(0);
    if (h.toString('latin1', 4, 8) !== 'moof' || ms < 100 || (ms - 88) % 12 !== 0 ||
        ms > (16 << 20) || pos + ms + 8 > size) break;
    const m = await readAt(fh, pos, ms);
    if (m.length < ms) break;
    const n = (ms - 88) / 12;
    if (m.readUInt32BE(8) !== 16 || m.toString('latin1', 12, 16) !== 'mfhd' || m.readUInt32BE(20) !== seq) break;
    if (m.readUInt32BE(24) !== ms - 24 || m.toString('latin1', 28, 32) !== 'traf') break;
    if (m.readUInt32BE(32) !== 16 || m.toString('latin1', 36, 40) !== 'tfhd' || m.readUInt32BE(44) !== 1) break;
    if (m.readUInt32BE(48) !== 20 || m.toString('latin1', 52, 56) !== 'tfdt' || m[56] !== 1) break;
    if (Number(m.readBigUInt64BE(60)) !== time) break;
    if (m.readUInt32BE(68) !== ms - 68 || m.toString('latin1', 72, 76) !== 'trun' ||
        m.readUInt32BE(76) !== 0x701 || m.readUInt32BE(80) !== n || m.readInt32BE(84) !== ms + 8) break;
    let dataLen = 0;
    let dur = 0;
    const sizes: number[] = [];
    for (let i = 0; i < n; i++) {
      dur += m.readUInt32BE(88 + 12 * i);
      const sz = m.readUInt32BE(92 + 12 * i);
      sizes.push(sz);
      dataLen += sz;
    }
    const mdPos = pos + ms;
    if (mdPos + 8 + dataLen > size) break;
    const mh = await readAt(fh, mdPos, 8);
    if (mh.length < 8 || mh.toString('latin1', 4, 8) !== 'mdat' || mh.readUInt32BE(0) !== 8 + dataLen) break;
    const data = await readAt(fh, mdPos + 8, dataLen);
    if (data.length < dataLen) break;
    let ok = true;
    let off = 0;
    for (const sz of sizes) {
      if (!validNals(data, off, sz)) { ok = false; break; }
      off += sz;
    }
    if (!ok) break;
    time += dur;
    seq++;
    pos = mdPos + 8 + dataLen;
    res.frags++;
    res.end = pos;
    res.relEnd = time;
  }
  return res;
}

// ---------------------------------------------------------------- recovery sweeper

// Temp files currently owned by a live segment writer; the sweeper never touches them.
const activeTemps = new Set<string>();
const sweepDirs = new Set<string>();
let sweepAll = true;
let sweeping = false;

function requestSweep(dir?: string): void {
  if (dir) sweepDirs.add(dir);
  else sweepAll = true;
  sweep().catch((e) => logErr('sweep', e));
}

async function sweep(): Promise<void> {
  if (sweeping) return;
  sweeping = true;
  try {
    if (sweepAll) {
      sweepAll = false;
      try {
        const ents = await fsp.readdir(VIDEO_DIR, { withFileTypes: true });
        for (const d of ents) {
          if (d.isDirectory() && CAMERA_RE.test(d.name)) sweepDirs.add(path.join(VIDEO_DIR, d.name));
        }
      } catch (e: any) {
        if (!e || e.code !== 'ENOENT') sweepAll = true;
      }
    }
    const dirs = [...sweepDirs];
    sweepDirs.clear();
    for (const dir of dirs) {
      let ok = false;
      try {
        ok = await sweepDir(dir);
      } catch (e) {
        logErr('sweep ' + dir, e);
      }
      if (!ok) sweepDirs.add(dir); // retried by the interval
    }
  } finally {
    sweeping = false;
  }
}

async function sweepDir(dir: string): Promise<boolean> {
  let names: string[];
  try {
    names = await fsp.readdir(dir);
  } catch (e: any) {
    return !!(e && e.code === 'ENOENT');
  }
  let ok = true;
  for (const name of names) {
    if (!name.startsWith('.')) continue;
    const p = path.join(dir, name);
    if (activeTemps.has(p)) continue;
    try {
      await recoverFile(dir, name);
    } catch (e) {
      logErr('recover ' + p, e);
      ok = false;
    }
  }
  return ok;
}

// Turns an orphaned temp file into a segment holding its valid prefix, or removes it.
async function recoverFile(dir: string, name: string): Promise<void> {
  const p = path.join(dir, name);
  const m = TEMP_RE.exec(name);
  if (!m) {
    let st: any;
    try { st = await fsp.lstat(p); } catch { return; }
    if (st.isFile() || st.isSymbolicLink()) await fsp.unlink(p).catch((e: any) => { if (e.code !== 'ENOENT') throw e; });
    return;
  }
  let fh: any = null;
  try {
    try {
      fh = await fsp.open(p, 'r+');
    } catch (e: any) {
      if (e && (e.code === 'ENOENT' || e.code === 'EISDIR')) return;
      throw e;
    }
    const st = await fh.stat();
    if (!st.isFile()) return;
    const r = await scanFile(fh, st.size);
    if (r.frags === 0) {
      await fh.close();
      fh = null;
      await fsp.unlink(p).catch((e: any) => { if (e.code !== 'ENOENT') throw e; });
      return;
    }
    if (r.end < st.size) await fh.truncate(r.end);
    await fh.sync();
    await fh.close();
    fh = null;
    const finalPath = path.join(dir, `${m[1]}-${Math.floor(r.relEnd / 90)}.mp4`);
    if (await exists(finalPath)) await fsp.unlink(p);
    else await fsp.rename(p, finalPath);
    await syncDir(dir);
  } finally {
    if (fh) await fh.close().catch(() => {});
  }
}

// ---------------------------------------------------------------- cameras and segments

class Camera {
  name: string;
  dir: string;
  dirReady = false;
  conn: Conn | null = null;

  constructor(name: string) {
    this.name = name;
    this.dir = path.join(VIDEO_DIR, name);
  }

  async ensureDir(): Promise<void> {
    if (this.dirReady) return;
    await fsp.mkdir(this.dir, { recursive: true });
    await syncDir(VIDEO_DIR);
    this.dirReady = true;
  }
}

const cameras = new Map<string, Camera>();
const openSegs = new Set<Segment>();
let tempCounter = 0;

class Segment {
  cam: Camera;
  conn: Conn;
  firstPts: bigint;
  start: string;
  tempPath: string;
  init: Buffer;
  fh: any = null;
  pending: Sample[] = [];
  pendingBytes = 0;
  pendingBase = 0; // time of the first pending sample, relative to firstPts
  relTime = 0; // sum of durations of all samples appended so far
  writtenEnd = 0; // relative end time of the fragments written to the file
  seq = 0;
  goodLen = 0;
  syncedLen = 0;
  dirSynced = false;
  syncP: Promise<void> | null = null; // the sync in flight, which never rejects
  chain: Promise<void> = Promise.resolve();
  failed = false;
  failDone = false;
  closed = false;
  flushQueued = false;

  constructor(cam: Camera, conn: Conn, firstPts: bigint, cfg: Config) {
    this.cam = cam;
    this.conn = conn;
    this.firstPts = firstPts;
    this.start = (BigInt(conn.epoch) + firstPts / 90n).toString().padStart(13, '0');
    tempCounter++;
    this.tempPath = path.join(cam.dir, `.${this.start}-${RUN_ID}${tempCounter.toString(36)}.tmp`);
    this.init = buildInit(conn.width, conn.height, cfg.sps, cfg.pps);
    activeTemps.add(this.tempPath);
    openSegs.add(this);
    this.enqueue(() => this.openOp());
  }

  // All file work for one segment runs in order. Segments do not wait for each
  // other, and forcing data to disk runs beside the writes (startSync), so a slow
  // fsync never delays getting received frames into the file.
  enqueue(fn: () => Promise<void>): void {
    this.chain = this.chain.then(fn).catch((e) => logErr('segment ' + this.tempPath, e));
  }

  startSync(): void {
    if (this.syncP || !this.fh || this.failed || this.closed) return;
    if (this.goodLen <= this.syncedLen) return;
    const fh = this.fh;
    const target = this.goodLen;
    const first = !this.dirSynced;
    this.syncP = (async () => {
      try {
        if (first) {
          await fh.sync();
          await syncDir(this.cam.dir);
          this.dirSynced = true;
        } else {
          await fh.datasync();
        }
        if (target > this.syncedLen) this.syncedLen = target;
      } catch (e) {
        logErr('sync ' + this.tempPath, e);
        if (!this.failed) {
          this.failed = true;
          this.enqueue(() => this.failOp());
        }
      } finally {
        this.syncP = null;
      }
    })();
  }

  append(s: Sample): void {
    if (this.failed) {
      this.conn.release(s.data.length);
      return;
    }
    if (this.pending.length === 0) this.pendingBase = this.relTime;
    this.pending.push(s);
    this.pendingBytes += s.data.length;
    this.relTime += s.dur;
    if (this.pendingBytes >= FLUSH_BYTES) this.requestFlush();
  }

  requestFlush(): void {
    if (this.flushQueued || this.failed || this.closed) return;
    this.flushQueued = true;
    this.enqueue(() => this.flushOp());
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    openSegs.delete(this);
    this.enqueue(() => this.finalOp());
  }

  dropPending(): void {
    if (this.pendingBytes > 0) this.conn.release(this.pendingBytes);
    this.pending = [];
    this.pendingBytes = 0;
  }

  async openOp(): Promise<void> {
    if (this.failed) return;
    try {
      await this.cam.ensureDir();
      this.fh = await fsp.open(this.tempPath, 'wx');
      await writeAll(this.fh, this.init, 0);
      this.goodLen = this.init.length;
      this.startSync(); // fsync of the file and its folder, in the background
    } catch (e) {
      this.cam.dirReady = false;
      logErr('open ' + this.tempPath, e);
      await this.failOp();
    }
  }

  async writeFragment(): Promise<void> {
    const samples = this.pending;
    const bytes = this.pendingBytes;
    const base = this.pendingBase;
    this.pending = [];
    this.pendingBytes = 0;
    let end = base;
    for (const s of samples) end += s.dur;
    try {
      const buf = buildFragment(this.seq + 1, base, samples);
      await writeAll(this.fh, buf, this.goodLen);
      this.seq++;
      this.goodLen += buf.length;
      this.writtenEnd = end;
    } finally {
      this.conn.release(bytes);
    }
  }

  async flushOp(): Promise<void> {
    this.flushQueued = false;
    if (this.failed || !this.fh) return;
    try {
      if (this.pending.length > 0) await this.writeFragment();
    } catch (e) {
      logErr('write ' + this.tempPath, e);
      await this.failOp();
      return;
    }
    this.startSync();
  }

  async finalOp(): Promise<void> {
    if (this.failed || !this.fh) return;
    try {
      if (this.pending.length > 0) await this.writeFragment();
      if (this.syncP) await this.syncP;
      if (this.failed) return; // a sync failed; its queued failOp hands the file to the sweeper
      if (this.seq === 0) {
        await this.fh.close();
        this.fh = null;
        await fsp.unlink(this.tempPath).catch(() => {});
        activeTemps.delete(this.tempPath);
        return;
      }
      if (this.syncedLen < this.goodLen) await this.fh.datasync();
      this.syncedLen = this.goodLen;
      await this.fh.close();
      this.fh = null;
      const finalPath = path.join(this.cam.dir, `${this.start}-${Math.floor(this.writtenEnd / 90)}.mp4`);
      if (await exists(finalPath)) await fsp.unlink(this.tempPath);
      else await fsp.rename(this.tempPath, finalPath);
      activeTemps.delete(this.tempPath);
      await syncDir(this.cam.dir);
    } catch (e) {
      logErr('finish ' + this.tempPath, e);
      await this.failOp();
    }
  }

  // Stops this segment. What is already in the file is handed to the sweeper,
  // which keeps its valid prefix (or removes the file if there is none).
  async failOp(): Promise<void> {
    this.failed = true;
    openSegs.delete(this);
    this.dropPending();
    if (this.failDone) return;
    this.failDone = true;
    if (this.syncP) await this.syncP; // never close the file under a running sync
    if (this.fh) {
      try { await this.fh.close(); } catch { /* ignore */ }
      this.fh = null;
    }
    if (this.seq === 0) {
      try { await fsp.unlink(this.tempPath); } catch { /* ignore */ }
    }
    activeTemps.delete(this.tempPath);
    requestSweep(this.cam.dir);
  }
}

function tick(): void {
  for (const s of openSegs) {
    if (s.pending.length > 0) s.requestFlush(); // the flush starts a sync after writing
    else s.startSync();
  }
}

// ---------------------------------------------------------------- connections

class Conn {
  socket: any;
  chunks: Buffer[] = [];
  chunkBytes = 0;
  msgType = -1; // type of the message whose body is awaited, or -1
  msgLen = 0;
  hello = false;
  cam: Camera | null = null;
  epoch = 0;
  width = 0;
  height = 0;
  config: Config | null = null;
  prevPts: bigint | null = null; // PTS of the last frame in the current timeline
  prevDur: number | null = null; // duration of the frame before that one, if in the same timeline
  held: Held | null = null; // last recorded frame, waiting for its duration
  seg: Segment | null = null;
  buffered = 0;
  paused = false;
  ended = false;

  constructor(socket: any) {
    this.socket = socket;
    socket.on('data', (d: Buffer) => this.onData(d));
    socket.on('end', () => this.terminate());
    socket.on('close', () => this.terminate());
    socket.on('error', () => this.terminate());
  }

  addBuffered(n: number): void {
    this.buffered += n;
    if (!this.paused && !this.ended && this.buffered > HIGH_WATER) {
      this.paused = true;
      this.socket.pause();
    }
  }

  release(n: number): void {
    this.buffered -= n;
    if (this.buffered < 0) this.buffered = 0;
    if (this.paused && this.buffered < LOW_WATER) {
      this.paused = false;
      if (!this.ended) this.socket.resume();
    }
  }

  take(n: number): Buffer {
    if (n === 0) return Buffer.alloc(0);
    const first = this.chunks[0];
    if (first.length >= n) {
      const out = first.subarray(0, n);
      if (first.length === n) this.chunks.shift();
      else this.chunks[0] = first.subarray(n);
      this.chunkBytes -= n;
      return out;
    }
    const out = Buffer.allocUnsafe(n);
    let off = 0;
    while (off < n) {
      const c = this.chunks[0];
      const k = Math.min(c.length, n - off);
      c.copy(out, off, 0, k);
      off += k;
      if (k === c.length) this.chunks.shift();
      else this.chunks[0] = c.subarray(k);
    }
    this.chunkBytes -= n;
    return out;
  }

  onData(d: Buffer): void {
    if (this.ended) return;
    this.chunks.push(d);
    this.chunkBytes += d.length;
    while (!this.ended) {
      if (this.msgType < 0) {
        if (this.chunkBytes < 5) break;
        const h = this.take(5);
        const t = h[0];
        const len = h.readUInt32BE(1);
        if ((t !== 0x48 && t !== 0x43 && t !== 0x46) || len > MAX_BODY) {
          this.terminate();
          return;
        }
        this.msgType = t;
        this.msgLen = len;
      }
      if (this.chunkBytes < this.msgLen) break;
      const t = this.msgType;
      const body = this.take(this.msgLen);
      this.msgType = -1;
      this.msgLen = 0;
      this.handle(t, body);
    }
  }

  handle(t: number, body: Buffer): void {
    if (t === 0x48) this.onHello(body);
    else if (!this.hello) this.terminate();
    else if (t === 0x43) this.onConfig(body);
    else this.onFrameMsg(body);
  }

  onHello(body: Buffer): void {
    if (this.hello) { this.terminate(); return; }
    let j: any;
    try {
      j = JSON.parse(body.toString('utf8'));
    } catch {
      this.terminate();
      return;
    }
    const isDim = (v: any) => typeof v === 'number' && Number.isInteger(v) && v >= 16 && v <= 8192;
    if (!j || typeof j !== 'object' || Array.isArray(j) ||
        typeof j.camera !== 'string' || !CAMERA_RE.test(j.camera) ||
        typeof j.epoch !== 'number' || !Number.isInteger(j.epoch) || j.epoch < 0 ||
        !isDim(j.width) || !isDim(j.height)) {
      this.terminate();
      return;
    }
    this.hello = true;
    this.epoch = j.epoch;
    this.width = j.width;
    this.height = j.height;
    let cam = cameras.get(j.camera);
    if (!cam) {
      cam = new Camera(j.camera);
      cameras.set(j.camera, cam);
    }
    if (cam.conn && cam.conn !== this) cam.conn.terminate();
    cam.conn = this;
    this.cam = cam;
  }

  onConfig(body: Buffer): void {
    if (body.length < 4) { this.terminate(); return; }
    const sl = body.readUInt16BE(0);
    if (sl < 1 || 2 + sl + 2 > body.length) { this.terminate(); return; }
    const pl = body.readUInt16BE(2 + sl);
    if (pl < 1 || 4 + sl + pl !== body.length) { this.terminate(); return; }
    const sps = Buffer.from(body.subarray(2, 2 + sl));
    const pps = Buffer.from(body.subarray(4 + sl, 4 + sl + pl));
    if (this.config && this.config.sps.equals(sps) && this.config.pps.equals(pps)) return;
    this.endTimeline();
    this.config = { sps, pps };
  }

  onFrameMsg(body: Buffer): void {
    if (!this.config || body.length < 14) { this.terminate(); return; }
    const flags = body[0];
    if (flags & 0xfe) { this.terminate(); return; }
    const pts = body.readBigUInt64BE(1);
    let off = 9;
    while (off < body.length) {
      if (off + 4 > body.length) { this.terminate(); return; }
      const n = body.readUInt32BE(off);
      if (n === 0 || off + 4 + n > body.length) { this.terminate(); return; }
      off += 4 + n;
    }
    this.onFrame(pts, (flags & 1) === 1, body.subarray(9));
  }

  dropSeg(): void {
    if (this.held) {
      this.release(this.held.data.length);
      this.held = null;
    }
    this.seg = null;
  }

  onFrame(pts: bigint, key: boolean, data: Buffer): void {
    let cont = false;
    let d = 0;
    if (this.prevPts !== null) {
      const diff = pts - this.prevPts;
      if (diff > 0n && diff <= JUMP_MAX) {
        cont = true;
        d = Number(diff);
      }
    }
    if (this.seg && this.seg.failed) this.dropSeg();
    const h = this.held;
    if (h) {
      this.held = null;
      const seg = this.seg;
      if (!seg) {
        this.release(h.data.length);
      } else if (cont) {
        seg.append({ data: h.data, dur: d, key: h.key });
      } else {
        seg.append({ data: h.data, dur: this.prevDur ?? DEFAULT_DUR, key: h.key });
        seg.close();
        this.seg = null;
      }
    }
    this.prevDur = cont ? d : null;
    this.prevPts = pts;
    if (this.seg) {
      if (!cont) {
        this.seg.close();
        this.seg = null;
      } else {
        const rel = Number(pts - this.seg.firstPts);
        if ((key && rel >= SEG_MIN) || rel >= SEG_MAX) {
          this.seg.close();
          this.seg = null;
        }
      }
    }
    if (!this.seg) {
      if (!key || !this.cam || !this.config) return;
      this.seg = new Segment(this.cam, this, pts, this.config);
    }
    this.held = { pts, key, data };
    this.addBuffered(data.length);
  }

  // The timeline ends (configuration change or end of connection): the held
  // frame takes the duration of the frame before it, and the segment is closed.
  endTimeline(): void {
    if (this.seg && this.seg.failed) this.dropSeg();
    const h = this.held;
    if (h) {
      this.held = null;
      if (this.seg) this.seg.append({ data: h.data, dur: this.prevDur ?? DEFAULT_DUR, key: h.key });
      else this.release(h.data.length);
    }
    if (this.seg) {
      this.seg.close();
      this.seg = null;
    }
    this.prevPts = null;
    this.prevDur = null;
  }

  terminate(): void {
    if (this.ended) return;
    this.ended = true;
    this.endTimeline();
    if (this.cam && this.cam.conn === this) this.cam.conn = null;
    this.chunks = [];
    this.chunkBytes = 0;
    this.socket.destroy();
  }
}

// ---------------------------------------------------------------- main

process.on('uncaughtException', (e: any) => logErr('uncaught', e));
process.on('unhandledRejection', (e: any) => logErr('unhandled', e));

async function main(): Promise<void> {
  try {
    await fsp.mkdir(VIDEO_DIR, { recursive: true });
  } catch (e) {
    logErr('mkdir ' + VIDEO_DIR, e);
  }
  const server = net.createServer((socket: any) => {
    new Conn(socket);
  });
  const listen = () => server.listen(PORT, '127.0.0.1');
  server.on('error', (e: any) => {
    logErr('listen', e);
    if (!server.listening) setTimeout(listen, 300);
  });
  listen();
  requestSweep();
  setInterval(tick, FLUSH_MS);
  setInterval(() => {
    if (sweepAll || sweepDirs.size > 0) sweep().catch((e) => logErr('sweep', e));
  }, 1000);
}

main().catch((e) => {
  logErr('fatal', e);
  process.exit(1);
});
