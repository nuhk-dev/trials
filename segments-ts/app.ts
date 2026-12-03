// Segments: records H.264 camera streams into fragmented MP4 segment files.
// Runs with `node app.ts` (Node 24 type stripping: only erasable TypeScript syntax is used).

import * as fs from 'node:fs';
import * as net from 'node:net';
import * as path from 'node:path';
import * as crypto from 'node:crypto';

const PORT = Number(process.env.PORT ?? '0');
const VIDEO_DIR = path.resolve(process.env.VIDEO_DIR ?? './video');

const MAX_BODY = 4 * 1024 * 1024;
const CAMERA_RE = /^[a-z0-9-]{1,40}$/;
const TMP_RE = /^\.(\d{1,20})-[0-9a-f]{1,64}\.tmp$/;
const T_HELLO = 0x48; // 'H'
const T_CONFIG = 0x43; // 'C'
const T_FRAME = 0x46; // 'F'
const FLAG_SYNC = 0x02000000; // sample_depends_on = 2
const FLAG_NONSYNC = 0x01010000; // sample_depends_on = 1, sample_is_non_sync_sample = 1
const KEY_SPLIT = 180000n; // 2 s at 90 kHz
const MAX_SPLIT = 5400000n; // 60 s
const MAX_JUMP = 450000n; // 5 s
const DEFAULT_DUR = 3600;
const FRAG_HDR = 108; // moof (100) + mdat header (8)
const SYNC_INTERVAL_MS = 250;
const RETRY_INTERVAL_MS = 1000;

function log(...args: unknown[]): void {
  try {
    console.error('[segments]', ...args);
  } catch {
    // ignore
  }
}

function errCode(e: unknown): string {
  if (e && typeof e === 'object' && 'code' in e) return String((e as { code: unknown }).code);
  return '';
}

function closeQuiet(fd: number): void {
  try {
    fs.closeSync(fd);
  } catch {
    // ignore
  }
}

function unlinkQuiet(p: string): void {
  try {
    fs.unlinkSync(p);
  } catch {
    // ignore
  }
}

function fsyncDirSync(dir: string): void {
  let fd = -1;
  try {
    fd = fs.openSync(dir, 'r');
    fs.fsyncSync(fd);
  } catch {
    // ignore
  } finally {
    if (fd >= 0) closeQuiet(fd);
  }
}

function fsyncDirAsync(dir: string): void {
  fs.open(dir, 'r', (err, fd) => {
    if (err) return;
    fs.fsync(fd, () => {
      fs.close(fd, () => {});
    });
  });
}

// Writes all of the buffers at the given file position or throws.
function writeAll(fd: number, bufs: Buffer[], pos: number): void {
  let total = 0;
  for (const b of bufs) total += b.length;
  const n = fs.writevSync(fd, bufs, pos);
  if (n === total) return;
  const all = Buffer.concat(bufs);
  let off = n;
  while (off < total) {
    const k = fs.writeSync(fd, all, off, total - off, pos + off);
    if (k <= 0) throw new Error('short write');
    off += k;
  }
}

// ---------------------------------------------------------------- MP4 boxes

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

function zeros(n: number): Buffer {
  return Buffer.alloc(n);
}

function str(s: string): Buffer {
  return Buffer.from(s, 'latin1');
}

function box(type: string, ...parts: Buffer[]): Buffer {
  const body = Buffer.concat(parts);
  const h = Buffer.alloc(8);
  h.writeUInt32BE(8 + body.length, 0);
  h.write(type, 4, 'latin1');
  return Buffer.concat([h, body]);
}

function fullbox(type: string, version: number, flags: number, ...parts: Buffer[]): Buffer {
  return box(type, u32(((version & 0xff) * 0x1000000 + (flags & 0xffffff)) >>> 0), ...parts);
}

function matrix(): Buffer {
  return Buffer.concat([0x00010000, 0, 0, 0, 0x00010000, 0, 0, 0, 0x40000000].map((v) => u32(v)));
}

function initSegment(width: number, height: number, sps: Buffer, pps: Buffer): Buffer {
  const ftyp = box('ftyp', str('isom'), u32(0x200), str('isom'), str('iso6'), str('avc1'), str('mp41'));
  const mvhd = fullbox(
    'mvhd', 0, 0,
    u32(0), u32(0), u32(90000), u32(0),
    u32(0x00010000), u16(0x0100), zeros(2), zeros(8),
    matrix(), zeros(24), u32(2),
  );
  const tkhd = fullbox(
    'tkhd', 0, 3,
    u32(0), u32(0), u32(1), u32(0), u32(0),
    zeros(8), u16(0), u16(0), u16(0), zeros(2),
    matrix(), u32(width * 65536), u32(height * 65536),
  );
  const mdhd = fullbox('mdhd', 0, 0, u32(0), u32(0), u32(90000), u32(0), u16(0x55c4), u16(0));
  const hdlr = fullbox('hdlr', 0, 0, u32(0), str('vide'), zeros(12), str('VideoHandler\0'));
  const vmhd = fullbox('vmhd', 0, 1, zeros(8));
  const dinf = box('dinf', fullbox('dref', 0, 0, u32(1), fullbox('url ', 0, 1)));
  const avcC = box(
    'avcC',
    Buffer.from([1, sps.length > 1 ? sps[1] : 0, sps.length > 2 ? sps[2] : 0, sps.length > 3 ? sps[3] : 0, 0xff, 0xe1]),
    u16(sps.length), sps,
    Buffer.from([1]),
    u16(pps.length), pps,
  );
  const avc1 = box(
    'avc1',
    zeros(6), u16(1),
    u16(0), u16(0), zeros(12),
    u16(width), u16(height),
    u32(0x00480000), u32(0x00480000),
    u32(0), u16(1), zeros(32),
    u16(0x0018), u16(0xffff),
    avcC,
  );
  const stsd = fullbox('stsd', 0, 0, u32(1), avc1);
  const stts = fullbox('stts', 0, 0, u32(0));
  const stsc = fullbox('stsc', 0, 0, u32(0));
  const stsz = fullbox('stsz', 0, 0, u32(0), u32(0));
  const stco = fullbox('stco', 0, 0, u32(0));
  const stbl = box('stbl', stsd, stts, stsc, stsz, stco);
  const minf = box('minf', vmhd, dinf, stbl);
  const mdia = box('mdia', mdhd, hdlr, minf);
  const trak = box('trak', tkhd, mdia);
  const mvex = box('mvex', fullbox('trex', 0, 0, u32(1), u32(1), u32(0), u32(0), u32(0)));
  const moov = box('moov', mvhd, trak, mvex);
  return Buffer.concat([ftyp, moov]);
}

// One fragment = one sample: moof (mfhd, traf(tfhd, tfdt, trun)) + mdat header.
function fragHeader(seq: number, tfdt: bigint, dur: number, size: number, key: boolean): Buffer {
  const h = Buffer.alloc(FRAG_HDR);
  h.writeUInt32BE(100, 0); h.write('moof', 4, 'latin1');
  h.writeUInt32BE(16, 8); h.write('mfhd', 12, 'latin1'); h.writeUInt32BE(0, 16); h.writeUInt32BE(seq, 20);
  h.writeUInt32BE(76, 24); h.write('traf', 28, 'latin1');
  h.writeUInt32BE(16, 32); h.write('tfhd', 36, 'latin1'); h.writeUInt32BE(0x00020000, 40); h.writeUInt32BE(1, 44);
  h.writeUInt32BE(20, 48); h.write('tfdt', 52, 'latin1'); h.writeUInt32BE(0x01000000, 56); h.writeBigUInt64BE(tfdt, 60);
  h.writeUInt32BE(32, 68); h.write('trun', 72, 'latin1'); h.writeUInt32BE(0x00000701, 76);
  h.writeUInt32BE(1, 80); h.writeUInt32BE(FRAG_HDR, 84);
  h.writeUInt32BE(dur, 88); h.writeUInt32BE(size, 92); h.writeUInt32BE(key ? FLAG_SYNC : FLAG_NONSYNC, 96);
  h.writeUInt32BE(size + 8, 100); h.write('mdat', 104, 'latin1');
  return h;
}

function validNals(b: Buffer): boolean {
  if (b.length === 0) return false;
  let off = 0;
  while (off < b.length) {
    if (off + 4 > b.length) return false;
    const n = b.readUInt32BE(off);
    if (n === 0 || off + 4 + n > b.length) return false;
    off += 4 + n;
  }
  return true;
}

// ---------------------------------------------------------------- segments

const openSegments = new Set<Segment>();
const knownDirs = new Set<string>();
const retries: Array<{ tmp: string; final: string; dir: string }> = [];

function ensureDir(dir: string): void {
  if (knownDirs.has(dir)) return;
  let created = false;
  try {
    fs.mkdirSync(dir);
    created = true;
  } catch (e) {
    if (errCode(e) !== 'EEXIST') throw e;
  }
  if (created) fsyncDirSync(VIDEO_DIR);
  knownDirs.add(dir);
}

// Gives the temp file its segment name. Returns false if it should be retried.
function commit(tmp: string, final: string, dir: string): boolean {
  try {
    if (fs.existsSync(final)) fs.unlinkSync(tmp); // never replace a named segment
    else fs.renameSync(tmp, final);
  } catch (e) {
    if (errCode(e) === 'ENOENT' && !fs.existsSync(tmp)) return true;
    return false;
  }
  fsyncDirAsync(dir);
  return true;
}

class Segment {
  dir: string;
  tmp: string;
  startStr: string;
  firstPts: bigint;
  fd: number;
  size: number;
  seq = 0;
  endRel = 0;
  dirty = true;
  dead = false;
  finalizing = false;
  syncing: Promise<void> | null = null;
  done: Promise<void> | null = null;

  constructor(dir: string, tmp: string, startStr: string, firstPts: bigint, fd: number, size: number) {
    this.dir = dir;
    this.tmp = tmp;
    this.startStr = startStr;
    this.firstPts = firstPts;
    this.fd = fd;
    this.size = size;
  }

  // Appends one sample as its own fragment. On failure the file is cut back to
  // its last complete fragment and the segment accepts nothing more.
  append(pts: bigint, key: boolean, data: Buffer, dur: number): boolean {
    if (this.dead || this.finalizing) return false;
    const rel = pts - this.firstPts;
    const hdr = fragHeader(this.seq + 1, rel, dur, data.length, key);
    try {
      writeAll(this.fd, [hdr, data], this.size);
    } catch (e) {
      const c = errCode(e);
      if (c !== 'ENOSPC' && c !== 'EDQUOT') log('write failed', this.tmp, e);
      try {
        fs.ftruncateSync(this.fd, this.size);
      } catch {
        // ignore; checked again at finalize
      }
      this.dead = true;
      return false;
    }
    this.size += hdr.length + data.length;
    this.seq++;
    this.endRel = Number(rel) + dur;
    this.dirty = true;
    return true;
  }

  sync(): void {
    if (this.syncing || !this.dirty || this.finalizing) return;
    this.dirty = false;
    this.syncing = new Promise<void>((resolve) => {
      fs.fsync(this.fd, (err) => {
        if (err) this.dirty = true;
        this.syncing = null;
        resolve();
      });
    });
  }

  finalize(): Promise<void> {
    if (!this.done) this.done = this.doFinalize().catch((e) => log('finalize failed', this.tmp, e));
    return this.done;
  }

  async doFinalize(): Promise<void> {
    this.finalizing = true;
    openSegments.delete(this);
    while (this.syncing) await this.syncing;
    if (this.seq === 0) {
      closeQuiet(this.fd);
      unlinkQuiet(this.tmp);
      fsyncDirAsync(this.dir);
      return;
    }
    if (this.dead) {
      try {
        fs.ftruncateSync(this.fd, this.size);
      } catch {
        // ignore
      }
    }
    const fd = this.fd;
    await new Promise<void>((resolve) => fs.fsync(fd, () => resolve()));
    closeQuiet(fd);
    const final = path.join(this.dir, `${this.startStr}-${Math.floor(this.endRel / 90)}.mp4`);
    if (!commit(this.tmp, final, this.dir)) retries.push({ tmp: this.tmp, final, dir: this.dir });
  }
}

function openSegment(
  camera: string, epoch: number, firstPts: bigint,
  width: number, height: number, sps: Buffer, pps: Buffer,
): Segment | null {
  const dir = path.join(VIDEO_DIR, camera);
  let fd = -1;
  let tmp = '';
  try {
    ensureDir(dir);
    const start = BigInt(epoch) + firstPts / 90n;
    const startStr = start.toString().padStart(13, '0');
    tmp = path.join(dir, `.${startStr}-${crypto.randomBytes(8).toString('hex')}.tmp`);
    fd = fs.openSync(tmp, 'wx');
    const init = initSegment(width, height, sps, pps);
    writeAll(fd, [init], 0);
    const seg = new Segment(dir, tmp, startStr, firstPts, fd, init.length);
    openSegments.add(seg);
    fsyncDirAsync(dir);
    return seg;
  } catch (e) {
    const c = errCode(e);
    if (c === 'ENOENT') knownDirs.delete(dir);
    if (c !== 'ENOSPC' && c !== 'EDQUOT') log('cannot open segment', dir, e);
    if (fd >= 0) {
      closeQuiet(fd);
      unlinkQuiet(tmp);
    }
    return null;
  }
}

// ---------------------------------------------------------------- connections

type Pending = { pts: bigint; key: boolean; data: Buffer; seg: Segment | null };

const cameras = new Map<string, Conn>();
const conns = new Set<Conn>();

class Conn {
  sock: net.Socket;
  chunks: Buffer[] = [];
  total = 0;
  type = -1;
  need = -1;
  finished = false;
  finishP: Promise<void> | null = null;

  hello = false;
  camera = '';
  epoch = 0;
  width = 0;
  height = 0;

  cfg: Buffer | null = null;
  sps: Buffer = Buffer.alloc(0);
  pps: Buffer = Buffer.alloc(0);
  cfgChanged = false;

  pending: Pending | null = null;
  prevDur: number | null = null; // duration of the frame before `pending` in its timeline
  seg: Segment | null = null;

  constructor(sock: net.Socket) {
    this.sock = sock;
    conns.add(this);
    sock.on('data', (c: Buffer) => this.onData(c));
    sock.on('end', () => { this.finish(); });
    sock.on('close', () => { this.finish(); });
    sock.on('error', () => { this.finish(); });
  }

  take(n: number): Buffer {
    if (n === 0) return Buffer.alloc(0);
    const first = this.chunks[0];
    if (first.length >= n) {
      const out = first.subarray(0, n);
      if (first.length === n) this.chunks.shift();
      else this.chunks[0] = first.subarray(n);
      this.total -= n;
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
    this.total -= n;
    return out;
  }

  onData(chunk: Buffer): void {
    if (this.finished) return;
    try {
      this.chunks.push(chunk);
      this.total += chunk.length;
      this.parse();
    } catch (e) {
      log('connection error', this.camera, e);
      this.finish();
    }
  }

  parse(): void {
    while (!this.finished) {
      if (this.need < 0) {
        if (this.total < 5) return;
        const h = this.take(5);
        const t = h[0];
        const len = h.readUInt32BE(1);
        const known = t === T_HELLO || t === T_CONFIG || t === T_FRAME;
        const order = this.hello ? t !== T_HELLO : t === T_HELLO;
        if (len > MAX_BODY || !known || !order) {
          this.finish();
          return;
        }
        this.type = t;
        this.need = len;
      }
      if (this.total < this.need) return;
      const body = this.take(this.need);
      const t = this.type;
      this.need = -1;
      this.type = -1;
      let ok = false;
      if (t === T_HELLO) ok = this.onHello(body);
      else if (t === T_CONFIG) ok = this.onConfig(body);
      else if (t === T_FRAME) ok = this.onFrameMsg(body);
      if (!ok) {
        this.finish();
        return;
      }
    }
  }

  onHello(body: Buffer): boolean {
    if (this.hello) return false;
    let j: unknown;
    try {
      j = JSON.parse(body.toString('utf8'));
    } catch {
      return false;
    }
    if (!j || typeof j !== 'object' || Array.isArray(j)) return false;
    const o = j as Record<string, unknown>;
    const { camera, epoch, width, height } = o;
    if (typeof camera !== 'string' || !CAMERA_RE.test(camera)) return false;
    if (typeof epoch !== 'number' || !Number.isInteger(epoch) || epoch < 0) return false;
    if (typeof width !== 'number' || !Number.isInteger(width) || width < 16 || width > 8192) return false;
    if (typeof height !== 'number' || !Number.isInteger(height) || height < 16 || height > 8192) return false;
    this.hello = true;
    this.camera = camera;
    this.epoch = epoch;
    this.width = width;
    this.height = height;
    const old = cameras.get(camera);
    cameras.set(camera, this);
    if (old && old !== this) old.finish();
    return true;
  }

  onConfig(body: Buffer): boolean {
    if (body.length < 4) return false;
    const spsLen = body.readUInt16BE(0);
    if (spsLen === 0 || 2 + spsLen + 2 > body.length) return false;
    const ppsLen = body.readUInt16BE(2 + spsLen);
    if (ppsLen === 0 || 4 + spsLen + ppsLen !== body.length) return false;
    if (this.cfg && this.cfg.equals(body)) return true;
    const copy = Buffer.from(body);
    if (this.cfg) this.cfgChanged = true;
    this.cfg = copy;
    this.sps = copy.subarray(2, 2 + spsLen);
    this.pps = copy.subarray(4 + spsLen, 4 + spsLen + ppsLen);
    return true;
  }

  onFrameMsg(body: Buffer): boolean {
    if (!this.cfg) return false;
    if (body.length < 9 + 5) return false;
    const flags = body[0];
    if ((flags & 0xfe) !== 0) return false;
    const pts = body.readBigUInt64BE(1);
    const data = body.subarray(9);
    if (!validNals(data)) return false;
    this.onFrame((flags & 1) === 1, pts, data);
    return true;
  }

  onFrame(key: boolean, pts: bigint, data: Buffer): void {
    const P = this.pending;
    if (P) {
      const brk = this.cfgChanged || pts <= P.pts || pts - P.pts > MAX_JUMP;
      const dur = brk ? (this.prevDur ?? DEFAULT_DUR) : Number(pts - P.pts);
      if (P.seg && P.seg === this.seg) this.writeFrame(P, dur);
      this.prevDur = brk ? null : dur;
      if (brk) this.endSegment();
    }
    this.cfgChanged = false;
    if (this.seg) {
      const rel = pts - this.seg.firstPts;
      if ((key && rel >= KEY_SPLIT) || rel >= MAX_SPLIT) this.endSegment();
    }
    if (!this.seg && key) {
      this.seg = openSegment(this.camera, this.epoch, pts, this.width, this.height, this.sps, this.pps);
    }
    this.pending = { pts, key, data, seg: this.seg };
  }

  writeFrame(P: Pending, dur: number): void {
    const seg = this.seg;
    if (!seg) return;
    if (!seg.append(P.pts, P.key, P.data, dur)) this.endSegment();
  }

  endSegment(): Promise<void> {
    const s = this.seg;
    this.seg = null;
    return s ? s.finalize() : Promise.resolve();
  }

  finish(): Promise<void> {
    if (this.finishP) return this.finishP;
    if (this.finished) return Promise.resolve();
    this.finished = true;
    try {
      const P = this.pending;
      this.pending = null;
      if (P && P.seg && P.seg === this.seg) this.writeFrame(P, this.prevDur ?? DEFAULT_DUR);
    } catch (e) {
      log('finish error', this.camera, e);
    }
    this.finishP = this.endSegment();
    if (this.hello && cameras.get(this.camera) === this) cameras.delete(this.camera);
    conns.delete(this);
    this.chunks = [];
    this.total = 0;
    try {
      this.sock.destroy();
    } catch {
      // ignore
    }
    return this.finishP;
  }
}

// ---------------------------------------------------------------- recovery

function readAt(fd: number, pos: number, len: number): Buffer {
  const b = Buffer.alloc(len);
  let off = 0;
  while (off < len) {
    const n = fs.readSync(fd, b, off, len - off, pos + off);
    if (n <= 0) break;
    off += n;
  }
  return off === len ? b : b.subarray(0, off);
}

const CONTAINERS = new Set(['moov', 'trak', 'mdia', 'minf', 'dinf', 'stbl', 'mvex']);

function checkBoxes(b: Buffer, start: number, end: number, depth: number): boolean {
  if (depth > 12) return false;
  let p = start;
  while (p < end) {
    if (end - p < 8) return false;
    const sz = b.readUInt32BE(p);
    const t = b.toString('latin1', p + 4, p + 8);
    if (sz < 8 || p + sz > end) return false;
    let inner = -1;
    if (CONTAINERS.has(t)) inner = p + 8;
    else if (t === 'stsd' || t === 'dref') inner = p + 16;
    else if (t === 'avc1') inner = p + 86;
    if (inner >= 0) {
      if (inner > p + sz) return false;
      if (!checkBoxes(b, inner, p + sz, depth + 1)) return false;
    }
    p += sz;
  }
  return true;
}

type Frag = { tfdt: bigint; dur: number; size: number };

function parseFrag(h: Buffer, seq: number, tfdtExp: bigint): Frag | null {
  if (h.length < FRAG_HDR) return null;
  const eq = (off: number, v: number): boolean => h.readUInt32BE(off) === v;
  const ty = (off: number, s: string): boolean => h.toString('latin1', off, off + 4) === s;
  if (!(eq(0, 100) && ty(4, 'moof') && eq(8, 16) && ty(12, 'mfhd') && eq(16, 0) && eq(20, seq)
    && eq(24, 76) && ty(28, 'traf') && eq(32, 16) && ty(36, 'tfhd') && eq(40, 0x00020000) && eq(44, 1)
    && eq(48, 20) && ty(52, 'tfdt') && eq(56, 0x01000000)
    && eq(68, 32) && ty(72, 'trun') && eq(76, 0x00000701) && eq(80, 1) && eq(84, FRAG_HDR)
    && ty(104, 'mdat'))) return null;
  const tfdt = h.readBigUInt64BE(60);
  if (tfdt !== tfdtExp) return null;
  const dur = h.readUInt32BE(88);
  const size = h.readUInt32BE(92);
  const flags = h.readUInt32BE(96);
  if (dur === 0 || size < 5 || size > MAX_BODY || h.readUInt32BE(100) !== size + 8) return null;
  if (flags !== FLAG_SYNC && flags !== FLAG_NONSYNC) return null;
  if (seq === 1 && flags !== FLAG_SYNC) return null;
  return { tfdt, dur, size };
}

// Turns a temp file left by a previous run into a segment holding its longest
// valid prefix of complete fragments, or removes it.
function recoverFile(dir: string, name: string): void {
  const p = path.join(dir, name);
  const m = TMP_RE.exec(name);
  if (!m) {
    unlinkQuiet(p);
    return;
  }
  const fd = fs.openSync(p, 'r+');
  let open = true;
  const close = (): void => {
    if (open) closeQuiet(fd);
    open = false;
  };
  let end = 0;
  let endRel = 0n;
  try {
    const size = fs.fstatSync(fd).size;
    const head = readAt(fd, 0, Math.min(size, 40));
    if (head.length >= 40 && head.readUInt32BE(0) === 32 && head.toString('latin1', 4, 8) === 'ftyp'
      && head.toString('latin1', 36, 40) === 'moov') {
      const moovSize = head.readUInt32BE(32);
      if (moovSize >= 8 && moovSize <= (1 << 20) && 32 + moovSize <= size) {
        const moov = readAt(fd, 32, moovSize);
        if (moov.length === moovSize && checkBoxes(moov, 0, moovSize, 0)) {
          let pos = 32 + moovSize;
          let seq = 1;
          let expect = 0n;
          while (pos + FRAG_HDR <= size) {
            const h = readAt(fd, pos, FRAG_HDR);
            const f = parseFrag(h, seq, expect);
            if (!f) break;
            if (pos + FRAG_HDR + f.size > size) break;
            const data = readAt(fd, pos + FRAG_HDR, f.size);
            if (data.length !== f.size || !validNals(data)) break;
            pos += FRAG_HDR + f.size;
            seq++;
            expect = f.tfdt + BigInt(f.dur);
          }
          if (seq > 1) {
            end = pos;
            endRel = expect;
          }
        }
      }
    }
    if (end > 0) {
      const final = path.join(dir, `${m[1]}-${Math.floor(Number(endRel) / 90)}.mp4`);
      if (fs.existsSync(final)) {
        close();
        unlinkQuiet(p);
        return;
      }
      if (end < size) fs.ftruncateSync(fd, end);
      fs.fsyncSync(fd);
      close();
      fs.renameSync(p, final);
      return;
    }
  } catch (e) {
    close();
    throw e;
  }
  close();
  unlinkQuiet(p);
}

function scanLeftovers(): Array<[string, string]> {
  const out: Array<[string, string]> = [];
  let entries: fs.Dirent[] = [];
  try {
    entries = fs.readdirSync(VIDEO_DIR, { withFileTypes: true });
  } catch (e) {
    log('cannot read', VIDEO_DIR, e);
    return out;
  }
  for (const d of entries) {
    if (!d.isDirectory() || !CAMERA_RE.test(d.name)) continue;
    const dir = path.join(VIDEO_DIR, d.name);
    knownDirs.add(dir);
    let files: fs.Dirent[] = [];
    try {
      files = fs.readdirSync(dir, { withFileTypes: true });
    } catch (e) {
      log('cannot read', dir, e);
      continue;
    }
    for (const f of files) {
      if (f.name.startsWith('.') && f.isFile()) out.push([dir, f.name]);
    }
  }
  return out;
}

function recoverAll(list: Array<[string, string]>): void {
  const dirs = new Set<string>();
  for (const [dir, name] of list) {
    try {
      recoverFile(dir, name);
    } catch (e) {
      log('recovery failed', path.join(dir, name), e);
    }
    dirs.add(dir);
  }
  for (const d of dirs) fsyncDirSync(d);
}

// ---------------------------------------------------------------- main

process.on('uncaughtException', (e) => log('uncaught', e));
process.on('unhandledRejection', (e) => log('unhandled', e));

try {
  fs.mkdirSync(VIDEO_DIR, { recursive: true });
} catch (e) {
  log('cannot create', VIDEO_DIR, e);
}

const leftovers = scanLeftovers();
let recovered = false;
function runRecovery(): void {
  if (recovered) return;
  recovered = true;
  recoverAll(leftovers);
}

const server = net.createServer({ noDelay: true }, (sock) => {
  try {
    new Conn(sock);
  } catch (e) {
    log('accept failed', e);
    sock.destroy();
  }
});
server.on('error', (e) => {
  log('listen error', e);
  setTimeout(listen, 500);
});
function listen(): void {
  try {
    server.listen(PORT, '127.0.0.1', () => setImmediate(runRecovery));
  } catch (e) {
    log('listen failed', e);
    setTimeout(listen, 500);
  }
}
listen();
setTimeout(runRecovery, 2000);

setInterval(() => {
  for (const s of openSegments) s.sync();
}, SYNC_INTERVAL_MS);

setInterval(() => {
  if (retries.length === 0) return;
  const list = retries.splice(0, retries.length);
  for (const r of list) {
    if (!commit(r.tmp, r.final, r.dir)) retries.push(r);
  }
}, RETRY_INTERVAL_MS);

let stopping = false;
async function shutdown(): Promise<void> {
  if (stopping) return;
  stopping = true;
  try {
    server.close();
  } catch {
    // ignore
  }
  const ps: Promise<void>[] = [];
  for (const c of Array.from(conns)) ps.push(c.finish());
  await Promise.all(ps);
  for (const r of retries.splice(0, retries.length)) commit(r.tmp, r.final, r.dir);
  process.exit(0);
}
process.on('SIGTERM', () => { void shutdown(); });
process.on('SIGINT', () => { void shutdown(); });
