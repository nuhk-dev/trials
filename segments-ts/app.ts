// Camera recording service: H.264 over TCP -> fragmented MP4 segments.
// Everything is written inside $VIDEO_DIR. Durability: append + fsync per
// fragment; recovery on startup finalizes any dot-prefixed temp file.

import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import { pathToFileURL } from 'node:url';

const MS = 90; // PTS ticks per millisecond (90 kHz)
const TWO_SEC = 180_000;
const FIVE_SEC = 450_000;
const SIXTY_SEC = 5_400_000;
const LONE_DUR = 3600; // ticks, duration of a segment's only frame
const MAX_BODY = 4 * 1024 * 1024;

// ---------------------------------------------------------------- mp4 boxes

class ByteWriter {
  private parts: Buffer[] = [];
  size = 0;
  u8(v: number): this { this.parts.push(Buffer.from([v & 0xff])); this.size += 1; return this; }
  u16(v: number): this { const b = Buffer.alloc(2); b.writeUInt16BE(v & 0xffff, 0); this.parts.push(b); this.size += 2; return this; }
  u32(v: number): this { const b = Buffer.alloc(4); b.writeUInt32BE(v >>> 0, 0); this.parts.push(b); this.size += 4; return this; }
  bytes(b: Buffer): this { this.parts.push(b); this.size += b.length; return this; }
  zeros(n: number): this { if (n > 0) this.parts.push(Buffer.alloc(n)); this.size += n; return this; }
  str(s: string): this { const b = Buffer.from(s, 'latin1'); this.parts.push(b); this.size += b.length; return this; }
  toBuffer(): Buffer { return Buffer.concat(this.parts, this.size); }
}

function u32buf(v: number): Buffer { const b = Buffer.alloc(4); b.writeUInt32BE(v >>> 0, 0); return b; }

function mkbox(type: string, payload: Buffer): Buffer {
  const out = Buffer.alloc(payload.length + 8);
  out.writeUInt32BE(payload.length + 8, 0);
  out.write(type, 4, 8, 'latin1');
  payload.copy(out, 8);
  return out;
}

function vf(version: number, flags: number): Buffer {
  const b = Buffer.alloc(4);
  b.writeUInt8(version, 0);
  b.writeUIntBE(flags, 1, 3);
  return b;
}

const MATRIX = [0x00010000, 0, 0, 0, 0x00010000, 0, 0, 0, 0x40000000];

function buildFtyp(): Buffer {
  return mkbox('ftyp', Buffer.concat([
    Buffer.from('isom', 'latin1'), u32buf(0x00000200),
    Buffer.from('isom', 'latin1'), Buffer.from('iso2', 'latin1'),
    Buffer.from('avc1', 'latin1'), Buffer.from('mp41', 'latin1'),
  ]));
}

function buildAvcC(sps: Buffer, pps: Buffer): Buffer {
  return Buffer.concat([
    Buffer.from([1, sps[1], sps[2], sps[3], 0xff, 0xe1]),
    u16buf(sps.length), sps,
    Buffer.from([1]), u16buf(pps.length), pps,
  ]);
}

function u16buf(v: number): Buffer { const b = Buffer.alloc(2); b.writeUInt16BE(v & 0xffff, 0); return b; }

function buildMoov(width: number, height: number, sps: Buffer, pps: Buffer): Buffer {
  const avc1 = mkbox('avc1', new ByteWriter()
    .zeros(6).u16(1)            // reserved, data_reference_index
    .u16(0).u16(0)              // pre_defined, reserved
    .zeros(12)                  // pre_defined x3
    .u16(width).u16(height)
    .u32(0x00480000).u32(0x00480000) // 72 dpi
    .u32(0).u16(1)              // reserved, frame_count
    .zeros(32)                  // compressor name
    .u16(0x0018).u16(0xffff)    // depth 24, pre_defined -1
    // fixed part ends here: 78 bytes before the first child box (ISO 14496-15)
    .bytes(mkbox('avcC', buildAvcC(sps, pps)))
    .toBuffer());

  const stbl = mkbox('stbl', Buffer.concat([
    mkbox('stsd', Buffer.concat([vf(0, 0), u32buf(1), avc1])),
    mkbox('stts', Buffer.concat([vf(0, 0), u32buf(0)])),
    mkbox('stsc', Buffer.concat([vf(0, 0), u32buf(0)])),
    mkbox('stsz', Buffer.concat([vf(0, 0), u32buf(0), u32buf(0)])),
    mkbox('stco', Buffer.concat([vf(0, 0), u32buf(0)])),
  ]));
  const minf = mkbox('minf', Buffer.concat([
    mkbox('vmhd', Buffer.concat([vf(0, 1), Buffer.alloc(8)])),
    mkbox('dinf', mkbox('dref', Buffer.concat([vf(0, 0), u32buf(1), mkbox('url ', vf(0, 1))]))),
    stbl,
  ]));
  const mdia = mkbox('mdia', Buffer.concat([
    mkbox('mdhd', Buffer.concat([vf(0, 0), u32buf(0), u32buf(0), u32buf(90000), u32buf(0), u16buf(0x55c4), u16buf(0)])),
    mkbox('hdlr', Buffer.concat([vf(0, 0), u32buf(0), Buffer.from('vide', 'latin1'), Buffer.alloc(12), Buffer.from('VideoHandler\0', 'latin1')])),
    minf,
  ]));
  const tkhd = mkbox('tkhd', Buffer.concat([
    vf(0, 3), u32buf(0), u32buf(0), u32buf(1), u32buf(0), u32buf(0),
    u32buf(0), u32buf(0),
    u16buf(0), u16buf(0), u16buf(0), u16buf(0),
    ...MATRIX.map(u32buf),
    u32buf(width << 16), u32buf(height << 16),
  ]));
  const trak = mkbox('trak', Buffer.concat([tkhd, mdia]));
  const mvhd = mkbox('mvhd', Buffer.concat([
    vf(0, 0), u32buf(0), u32buf(0), u32buf(1000), u32buf(0),
    u32buf(0x00010000), u16buf(0x0100), u16buf(0), u32buf(0), u32buf(0),
    ...MATRIX.map(u32buf),
    Buffer.alloc(24), u32buf(2),
  ]));
  const trex = mkbox('trex', Buffer.concat([vf(0, 0), u32buf(1), u32buf(1), u32buf(0), u32buf(0), u32buf(0)]));
  return mkbox('moov', Buffer.concat([mvhd, trak, mkbox('mvex', trex)]));
}

// ISO 14496-12 sample flags: bit 16 = sample_is_non_sync_sample.
const KEY_FLAGS = 0x02000000;   // sample_depends_on=2, sync sample
const NONKEY_FLAGS = 0x01010000; // sample_depends_on=1, sample_is_non_sync_sample=1

// moof for exactly one sample; fixed size, so sample 0's duration sits at
// moofOffset + SAMPLE0_DUR_OFF.
// layout: hdr 8, mfhd 16, traf hdr 8 + tfhd 16 + tfdt 16 + trun 32 = 96
const MOOF_SIZE = 96;
const SAMPLE0_DUR_OFF = 84;

function buildMoof(seq: number, baseDecodeTime: number, duration: number, size: number, key: boolean): Buffer {
  const mfhd = mkbox('mfhd', Buffer.concat([vf(0, 0), u32buf(seq)]));
  const tfhd = mkbox('tfhd', Buffer.concat([vf(0, 0x020000), u32buf(1)]));
  const tfdt = mkbox('tfdt', Buffer.concat([vf(0, 0), u32buf(baseDecodeTime)]));
  // flags: data-offset(0x1) | sample-duration(0x100) | sample-size(0x200) | sample-flags(0x400)
  const trun = mkbox('trun', Buffer.concat([
    vf(0, 0x000701), u32buf(1), u32buf(MOOF_SIZE + 8),
    u32buf(duration), u32buf(size), u32buf(key ? KEY_FLAGS : NONKEY_FLAGS),
  ]));
  const traf = mkbox('traf', Buffer.concat([tfhd, tfdt, trun]));
  return mkbox('moof', Buffer.concat([mfhd, traf]));
}

// --------------------------------------------------------- box inspection

export interface BoxRef { type: string; start: number; size: number }

export function topBoxes(buf: Buffer): BoxRef[] {
  const out: BoxRef[] = [];
  let i = 0;
  while (i + 8 <= buf.length) {
    const size = buf.readUInt32BE(i);
    const type = buf.toString('latin1', i + 4, i + 8);
    if (size < 8 || i + size > buf.length) break;
    out.push({ type, start: i, size });
    i += size;
  }
  return out;
}

function childBoxes(buf: Buffer): BoxRef[] { return topBoxes(buf); }

export interface FragmentInfo { seq: number; tfdt: number; lastDur: number; samples: { dur: number; size: number; flags: number }[] }

export function parseMoof(moof: Buffer): FragmentInfo | null {
  // moof: payload of the moof box; children boxes: mfhd, traf
  let seq = -1; let tfdt = -1;
  const samples: FragmentInfo['samples'] = [];
  for (const b of topBoxes(moof)) {
    if (b.type === 'mfhd') seq = moof.readUInt32BE(b.start + 12);
    if (b.type !== 'traf') continue;
    const traf = moof.subarray(b.start + 8, b.start + b.size);
    for (const c of topBoxes(traf)) {
      const cb = traf.subarray(c.start + 8, c.start + c.size);
      if (c.type === 'tfdt') {
        if (cb[0] === 1) tfdt = Number(cb.readBigUInt64BE(4));
        else tfdt = cb.readUInt32BE(4);
      }
      if (c.type === 'trun') {
        const flags = cb.readUIntBE(1, 3);
        const count = cb.readUInt32BE(4);
        let p = 8;
        if (flags & 0x1) p += 4; // data offset
        if (flags & 0x4) p += 4; // first sample flags
        const per = ((flags & 0x100) ? 4 : 0) + ((flags & 0x200) ? 4 : 0)
          + ((flags & 0x400) ? 4 : 0) + ((flags & 0x800) ? 4 : 0);
        if (per === 0 || p + count * per > cb.length) return null;
        for (let s = 0; s < count; s++) {
          let dur = 0, size = 0, fl = 0;
          if (flags & 0x100) { dur = cb.readUInt32BE(p); p += 4; }
          if (flags & 0x200) { size = cb.readUInt32BE(p); p += 4; }
          if (flags & 0x400) { fl = cb.readUInt32BE(p); p += 4; }
          if (flags & 0x800) p += 4; // composition offsets
          samples.push({ dur, size, flags: fl });
        }
      }
    }
  }
  if (seq < 0 || tfdt < 0 || samples.length === 0) return null;
  return { seq, tfdt, lastDur: samples[samples.length - 1].dur, samples };
}

// ------------------------------------------------------------ segment file

function fsyncDir(dir: string): void {
  let fd = -1;
  try { fd = fs.openSync(dir, 'r'); fs.fsyncSync(fd); } catch { /* best effort */ }
  if (fd >= 0) try { fs.closeSync(fd); } catch { /* ignore */ }
}

// Writes all bytes; ENOSPC can return a short count. False when incomplete.
function writeAll(fd: number, buf: Buffer, offset: number): boolean {
  let done = 0;
  while (done < buf.length) {
    let n: number;
    try {
      n = fs.writeSync(fd, buf, done, buf.length - done, offset + done);
    } catch {
      return false;
    }
    if (n <= 0) return false;
    done += n;
  }
  return true;
}

// Atomically give the temp file its segment name; never overwrite.
// Returns false when the publish must be retried later.
function publish(tempPath: string, target: string, dir: string): boolean {
  try {
    fs.linkSync(tempPath, target);
    fs.unlinkSync(tempPath);
    fsyncDir(dir);
    return true;
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    if (code === 'EEXIST') {
      // a segment with this exact name already exists (replayed stream):
      // the named one wins; drop the duplicate temp
      try { fs.unlinkSync(tempPath); } catch { /* ignore */ }
      return true;
    }
    return false; // ENOSPC etc.: the closed temp file is retried from the tick loop
  }
}

export class SegmentWriter {
  fd: number | null = null;
  tempPath = '';
  seq = 0;
  firstPts = 0;
  lastPts = 0;
  lastDur = LONE_DUR;
  goodOffset = 0;
  lastDurOffset = -1;
  dirty = false;
  startMs = 0;
  dir: string;
  epoch: number;
  width: number;
  height: number;
  sps: Buffer;
  pps: Buffer;

  constructor(dir: string, epoch: number, width: number, height: number, sps: Buffer, pps: Buffer) {
    this.dir = dir;
    this.epoch = epoch;
    this.width = width;
    this.height = height;
    this.sps = sps;
    this.pps = pps;
  }

  live(): boolean { return this.fd !== null; }

  // Throws on I/O failure (e.g. ENOSPC); leaves no half-open file.
  start(firstPts: number): void {
    fs.mkdirSync(this.dir, { recursive: true });
    this.firstPts = firstPts;
    this.startMs = this.epoch + Math.floor(firstPts / MS);
    const name = `.tmp-${String(this.startMs).padStart(13, '0')}-${process.pid}-${randomBytes(5).toString('hex')}.mp4`;
    const p = path.join(this.dir, name);
    const fd = fs.openSync(p, 'wx');
    try {
      const head = Buffer.concat([buildFtyp(), buildMoov(this.width, this.height, this.sps, this.pps)]);
      if (!writeAll(fd, head, 0)) throw new Error('short write');
    } catch (e) {
      fs.closeSync(fd);
      try { fs.unlinkSync(p); } catch { /* ignore */ }
      throw e;
    }
    this.fd = fd;
    this.tempPath = p;
    this.goodOffset = 0;
    this.writeHeadDone();
  }

  private writeHeadDone(): void {
    const st = fs.fstatSync(this.fd as number);
    this.goodOffset = st.size;
    this.dirty = true;
  }

  // Appends one sample as one fragment. On write failure the frame is lost:
  // the file is truncated back to the last complete fragment.
  append(pts: number, key: boolean, data: Buffer): void {
    const fd = this.fd;
    if (fd === null) return;
    const dur = this.seq === 0 ? LONE_DUR : pts - this.lastPts;
    // The arriving frame fixes the previous sample's duration in place.
    if (this.lastDurOffset >= 0) writeAll(fd, u32buf(pts - this.lastPts), this.lastDurOffset);
    const moof = buildMoof(this.seq + 1, pts - this.firstPts, dur, data.length, key);
    const frag = Buffer.concat([moof, mkbox('mdat', data)]);
    if (writeAll(fd, frag, this.goodOffset)) {
      this.lastDurOffset = this.goodOffset + SAMPLE0_DUR_OFF;
      this.goodOffset += frag.length;
      this.seq += 1;
      this.lastPts = pts;
      this.lastDur = dur;
      this.dirty = true;
      return;
    }
    try {
      fs.ftruncateSync(fd, this.goodOffset);
      fs.fsyncSync(fd);
      this.dirty = false;
    } catch { /* disk still full; frame stays lost, retry next frame */ }
  }

  // Ends the segment at a frame-arrival cut: the last sample's duration is
  // the gap to that arriving frame (pts diff to the next sent frame).
  patchLastDur(gap: number): void {
    if (this.fd === null || this.lastDurOffset < 0 || gap <= 0) return;
    if (writeAll(this.fd, u32buf(gap), this.lastDurOffset)) {
      this.lastDur = gap;
      this.dirty = true;
    }
  }

  syncIfDirty(): void {
    if (this.fd !== null && this.dirty) {
      try { fs.fsyncSync(this.fd); this.dirty = false; } catch { /* ignore */ }
    }
  }

  // Ends the segment: fsync, then give it its name. True when settled.
  finalize(): boolean {
    const fd = this.fd;
    if (fd === null) return true;
    this.fd = null;
    if (this.seq === 0) {
      fs.closeSync(fd);
      try { fs.unlinkSync(this.tempPath); } catch { /* ignore */ }
      return true;
    }
    try { fs.fsyncSync(fd); } catch { /* ignore */ }
    fs.closeSync(fd);
    const end = this.lastPts + this.lastDur;
    const length = Math.floor((end - this.firstPts) / MS);
    const target = path.join(this.dir, `${String(this.startMs).padStart(13, '0')}-${length}.mp4`);
    return publish(this.tempPath, target, this.dir);
  }

  abort(): void {
    if (this.fd !== null) {
      try { fs.closeSync(this.fd); } catch { /* ignore */ }
      this.fd = null;
      try { fs.unlinkSync(this.tempPath); } catch { /* ignore */ }
    }
  }
}

// ---------------------------------------------------------------- recovery

export function parseMoofInfo(buf: Buffer, moofStart: number, moofSize: number): FragmentInfo | null {
  return parseMoof(buf.subarray(moofStart + 8, moofStart + moofSize));
}

// Rebuilds a temp file left by a killed process (or a power cut): truncate
// the torn tail, fsync, publish under its segment name. True when settled.
export function recoverTemp(dir: string, name: string): boolean {
  const p = path.join(dir, name);
  const m = /^\.tmp-(\d{13,})-.*\.mp4$/.exec(name);
  if (!m) { try { fs.unlinkSync(p); } catch { /* ignore */ } return true; }
  const startStr = m[1];
  let buf: Buffer;
  try { buf = fs.readFileSync(p); } catch { try { fs.unlinkSync(p); } catch { /* ignore */ } return true; }
  let i = 0;
  let prefixEnd = 0;
  let sawFtyp = false, sawMoov = false;
  let curTfdt = 0, curDur = 0, lastTfdt = 0, lastDur = 0;
  let frags = 0;
  while (i + 8 <= buf.length) {
    const size = buf.readUInt32BE(i);
    const type = buf.toString('latin1', i + 4, i + 8);
    if (size < 8 || i + size > buf.length) break;
    if (type === 'ftyp') { sawFtyp = true; i += size; continue; }
    if (type === 'moov') { sawMoov = true; i += size; continue; }
    if (type === 'moof') {
      const info = parseMoofInfo(buf, i, size);
      if (!info) break;
      curTfdt = info.tfdt; curDur = info.lastDur;
      i += size;
      continue;
    }
    if (type === 'mdat') {
      prefixEnd = i + size;
      lastTfdt = curTfdt; lastDur = curDur;
      frags += 1;
      i += size;
      continue;
    }
    break; // unknown top-level box
  }
  if (!sawFtyp || !sawMoov || frags === 0) {
    try { fs.unlinkSync(p); } catch { /* ignore */ }
    return true;
  }
  const length = Math.floor((lastTfdt + lastDur) / MS);
  const target = path.join(dir, `${startStr}-${length}.mp4`);
  let fd = -1;
  try {
    fd = fs.openSync(p, 'r+');
    if (buf.length !== prefixEnd) fs.ftruncateSync(fd, prefixEnd);
    fs.fsyncSync(fd);
  } catch {
    if (fd >= 0) try { fs.closeSync(fd); } catch { /* ignore */ }
    return false;
  }
  fs.closeSync(fd);
  return publish(p, target, dir);
}

export function recover(videoDir: string): void {
  let cams: string[];
  try { cams = fs.readdirSync(videoDir); } catch { return; }
  for (const cam of cams) {
    const dir = path.join(videoDir, cam);
    let st: fs.Stats;
    try { st = fs.statSync(dir); } catch { continue; }
    if (!st.isDirectory()) continue;
    for (const name of fs.readdirSync(dir)) {
      if (name.startsWith('.')) recoverTemp(dir, name);
    }
  }
}

// -------------------------------------------------------------- protocol

interface Config { sps: Buffer; pps: Buffer }

interface Conn {
  sock: net.Socket;
  acc: Buffer;
  hello: boolean;
  camera: string | null;
  epoch: number;
  width: number;
  height: number;
  config: Config | null;
  configChanged: boolean;
  writer: SegmentWriter | null;
  closed: boolean;
}

const CAMERA_RE = /^[a-z0-9-]{1,40}$/;

function newConn(sock: net.Socket): Conn {
  return {
    sock, acc: Buffer.alloc(0), hello: false, camera: null,
    epoch: 0, width: 0, height: 0, config: null, configChanged: false,
    writer: null, closed: false,
  };
}

class App {
  conns = new Map<string, Conn>(); // camera -> connection
  videoDir: string;
  // closed temp files whose publish failed (e.g. disk full), keyed by path
  pendingPublish = new Map<string, string>();
  constructor(videoDir: string) { this.videoDir = videoDir; }

  finalizeWriter(c: Conn): void {
    if (c.writer) {
      if (!c.writer.finalize()) this.pendingPublish.set(c.writer.tempPath, c.writer.dir);
      c.writer = null;
    }
  }

  closeConn(c: Conn): void {
    if (c.closed) return;
    c.closed = true;
    this.finalizeWriter(c);
    if (c.camera && this.conns.get(c.camera) === c) this.conns.delete(c.camera);
    try { c.sock.destroy(); } catch { /* ignore */ }
  }

  tick(): void {
    for (const c of this.conns.values()) {
      if (c.writer) c.writer.syncIfDirty();
    }
    for (const [tempPath, dir] of [...this.pendingPublish]) {
      if (recoverTemp(dir, path.basename(tempPath))) this.pendingPublish.delete(tempPath);
    }
  }
}

function parseHello(body: Buffer): { camera: string; epoch: number; width: number; height: number } | null {
  let o: Record<string, unknown>;
  try { o = JSON.parse(body.toString('utf8')) as Record<string, unknown>; } catch { return null; }
  if (typeof o.camera !== 'string' || !CAMERA_RE.test(o.camera)) return null;
  if (typeof o.epoch !== 'number' || !Number.isInteger(o.epoch) || o.epoch < 0) return null;
  if (typeof o.width !== 'number' || !Number.isInteger(o.width) || o.width < 16 || o.width > 8192) return null;
  if (typeof o.height !== 'number' || !Number.isInteger(o.height) || o.height < 16 || o.height > 8192) return null;
  return { camera: o.camera, epoch: o.epoch, width: o.width, height: o.height };
}

function parseConfig(body: Buffer): Config | null {
  if (body.length < 4) return null;
  const l1 = body.readUInt16BE(0);
  if (body.length < 2 + l1 + 2) return null;
  const sps = body.subarray(2, 2 + l1);
  const l2 = body.readUInt16BE(2 + l1);
  if (2 + l1 + 2 + l2 !== body.length) return null; // "nothing else"
  if (l1 < 1 || l2 < 1) return null; // NAL units must be non-empty
  return { sps: Buffer.from(sps), pps: Buffer.from(body.subarray(4 + l1)) };
}

function parseFrame(body: Buffer): { pts: number; key: boolean; data: Buffer } | null {
  if (body.length < 13) return null;
  const flags = body[0];
  if ((flags & ~1) !== 0) return null;
  const pts = Number(body.readBigUInt64BE(1));
  let pos = 9;
  let nals = 0;
  while (pos < body.length) {
    if (pos + 4 > body.length) return null;
    const nl = body.readUInt32BE(pos);
    if (nl < 1 || pos + 4 + nl > body.length) return null;
    pos += 4 + nl;
    nals += 1;
  }
  if (nals === 0) return null;
  return { pts, key: (flags & 1) !== 0, data: body.subarray(9) };
}

// handleMessage: false => protocol violation, end the connection.
function handleMessage(app: App, c: Conn, type: number, body: Buffer): boolean {
  if (type === 0x48) { // 'H'
    if (c.hello) return false;
    const h = parseHello(body);
    if (!h) return false;
    c.hello = true;
    c.camera = h.camera;
    c.epoch = h.epoch;
    c.width = h.width;
    c.height = h.height;
    const prev = app.conns.get(h.camera);
    if (prev && prev !== c) app.closeConn(prev); // takeover
    app.conns.set(h.camera, c);
    return true;
  }
  if (type === 0x43) { // 'C'
    if (!c.hello) return false;
    const cfg = parseConfig(body);
    if (!cfg) return false;
    if (c.config && c.config.sps.equals(cfg.sps) && c.config.pps.equals(cfg.pps)) return true;
    c.config = cfg;
    c.configChanged = true;
    app.finalizeWriter(c); // the change ends the segment before the next frame
    return true;
  }
  if (type === 0x46) { // 'F'
    if (!c.hello || !c.config) return false;
    const f = parseFrame(body);
    if (!f) return false;
    if (!Number.isFinite(f.pts)) return false;
    if (c.configChanged) {
      app.finalizeWriter(c);
      c.configChanged = false;
      if (!f.key) return true; // frames until the next keyframe are not recorded
    }
    const w = c.writer;
    if (w && w.live()) {
      // A cut caused by this arriving frame makes its pts gap the last
      // sample's duration (gap to the next sent frame); pts that does not
      // increase keeps the duration of the frame before it.
      let end = false;
      let gap = -1;
      if (f.pts <= w.lastPts) end = true;
      else if (f.pts - w.lastPts > FIVE_SEC) { end = true; gap = f.pts - w.lastPts; }
      else if (f.pts - w.firstPts >= SIXTY_SEC) { end = true; gap = f.pts - w.lastPts; }
      else if (f.key && f.pts - w.firstPts >= TWO_SEC) { end = true; gap = f.pts - w.lastPts; }
      if (end) {
        w.patchLastDur(gap);
        app.finalizeWriter(c);
      }
    }
    if (!c.writer || !c.writer.live()) {
      if (!f.key) return true; // before the first keyframe: not recorded
      const nw = new SegmentWriter(
        path.join(app.videoDir, c.camera as string), c.epoch, c.width, c.height,
        (c.config as Config).sps, (c.config as Config).pps,
      );
      try {
        nw.start(f.pts);
      } catch {
        nw.abort(); // disk full: frames are lost, retry at the next keyframe
        return true;
      }
      c.writer = nw;
    }
    c.writer.append(f.pts, f.key, Buffer.from(f.data));
    return true;
  }
  return false; // unknown message type
}

function onData(app: App, c: Conn, data: Buffer): void {
  c.acc = c.acc.length ? Buffer.concat([c.acc, data]) : data;
  for (;;) {
    const acc = c.acc;
    if (acc.length < 5) break;
    const type = acc[0];
    const len = acc.readUInt32BE(1);
    if (len > MAX_BODY) { app.closeConn(c); return; }
    if (acc.length < 5 + len) break;
    const body = acc.subarray(5, 5 + len);
    c.acc = acc.subarray(5 + len);
    if (!handleMessage(app, c, type, body)) { app.closeConn(c); return; }
  }
}

export function startServer(port: number, videoDir: string): Promise<net.Server> {
  const app = new App(videoDir);
  const server = net.createServer((sock) => {
    const c = newConn(sock);
    sock.on('data', (d) => onData(app, c, d));
    sock.on('end', () => app.closeConn(c));
    sock.on('close', () => app.closeConn(c));
    sock.on('error', () => app.closeConn(c));
  });
  (server as net.Server & { app: App }).app = app;
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', () => resolve(server));
  });
}

// ------------------------------------------------------------------ main

function main(): void {
  const port = Number(process.env.PORT ?? 8080);
  const videoDir = process.env.VIDEO_DIR ?? process.env.DATA_DIR ?? path.join(process.cwd(), 'videos');
  try { fs.mkdirSync(videoDir, { recursive: true }); } catch { /* ignore */ }
  recover(videoDir);
  startServer(port, videoDir).then((server) => {
    const app = (server as net.Server & { app: App }).app;
    const timer = setInterval(() => app.tick(), 1000);
    const shutdown = () => {
      clearInterval(timer);
      for (const c of app.conns.values()) app.finalizeWriter(c);
      process.exit(0);
    };
    process.on('SIGTERM', shutdown);
    process.on('SIGINT', shutdown);
  }).catch((e) => {
    console.error(e);
    process.exit(1);
  });
}

function isMain(): boolean {
  const a = process.argv[1];
  if (!a) return false;
  try {
    return import.meta.url === pathToFileURL(fs.realpathSync(a)).href;
  } catch {
    return import.meta.url === pathToFileURL(a).href;
  }
}

if (isMain()) main();
