// Segments: records H.264 cameras into fragmented MP4 segments, durable against
// kill and power cut. Run as `node app.ts` with $PORT and $VIDEO_DIR.

import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { open, readdir, mkdir, rename, rm } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import type { FileHandle } from 'node:fs/promises';

const VIDEO_DIR = process.env.VIDEO_DIR || process.env.DATA_DIR || 'video';
const PORT = Number(process.env.PORT ?? 0);

const MAX_BODY = 4 * 1024 * 1024;
const GAP = 450000n; // 5 s at 90 kHz
const KEYMIN = 180000n; // 2 s at 90 kHz
const ABSCAP = 5400000n; // 60 s at 90 kHz
const DEF_DUR = 3600; // ticks (40 ms), for a lone frame
const SWEEP_MS = 200;
const CAM_RE = /^[a-z0-9-]{1,40}$/;
const SYNC_FLAGS = 0x02000000; // sample_depends_on=2, non-sync bit clear
const NONSYNC_FLAGS = 0x01010000; // sample_depends_on=1, non-sync bit set

// ---------------- MP4 writing ----------------

class W {
  readonly a: number[] = [];
  u8(v: number): this { this.a.push(v & 0xff); return this; }
  u16(v: number): this { this.a.push((v >>> 8) & 0xff, v & 0xff); return this; }
  u32(v: number): this { this.a.push((v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff); return this; }
  v(b: Buffer): this { for (let i = 0; i < b.length; i++) this.a.push(b[i] as number); return this; }
  s(t: string): this { for (let i = 0; i < t.length; i++) this.a.push(t.charCodeAt(i)); return this; }
  z(n: number): this { for (let i = 0; i < n; i++) this.a.push(0); return this; }
  buf(): Buffer { return Buffer.from(this.a); }
}

function box(t: string, p: Buffer): Buffer {
  const w = new W();
  w.u32(p.length + 8).s(t);
  return Buffer.concat([w.buf(), p]);
}

function fbox(t: string, ver: number, flags: number, p: Buffer): Buffer {
  const w = new W();
  w.u8(ver).u8((flags >>> 16) & 0xff).u8((flags >>> 8) & 0xff).u8(flags & 0xff).v(p);
  return box(t, w.buf());
}

function matrixBuf(): Buffer {
  const w = new W();
  w.u32(0x10000).u32(0).u32(0).u32(0).u32(0x10000).u32(0).u32(0).u32(0).u32(0x40000000);
  return w.buf();
}

export const FTYP: Buffer = (() => {
  const w = new W();
  w.s('iso5').u32(0x200).s('iso5').s('avc1').s('iso6').s('mp41');
  return box('ftyp', w.buf());
})();

export function buildMoov(width: number, height: number, sps: Buffer, pps: Buffer): Buffer {
  const c = new W();
  c.u8(1);
  c.u8(sps.length > 1 ? (sps[1] as number) : 0);
  c.u8(sps.length > 2 ? (sps[2] as number) : 0);
  c.u8(sps.length > 3 ? (sps[3] as number) : 0);
  c.u8(0xff).u8(0xe1).u16(sps.length).v(sps).u8(1).u16(pps.length).v(pps);
  const avcC = box('avcC', c.buf());

  const e = new W();
  e.z(6).u16(1).u16(0).u16(0).z(12);
  e.u16(width).u16(height).u32(0x480000).u32(0x480000).u32(0).u16(1);
  e.s('avc').z(29);
  e.u16(0x0018).u16(0xffff).v(avcC);
  const avc1 = box('avc1', e.buf());

  const stsd = fbox('stsd', 0, 0, Buffer.concat([new W().u32(1).buf(), avc1]));
  const stbl = box('stbl', Buffer.concat([
    stsd,
    fbox('stts', 0, 0, new W().u32(0).buf()),
    fbox('stsc', 0, 0, new W().u32(0).buf()),
    fbox('stsz', 0, 0, new W().u32(0).u32(0).buf()),
    fbox('stco', 0, 0, new W().u32(0).buf()),
  ]));
  const vmhd = fbox('vmhd', 0, 1, new W().u16(0).u16(0).u16(0).u16(0).buf());
  const dref = fbox('dref', 0, 0, Buffer.concat([new W().u32(1).buf(), fbox('url ', 0, 1, Buffer.alloc(0))]));
  const minf = box('minf', Buffer.concat([vmhd, box('dinf', dref), stbl]));
  const hdlr = fbox('hdlr', 0, 0, Buffer.concat([new W().u32(0).s('vide').z(12).s('VideoHandler').u8(0).buf()]));
  const mdia = box('mdia', Buffer.concat([
    fbox('mdhd', 0, 0, new W().u32(0).u32(0).u32(90000).u32(0).u16(0x55c4).u16(0).buf()),
    hdlr,
    minf,
  ]));
  const tkhd = fbox('tkhd', 0, 7, Buffer.concat([
    new W().u32(0).u32(0).u32(1).u32(0).u32(0).u32(0).u32(0).u16(0).u16(0).u16(0).u16(0).buf(),
    matrixBuf(),
    new W().u32(Math.floor(width * 65536)).u32(Math.floor(height * 65536)).buf(),
  ]));
  const trak = box('trak', Buffer.concat([tkhd, mdia]));
  const mvhd = fbox('mvhd', 0, 0, Buffer.concat([
    new W().u32(0).u32(0).u32(90000).u32(0).u32(0x10000).u16(0x0100).u16(0).u32(0).u32(0).buf(),
    matrixBuf(),
    new W().z(24).u32(2).buf(),
  ]));
  const trex = fbox('trex', 0, 0, new W().u32(1).u32(1).u32(0).u32(0).u32(0).buf());
  return box('moov', Buffer.concat([mvhd, trak, box('mvex', trex)]));
}

export type SampleDesc = { dur: number; flags: number; size: number };

export function buildFragment(seq: number, base: number, samples: SampleDesc[], payload: Buffer): Buffer {
  const n = samples.length;
  const trunSize = 20 + 12 * n; // hdr + verflags + count + data offset + 12/sample
  const dataOffset = 72 + trunSize; // moof + mdat header, from moof start
  const tfhd = fbox('tfhd', 0, 0x020000, new W().u32(1).buf()); // default-base-is-moof
  const tfdt = fbox('tfdt', 0, 0, new W().u32(base).buf());
  const tb = new W();
  tb.u32(n).u32(dataOffset);
  for (const s of samples) tb.u32(s.dur).u32(s.size).u32(s.flags); // ISO order: duration, size, flags
  // ISO/IEC 14496-12 trun flags: 0x000001 data-offset, 0x000100 sample-duration,
  // 0x000200 sample-size, 0x000400 sample-flags (per-sample order: dur, size, flags).
  const trun = fbox('trun', 0, 0x000001 | 0x000100 | 0x000200 | 0x000400, tb.buf());
  const traf = box('traf', Buffer.concat([tfhd, tfdt, trun]));
  const mfhd = fbox('mfhd', 0, 0, new W().u32(seq).buf());
  const moof = box('moof', Buffer.concat([mfhd, traf]));
  return Buffer.concat([moof, box('mdat', payload)]);
}

// ---------------- recording ----------------

// A fragment's position in the file, kept so that a write or fsync that the
// full disk rejects can be rolled back to the last byte that is known to be
// on the disk (a fsync error means the bytes after that point may have been
// lost by the filesystem, so they are cut back and not counted).
type Frag = { e: number; seq: number; dur: number; n: number };

type SampleIn = { pts: bigint; key: boolean; data: Buffer; dur: number };

class Seg {
  readonly cam: Cam;
  readonly dir: string;
  readonly tempPath: string;
  readonly start13: string;
  readonly firstPts: bigint;
  readonly moov: Buffer;
  seq = 0;
  fh: FileHandle | null = null;
  tempCreated = false;
  appended = 0; // bytes successfully written to the file
  synced = 0; // bytes confirmed on the disk by a successful fsync
  written = 0; // samples covered by `appended`
  totalDur = 0; // duration ticks covered by `appended`
  prevDur = -1;
  done = false; // segment ended; gets its name once every byte is durable
  renamed = false;
  closing = false;
  dead = false; // the disk lost the segment's first sample; it can never be named
  headE = -1; // end offset of the first fragment, to notice the head being lost
  gen = 0; // bumped whenever the tail is rolled back, to discard in-flight writes
  lastRec: SampleIn | null = null; // last frame we meant to record, durable or not
  pending: SampleIn[] = [];
  hold: SampleIn | null = null; // last frame, kept out of a flush until its duration is known
  lost: SampleIn[] = []; // frames a full disk refused, kept for a retry
  frags: Frag[] = [];
  q: Promise<void> = Promise.resolve(); // writes, truncates, renames
  sq: Promise<void> = Promise.resolve(); // fsyncs, on their own chain so a hung fsync cannot block appends
  syncing = false;

  constructor(cam: Cam, firstPts: bigint) {
    this.cam = cam;
    this.dir = path.join(VIDEO_DIR, cam.name);
    this.start13 = (cam.epoch + firstPts / 90n).toString().padStart(13, '0');
    this.tempPath = path.join(this.dir, `.seg.${this.start13}.${firstPts.toString()}.part`);
    this.firstPts = firstPts;
    this.moov = buildMoov(cam.width, cam.height, cam.sps as Buffer, cam.pps as Buffer);
  }

  queue(fn: () => Promise<void>): void {
    this.q = this.q.then(fn).catch(() => { /* errors are handled inside each task */ });
  }

  queueSync(fn: () => Promise<void>): void {
    this.sq = this.sq.then(fn).catch(() => { /* errors are handled inside each task */ });
  }
}

const segs = new Set<Seg>();

async function syncDir(d: string): Promise<void> {
  try {
    const h = await open(d, fs.constants.O_RDONLY);
    try { await h.sync(); } catch { /* best effort */ }
    try { await h.close(); } catch { /* ignore */ }
  } catch { /* best effort */ }
}

async function writeAll(seg: Seg, fh: FileHandle, b: Buffer, gen?: number): Promise<void> {
  const r = await fh.write(b);
  if (r.bytesWritten !== b.length) throw new Error('short write');
  if (gen !== undefined && seg.gen !== gen) throw new Error('rolled back during write');
  seg.appended += b.length;
}

async function ensureHandle(seg: Seg): Promise<FileHandle | null> {
  if (seg.fh !== null) return seg.fh;
  const hdr = Buffer.concat([FTYP, seg.moov]);
  let fh: FileHandle | null = null;
  try {
    await mkdir(seg.dir, { recursive: true });
    fh = await open(seg.tempPath, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC | fs.constants.O_APPEND);
    seg.tempCreated = true; // the file exists, even if the header below fails
    seg.appended = 0;
    seg.synced = 0;
    seg.seq = 0;
    seg.written = 0;
    seg.totalDur = 0;
    seg.frags = [];
    await writeAll(seg, fh, hdr);
    seg.fh = fh;
    return fh;
  } catch {
    // No space even to create the file: these frames are lost, and the next
    // attempt retries from scratch once space returns.
    if (fh !== null) { try { await fh.close(); } catch { /* ignore */ } }
    seg.fh = null;
    seg.appended = 0;
    seg.synced = 0;
    seg.seq = 0;
    seg.written = 0;
    seg.totalDur = 0;
    seg.frags = [];
    return null;
  }
}

const RETRY_CAP = 4 * 1024 * 1024; // keep at most this many refused bytes per segment

function stashLost(seg: Seg, arr: SampleIn[]): void {
  if (seg.dead || arr.length === 0) return;
  // refused frames wait in PTS order, so the retry can never shuffle the file
  seg.lost = seg.lost.concat(arr).sort((a, b) => (a.pts < b.pts ? -1 : a.pts > b.pts ? 1 : 0));
  let b = 0;
  for (const f of seg.lost) b += f.data.length;
  // keep the oldest (the segment's head and the oldest gap); the newest are
  // the ones the next frame's write will bring space for
  while (seg.lost.length > 1 && b > RETRY_CAP) b -= (seg.lost.pop() as SampleIn).data.length;
}

function flushPending(seg: Seg): void {
  if (seg.hold !== null) { seg.pending.unshift(seg.hold); seg.hold = null; }
  if (seg.pending.length === 0 && seg.lost.length === 0) return;
  // a final frame whose duration is still unknown stays pending
  if (seg.pending.length > 0 && (seg.pending[seg.pending.length - 1] as SampleIn).dur < 0) {
    seg.hold = seg.pending.pop() as SampleIn;
  }
  const arr = seg.lost.splice(0, seg.lost.length).concat(seg.pending.splice(0, seg.pending.length));
  if (arr.length === 0) {
    if (seg.hold !== null) { seg.pending.push(seg.hold); seg.hold = null; }
    return;
  }
  const samples: SampleDesc[] = arr.map((f) => ({ dur: f.dur, flags: f.key ? SYNC_FLAGS : NONSYNC_FLAGS, size: f.data.length }));
  const payload = Buffer.concat(arr.map((f) => f.data));
  const base = Number(arr[0]!.pts - seg.firstPts);
  const sum = samples.reduce((a, s) => a + s.dur, 0);
  seg.prevDur = samples[samples.length - 1]!.dur;
  seg.queue(async () => {
    if (seg.renamed || seg.dead) return;
    // never append past refused older frames: they wait in `lost` until a
    // write succeeds, so keep them ahead of this batch
    if (seg.lost.length > 0) { stashLost(seg, arr); return; }
    const wasEmpty = seg.written === 0;
    const fh = await ensureHandle(seg);
    if (fh === null) {
      stashLost(seg, arr); // disk full: kept for a retry when space returns
      return;
    }
    const gen = seg.gen;
    try {
      // after a rollback to 0 bytes the header was lost with them; rewrite it
      if (seg.appended === 0) await writeAll(seg, fh, Buffer.concat([FTYP, seg.moov]), gen);
      const frag = buildFragment(seg.seq + 1, base, samples, payload);
      await writeAll(seg, fh, frag, gen);
      if (wasEmpty && !arr[0]!.key) {
        // the segment's keyframe was lost and cannot be written; a file
        // starting here could never satisfy the format
        discardSeg(seg);
        return;
      }
      seg.seq++;
      if (seg.headE < 0) seg.headE = seg.appended;
      seg.frags.push({ e: seg.appended, seq: seg.seq, dur: sum, n: arr.length });
      seg.written += arr.length;
      seg.totalDur += sum;
      if (seg.done) driveSync(seg);
    } catch {
      if (seg.dead || seg.renamed) return;
      // Disk problem, or a rollback happened while this write was in flight.
      // Cut the file back to the last byte that is counted so the next append
      // starts at a box boundary, and keep these frames for a retry.
      try { await fh.truncate(seg.appended); } catch { /* the next attempt fixes it */ }
      stashLost(seg, arr);
      if (seg.done) tryClose(seg); // a closed segment names what made it
    }
  });
}

// A successful fsync showed the file is shorter than what we wrote to it:
// the disk dropped pages. Keep only the whole fragments that are really
// still there, so the file remains a valid fMP4 prefix and the counters that
// name it describe it again. If the segment's first sample is gone, the file
// could never get a valid name, and the segment is discarded instead.
function reconcileTo(seg: Seg, target: number): void {
  if (seg.renamed || seg.dead) return;
  let keepE = 0;
  for (const f of seg.frags) {
    if (f.e <= target && f.e > keepE) keepE = f.e;
  }
  if (seg.headE >= 0 && keepE < seg.headE) {
    discardSeg(seg);
    return;
  }
  if (seg.appended === keepE) {
    if (seg.synced < keepE) seg.synced = keepE;
    return;
  }
  seg.gen++;
  seg.frags = seg.frags.filter((f) => f.e <= keepE);
  let dur = 0;
  let n = 0;
  let seq = 0;
  for (const f of seg.frags) {
    dur += f.dur;
    n += f.n;
    if (f.seq > seq) seq = f.seq;
  }
  seg.totalDur = dur;
  seg.written = n;
  seg.seq = seq;
  seg.appended = keepE;
  seg.synced = Math.max(seg.synced, keepE);
  seg.queue(async () => {
    if (seg.fh !== null) {
      try { await seg.fh.truncate(keepE); } catch { /* the next fsync settles it */ }
    }
    if (seg.done) tryClose(seg);
  });
}

// The disk ate the segment's first sample. The file can never satisfy the
// format (its first sample must be a keyframe with tfdt 0), so throw it away;
// the camera records into a fresh segment at its next keyframe.
function discardSeg(seg: Seg): void {
  if (seg.dead || seg.renamed) return;
  seg.dead = true;
  seg.pending = [];
  seg.hold = null;
  seg.lost = [];
  seg.lastRec = null;
  segs.delete(seg);
  seg.queue(async () => {
    if (seg.fh !== null) { try { await seg.fh.close(); } catch { /* ignore */ } seg.fh = null; }
    if (seg.tempCreated) {
      try { await rm(seg.tempPath, { force: true }); } catch { /* ignore */ }
      seg.tempCreated = false;
    }
  });
  const cam = seg.cam;
  if (cams.get(cam.name) === cam && cam.seg === seg) cam.seg = null;
}

// fsync the file's current bytes. Success certifies them and settles any
// silent shrink. Failure changes nothing at all: ext4 with delayed allocation
// may well write those pages once space returns, so destroying them would
// lose frames that were recoverable; we just try again on the next sweep.
function driveSync(seg: Seg): void {
  if (seg.syncing || seg.dead) return;
  seg.syncing = true;
  seg.queueSync(async () => {
    const a = seg.appended; // bytes this fsync can certify; later writes need the next one
    const fh = seg.fh;
    try {
      if (fh !== null) await fh.sync();
      if (seg.renamed || seg.dead) return;
      let size = a;
      if (fh !== null) {
        try { size = (await fh.stat()).size; } catch { size = a; }
      }
      if (size < a) {
        // fsync said OK yet the file is shorter than what it was given:
        // the disk dropped pages; keep only the certified head
        reconcileTo(seg, seg.synced);
      } else if (a > seg.synced) {
        seg.synced = a;
      }
      // space is good again: retry any frames a full disk refused
      if (seg.lost.length > 0) flushPending(seg);
      if (seg.done) tryClose(seg);
    } catch {
      // fsync failed: nothing is certified, but nothing is lost either —
      // unless the disk already cut the file back, and then our offsets
      // would drift from the file, so trim to the certified head at once.
      if (fh !== null) {
        try {
          const st = await fh.stat();
          if (st.size < seg.appended) reconcileTo(seg, seg.synced);
        } catch { /* nothing we can settle now */ }
      }
    } finally {
      seg.syncing = false;
    }
  });
}

function tryClose(seg: Seg): void {
  if (!seg.done || seg.renamed || seg.dead) return;
  seg.queue(async () => {
    if (seg.renamed || seg.dead || seg.closing) return;
    if (seg.written === 0) {
      seg.renamed = true;
      segs.delete(seg);
      if (seg.fh !== null) { try { await seg.fh.close(); } catch { /* ignore */ } seg.fh = null; }
      if (seg.tempCreated) {
        try { await rm(seg.tempPath, { force: true }); } catch { /* ignore */ }
        seg.tempCreated = false;
      }
      return;
    }
    if (seg.appended !== seg.synced) return; // still waiting for the disk
    seg.closing = true;
    try {
      const len = Math.floor(seg.totalDur / 90);
      const target = path.join(seg.dir, `${seg.start13}-${len}.mp4`);
      await rename(seg.tempPath, target); // atomic: a named segment is complete
      await syncDir(seg.dir);
      seg.renamed = true;
      segs.delete(seg);
      if (seg.fh !== null) { try { await seg.fh.close(); } catch { /* ignore */ } seg.fh = null; }
    } catch {
      // ENOSPC can hit even the rename; the sweep retries.
    } finally {
      seg.closing = false;
    }
  });
}

function finalize(seg: Seg, why: 'end' | 'jump' | 'boundary' | 'config', nextPts?: bigint): void {
  if (seg.done) return;
  seg.done = true;
  const p = seg.lastRec;
  if (p !== null && p.dur < 0) {
    // The last sample takes the gap to the next frame if that frame follows
    // within 5 s in the same timeline; the previous duration otherwise.
    p.dur = why === 'boundary' && nextPts !== undefined && nextPts - p.pts > 0n && nextPts - p.pts <= GAP
      ? Number(nextPts - p.pts)
      : (seg.prevDur >= 0 ? seg.prevDur : DEF_DUR);
  }
  flushPending(seg); // includes refused frames kept for a retry and the held tail
  seg.queue(async () => {
    if (seg.renamed || seg.dead) return;
    if (seg.appended === seg.synced) tryClose(seg);
    else driveSync(seg);
  });
}

const sweepTimer = setInterval(() => {
  for (const s of [...segs]) {
    if (s.renamed || s.dead) continue;
    if (s.appended > s.synced) driveSync(s);
    else if (s.done) tryClose(s);
  }
}, SWEEP_MS);
sweepTimer.unref();

// ---------------- protocol ----------------

type Msg = { t: number; body: Buffer };

class Parser {
  private st = 0; // 0 = header, 1 = body
  private hdr: number[] = [];
  private t = 0;
  private need = 0;
  private have = 0;
  private buf: Buffer = Buffer.alloc(0);

  // Parses as far as possible; `bad` means the connection must be ended, but
  // messages completed before the offending bytes are still returned, so a
  // frame sent in the same chunk as the bad bytes is not lost.
  feed(c: Buffer): { msgs: Msg[]; bad: boolean } {
    const out: Msg[] = [];
    let i = 0;
    while (i < c.length) {
      if (this.st === 0) {
        while (i < c.length && this.hdr.length < 5) this.hdr.push(c[i++] as number);
        if (this.hdr.length < 5) break;
        const len = (((this.hdr[1] as number) << 24) | ((this.hdr[2] as number) << 16) | ((this.hdr[3] as number) << 8) | (this.hdr[4] as number)) >>> 0;
        if (len > MAX_BODY) return { msgs: out, bad: true };
        const t = this.hdr[0] as number;
        this.hdr = [];
        this.t = t;
        this.need = len;
        this.have = 0;
        this.st = 1;
        if (len === 0) {
          out.push({ t, body: Buffer.alloc(0) });
          this.st = 0;
        } else {
          if (this.buf.length < len) this.buf = Buffer.allocUnsafe(len);
        }
      } else {
        const n = Math.min(this.need - this.have, c.length - i);
        c.copy(this.buf, this.have, i, i + n);
        i += n;
        this.have += n;
        if (this.have === this.need) {
          out.push({ t: this.t, body: Buffer.from(this.buf.subarray(0, this.need)) });
          this.st = 0;
        }
      }
    }
    return { msgs: out, bad: false };
  }
}

class Cam {
  sock: net.Socket | null = null;
  name = '';
  epoch = 0n;
  width = 0;
  height = 0;
  hello = false;
  sps: Buffer | null = null;
  pps: Buffer | null = null;
  lastRecv: bigint | null = null;
  seg: Seg | null = null;

  finish(): void {
    if (this.seg !== null) finalize(this.seg, 'end');
    this.seg = null;
    if (cams.get(this.name) === this) cams.delete(this.name);
  }
}

const cams = new Map<string, Cam>();

function onHello(cam: Cam, b: Buffer): boolean {
  if (cam.hello) return false;
  let j: unknown;
  try { j = JSON.parse(b.toString('utf8')); } catch { return false; }
  if (j === null || typeof j !== 'object') return false;
  const o = j as Record<string, unknown>;
  const { camera, epoch, width, height } = o;
  if (typeof camera !== 'string' || !CAM_RE.test(camera)) return false;
  if (typeof epoch !== 'number' || !Number.isInteger(epoch) || epoch < 0) return false;
  if (typeof width !== 'number' || !Number.isInteger(width) || width < 16 || width > 8192) return false;
  if (typeof height !== 'number' || !Number.isInteger(height) || height < 16 || height > 8192) return false;
  const old = cams.get(camera);
  if (old !== undefined) {
    const s = old.sock;
    old.finish();
    try { s?.destroy(); } catch { /* ignore */ }
  }
  cam.name = camera;
  cam.epoch = BigInt(epoch);
  cam.width = width;
  cam.height = height;
  cam.hello = true;
  cams.set(camera, cam);
  return true;
}

function onConfig(cam: Cam, b: Buffer): boolean {
  if (!cam.hello) return false;
  if (b.length < 4) return false;
  const l1 = b.readUInt16BE(0);
  if (2 + l1 + 2 > b.length) return false;
  const l2 = b.readUInt16BE(2 + l1);
  if (2 + l1 + 2 + l2 !== b.length || l1 < 1 || l2 < 1) return false;
  const sps = b.subarray(2, 2 + l1);
  const pps = b.subarray(2 + l1 + 2);
  if (cam.sps !== null && cam.sps.equals(sps) && (cam.pps as Buffer).equals(pps)) return true;
  cam.sps = Buffer.from(sps);
  cam.pps = Buffer.from(pps);
  if (cam.seg !== null) {
    finalize(cam.seg, 'config');
    cam.seg = null;
  }
  return true;
}

function onFrame(cam: Cam, b: Buffer): boolean {
  if (!cam.hello || cam.sps === null) return false;
  if (b.length < 14) return false;
  const fl = b[0] as number;
  if ((fl & ~1) !== 0) return false;
  const pts = b.readBigUInt64BE(1);
  let o = 9;
  let cnt = 0;
  while (o < b.length) {
    if (b.length - o < 4) return false;
    const n = b.readUInt32BE(o);
    if (n < 1 || b.length - o - 4 < n) return false;
    o += 4 + n;
    cnt++;
  }
  if (cnt === 0) return false;
  const key = (fl & 1) !== 0;

  const jump = cam.lastRecv !== null && (pts <= cam.lastRecv || pts - cam.lastRecv > GAP);
  cam.lastRecv = pts;
  if (cam.seg !== null && jump) {
    finalize(cam.seg, 'jump');
    cam.seg = null;
  }
  if (jump && !key) return true; // ends the segment; a keyframe may start a new one

  let seg = cam.seg;
  if (seg !== null) {
    if ((key && pts - seg.firstPts >= KEYMIN) || pts - seg.firstPts >= ABSCAP) {
      finalize(seg, 'boundary', pts);
      cam.seg = seg = null;
    }
  }
  if (seg === null) {
    if (!key) return true; // before first keyframe: not recorded
    seg = new Seg(cam, pts);
    segs.add(seg);
    cam.seg = seg;
  }
  // the previous frame's duration is the gap to this one — the next frame
  // that was *sent*, whether or not it itself could be written
  if (seg.lastRec !== null && seg.lastRec.dur < 0) seg.lastRec.dur = Number(pts - seg.lastRec.pts);
  flushPending(seg);
  const s: SampleIn = { pts, key, data: Buffer.from(b.subarray(9)), dur: -1 };
  seg.pending.push(s);
  seg.lastRec = s;
  return true;
}

function conn(sock: net.Socket): void {
  const cam = new Cam();
  cam.sock = sock;
  const parser = new Parser();
  let done = false;
  const stop = (): void => {
    if (done) return;
    done = true;
    cam.finish();
    try { sock.destroy(); } catch { /* ignore */ }
  };
  sock.on('data', (c: Buffer) => {
    if (done) return;
    const { msgs, bad } = parser.feed(c);
    for (const m of msgs) {
      const ok = m.t === 0x48 ? onHello(cam, m.body)
        : m.t === 0x43 ? onConfig(cam, m.body)
          : m.t === 0x46 ? onFrame(cam, m.body)
            : false;
      if (!ok) { stop(); return; }
    }
    if (bad) { stop(); return; }
  });
  sock.on('end', () => {
    if (done) return;
    cam.finish();
    done = true;
    try { sock.end(); } catch { /* ignore */ }
  });
  sock.on('error', () => { /* handled by close */ });
  sock.on('close', stop);
}

// ---------------- recovery ----------------

async function readAt(fh: FileHandle, pos: number, len: number): Promise<Buffer | null> {
  const b = Buffer.allocUnsafe(len);
  let got = 0;
  while (got < len) {
    const r = await fh.read(b, got, len - got, pos + got);
    if (r.bytesRead === 0) break;
    got += r.bytesRead;
  }
  return got === len ? b : null;
}

function parseMoof(b: Buffer): { n: number; dur: number } | null {
  // b is the whole moof box; walk children, find traf > trun
  let off = 8;
  while (off + 8 <= b.length) {
    const sz = b.readUInt32BE(off);
    const ty = b.toString('latin1', off + 4, off + 8);
    if (sz < 8 || off + sz > b.length) return null;
    if (ty === 'traf') {
      let p = off + 8;
      while (p + 8 <= off + sz) {
        const sz2 = b.readUInt32BE(p);
        const ty2 = b.toString('latin1', p + 4, p + 8);
        if (sz2 < 8 || p + sz2 > off + sz) return null;
        if (ty2 === 'trun') {
          const flags = b.readUInt32BE(p + 8) & 0xffffff;
          let q = p + 12;
          const n = b.readUInt32BE(q);
          q += 4;
          if (flags & 0x000001) q += 4; // data offset
          if (flags & 0x000004) q += 4; // first sample flags
          let dur = 0;
          for (let i = 0; i < n; i++) {
            if (flags & 0x000100) { dur += b.readUInt32BE(q); q += 4; } // duration
            if (flags & 0x000200) q += 4; // size
            if (flags & 0x000400) q += 4; // flags
            if (flags & 0x000800) q += 4; // composition offset
          }
          return { n, dur };
        }
        p += sz2;
      }
      return null;
    }
    off += sz;
  }
  return null;
}

async function recoverTemp(dir: string, name: string): Promise<void> {
  const m = /^\.seg\.(\d{13,})\.(\d+)\.part$/.exec(name);
  if (m === null) return;
  const p = path.join(dir, name);
  let fh: FileHandle;
  try { fh = await open(p, 'r'); } catch { return; }
  let size = 0;
  let good = 0;
  let sum = 0;
  let n = 0;
  let ok = false;
  let pendDur = 0;
  let pendN = 0;
  try {
    const st = await fh.stat();
    size = st.size;
    let off = 0;
    let stage = 0;
    while (off + 8 <= size) {
      const hdr = await readAt(fh, off, 8);
      if (hdr === null) break;
      let bsz = hdr.readUInt32BE(0);
      const type = hdr.toString('latin1', 4, 8);
      let hlen = 8;
      if (bsz === 1) {
        const x = await readAt(fh, off + 8, 8);
        if (x === null) break;
        const big = x.readBigUInt64BE(0);
        if (big > 0xffffffffn) break;
        bsz = Number(big);
        hlen = 16;
      }
      if (bsz === 0) bsz = size - off;
      if (bsz < hlen || off + bsz > size) break; // incomplete tail
      if (stage === 0) {
        if (type !== 'ftyp') break;
      } else if (stage === 1) {
        if (type !== 'moov') break;
        ok = true;
      } else if (stage % 2 === 0) {
        if (type !== 'moof') break;
        const bb = await readAt(fh, off, bsz);
        if (bb === null) break;
        const r = parseMoof(bb);
        if (r === null) break;
        pendDur = r.dur;
        pendN = r.n;
      } else {
        if (type !== 'mdat') break;
        sum += pendDur;
        n += pendN;
      }
      off += bsz;
      if (stage <= 1 || stage % 2 === 1) good = off;
      stage++;
    }
  } finally {
    try { await fh.close(); } catch { /* ignore */ }
  }
  if (!ok || n === 0) {
    try { await rm(p, { force: true }); } catch { /* ignore */ }
    return;
  }
  if (size > good) {
    try {
      const w = await open(p, 'r+');
      try { await w.truncate(good); await w.sync(); } finally { try { await w.close(); } catch { /* ignore */ } }
    } catch { return; }
  }
  const len = Math.floor(sum / 90);
  const target = path.join(dir, `${m[1]}-${len}.mp4`);
  try {
    await rename(p, target);
  } catch {
    try { await rm(p, { force: true }); } catch { /* ignore */ }
  }
  await syncDir(dir);
}

async function recover(): Promise<void> {
  try { await mkdir(VIDEO_DIR, { recursive: true }); } catch { return; }
  let ents;
  try { ents = await readdir(VIDEO_DIR, { withFileTypes: true }); } catch { return; }
  await Promise.all(ents.filter((e) => e.isDirectory()).map(async (d) => {
    const dir = path.join(VIDEO_DIR, d.name);
    let files;
    try { files = await readdir(dir); } catch { return; }
    await Promise.all(files.filter((f) => f.startsWith('.')).map((f) => recoverTemp(dir, f).catch(() => { /* ignore */ })));
  }));
}

// ---------------- main ----------------

if (process.argv[1] !== undefined && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  void recover().finally(() => {
    const srv = net.createServer(conn);
    srv.listen(PORT, '127.0.0.1');
  });
}

export { recover, conn, cams, segs, sweepTimer };
