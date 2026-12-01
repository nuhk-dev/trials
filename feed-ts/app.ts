// Change feed service. Node 24, TypeScript (types are stripped when run).
//
// One append-only WAL in $DATA_DIR. A record is durable only after fsync,
// and only then does it become visible or is its number handed out. Every
// restart replays the WAL from the start, validating lengths, CRCs and the
// exact sequence of numbers, and truncates any torn tail. Idempotency keys
// live in the records themselves, so replay restores them exactly.
//
// Memory does not grow with the number of stored changes: record offsets are
// kept only every CHECKPOINT records (found by a short forward scan), and the
// key/id indexes are compact open-addressed typed arrays holding only a small
// hash and the record number.

import * as fs from 'node:fs';
import * as path from 'node:path';
import * as zlib from 'node:zlib';
import { createServer } from 'node:http';

// ---------------------------------------------------------------- limits

const MAX_ID = 200;
const MAX_KEY = 200;
const MAX_DATA = 32768;
const MAX_LIMIT = 1000;
const MAX_WAIT = 30000;
const MAX_BODY = 1024 * 1024;
const MAX_PAYLOAD = 1024 * 1024;
const BATCH_MAX = 128;
const SCAN_CHUNK = 4 * 1024 * 1024;
// Frame header (8) plus a commit payload: type byte + u64 committed end.
const COMMIT_FRAME_LEN = 8 + 9;
const MAX_PENDING_FRAMES = 4096;
// One stored offset per this many changes. Reading a change scans at most
// CHECKPOINT-1 frames forward from the nearest checkpoint.
const CHECKPOINT = 128;
const TABLE_INITIAL = 4096;

// ---------------------------------------------------------------- state

let fd = -1;
// checkpoints[k] is the byte offset of change k*CHECKPOINT + 1.
const checkpoints: number[] = [];
let lastN = 0;
let endOffset = 0;
let needsTruncate = false;
// keyTable / idTable are created just after their class declarations below.

type Rec = { n: number; op: 'put' | 'remove'; id: string; key: string; data: string };
type Meta = { n: number; op: number; keyHash: number; idHash: number; idFp: number };
type Task = {
  kind: 'put' | 'remove';
  id: string;
  key: string;
  data: string;
  resolve: (status: number, body: unknown) => void;
};

// ---------------------------------------------------------------- crc32

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    t[i] = c >>> 0;
  }
  return t;
})();

const nativeCrc = (zlib as any).crc32;

function crc32(buf: Buffer): number {
  if (typeof nativeCrc === 'function') return nativeCrc(buf) >>> 0;
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

// ---------------------------------------------------------------- hashing
//
// Hashes are computed over the exact UTF-16LE bytes that are stored, so the
// value computed from a request string matches the one computed from the raw
// WAL bytes during replay. They are only lookup accelerators: a key hit is
// always confirmed by reading the record and comparing the full key.

function hashBytes32(buf: Buffer, off: number, len: number): number {
  if (typeof nativeCrc === 'function') return nativeCrc(buf.subarray(off, off + len)) >>> 0;
  let c = 0xffffffff;
  const end = off + len;
  for (let i = off; i < end; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

// Second, independent 16-bit fingerprint (FNV-1a over the same bytes). With
// the 32-bit CRC this gives a 48-bit id key, so accidental merges are
// vanishingly unlikely even for millions of ids.
function fnvFpBytes(buf: Buffer, off: number, len: number): number {
  let f = 0x811c9dc5;
  const end = off + len;
  for (let i = off; i < end; i++) f = Math.imul(f ^ buf[i], 0x01000193);
  return (f >>> 16) & 0xffff;
}

function hashIdBytes(buf: Buffer, off: number, len: number): { h: number; fp: number } {
  return { h: hashBytes32(buf, off, len), fp: fnvFpBytes(buf, off, len) };
}

function hashKeyString(s: string): number {
  const b = Buffer.from(s, 'utf16le');
  return hashBytes32(b, 0, b.length);
}

function hashIdString(s: string): { h: number; fp: number } {
  const b = Buffer.from(s, 'utf16le');
  return hashIdBytes(b, 0, b.length);
}

// ---------------------------------------------------------------- compact indexes

class KeyTable {
  cap = TABLE_INITIAL;
  hashes = new Uint32Array(TABLE_INITIAL);
  vals = new Uint32Array(TABLE_INITIAL); // record number, 0 means empty
  size = 0;

  grow(): void {
    const oldH = this.hashes;
    const oldV = this.vals;
    const oldCap = this.cap;
    // Grow by 1.25x rather than 2x. Doubling leaves almost half the slots
    // empty just above each power of two, which is the peak-memory cliff;
    // 1.25x keeps the load between about 0.75 and 0.94 instead.
    this.cap = Math.ceil(oldCap * 1.25);
    this.hashes = new Uint32Array(this.cap);
    this.vals = new Uint32Array(this.cap);
    for (let i = 0; i < oldCap; i++) {
      const v = oldV[i];
      if (v !== 0) {
        const h = oldH[i];
        let j = h % this.cap;
        while (this.vals[j] !== 0) {
          j++;
          if (j === this.cap) j = 0;
        }
        this.hashes[j] = h;
        this.vals[j] = v;
      }
    }
  }

  insert(hash: number, n: number): void {
    // Fill to 15/16 before growing: fewer, larger tables keep peak memory
    // down, and the probe chains stay short enough at this load.
    if (this.size + 1 > this.cap - (this.cap >> 4)) this.grow();
    let j = hash % this.cap;
    while (this.vals[j] !== 0) {
      j++;
      if (j === this.cap) j = 0;
    }
    this.hashes[j] = hash;
    this.vals[j] = n;
    this.size++;
  }

  candidates(hash: number): number[] {
    const out: number[] = [];
    let j = hash % this.cap;
    while (this.vals[j] !== 0) {
      if (this.hashes[j] === hash) out.push(this.vals[j]);
      j++;
      if (j === this.cap) j = 0;
    }
    return out;
  }
}

class IdTable {
  cap = TABLE_INITIAL;
  hashes = new Uint32Array(TABLE_INITIAL);
  fps = new Uint16Array(TABLE_INITIAL);
  ns = new Uint32Array(TABLE_INITIAL); // record number, 0 means empty
  size = 0;

  grow(): void {
    const oldH = this.hashes;
    const oldF = this.fps;
    const oldN = this.ns;
    const oldCap = this.cap;
    this.cap = Math.ceil(oldCap * 1.25);
    this.hashes = new Uint32Array(this.cap);
    this.fps = new Uint16Array(this.cap);
    this.ns = new Uint32Array(this.cap);
    for (let i = 0; i < oldCap; i++) {
      const n = oldN[i];
      if (n !== 0) {
        const h = oldH[i];
        let j = h % this.cap;
        while (this.ns[j] !== 0) {
          j++;
          if (j === this.cap) j = 0;
        }
        this.hashes[j] = h;
        this.fps[j] = oldF[i];
        this.ns[j] = n;
      }
    }
  }

  // Returns the slot for this exact (hash, fingerprint), or -1.
  find(hash: number, fp: number): number {
    let j = hash % this.cap;
    while (this.ns[j] !== 0) {
      if (this.hashes[j] === hash && this.fps[j] === fp) return j;
      j++;
      if (j === this.cap) j = 0;
    }
    return -1;
  }

  get(hash: number, fp: number): number {
    const j = this.find(hash, fp);
    return j < 0 ? 0 : this.ns[j];
  }

  // Records the latest record number for an id. The record itself says
  // whether that latest change was a put or a remove.
  set(hash: number, fp: number, n: number): void {
    let j = hash % this.cap;
    while (this.ns[j] !== 0) {
      if (this.hashes[j] === hash && this.fps[j] === fp) {
        this.ns[j] = n;
        return;
      }
      j++;
      if (j === this.cap) j = 0;
    }
    if (this.size + 1 > this.cap - (this.cap >> 4)) {
      this.grow();
      this.set(hash, fp, n);
      return;
    }
    this.hashes[j] = hash;
    this.fps[j] = fp;
    this.ns[j] = n;
    this.size++;
  }
}

const keyTable = new KeyTable();
const idTable = new IdTable();

// ---------------------------------------------------------------- encoding
//
// Frame:  [u32 payloadLen][u32 crc32(payload)][payload]
// Payload: [u8 op][u64 n][u32 idLen][id utf16le][u32 keyLen][key utf16le]
//          [u32 dataLen][data utf16le]
// Strings are stored as UTF-16LE so every JS string (including lone
// surrogates) round-trips exactly.

function encodeRecord(op: 'put' | 'remove', n: number, id: string, key: string, data: string): Buffer {
  const idB = Buffer.from(id, 'utf16le');
  const keyB = Buffer.from(key, 'utf16le');
  const dataB = Buffer.from(data, 'utf16le');
  const plen = 1 + 8 + 4 + idB.length + 4 + keyB.length + 4 + dataB.length;
  const buf = Buffer.allocUnsafe(8 + plen);
  buf.writeUInt32BE(plen, 0);
  let o = 8;
  buf[o] = op === 'put' ? 1 : 2;
  o += 1;
  buf.writeBigUInt64BE(BigInt(n), o);
  o += 8;
  buf.writeUInt32BE(idB.length, o);
  o += 4;
  idB.copy(buf, o);
  o += idB.length;
  buf.writeUInt32BE(keyB.length, o);
  o += 4;
  keyB.copy(buf, o);
  o += keyB.length;
  buf.writeUInt32BE(dataB.length, o);
  o += 4;
  dataB.copy(buf, o);
  o += dataB.length;
  buf.writeUInt32BE(crc32(buf.subarray(8)), 4);
  return buf;
}

// A commit frame ends a batch: its payload is [u8 3][u64 absolute end offset].
// Only data frames covered by a valid commit frame are part of the feed.
function encodeCommit(commitEnd: number): Buffer {
  const payload = Buffer.allocUnsafe(9);
  payload[0] = 3;
  payload.writeBigUInt64BE(BigInt(commitEnd), 1);
  const buf = Buffer.allocUnsafe(COMMIT_FRAME_LEN);
  buf.writeUInt32BE(9, 0);
  buf.writeUInt32BE(crc32(payload), 4);
  payload.copy(buf, 8);
  return buf;
}

// Replay metadata: validates the payload but allocates no strings.
function parseMeta(buf: Buffer): Meta | null {
  try {
    if (buf.length < 21) return null;
    let o = 0;
    const opByte = buf[o];
    o += 1;
    if (opByte !== 1 && opByte !== 2) return null;
    const nBig = buf.readBigUInt64BE(o);
    o += 8;
    if (nBig < 1n || nBig > BigInt(Number.MAX_SAFE_INTEGER)) return null;
    const idLen = buf.readUInt32BE(o);
    o += 4;
    if (idLen % 2 !== 0 || o + idLen > buf.length) return null;
    const idOff = o;
    o += idLen;
    const keyLen = buf.readUInt32BE(o);
    o += 4;
    if (keyLen % 2 !== 0 || o + keyLen > buf.length) return null;
    const keyOff = o;
    o += keyLen;
    const dataLen = buf.readUInt32BE(o);
    o += 4;
    if (dataLen % 2 !== 0 || o + dataLen !== buf.length) return null;
    const keyHash = hashBytes32(buf, keyOff, keyLen);
    const idParts = hashIdBytes(buf, idOff, idLen);
    return { n: Number(nBig), op: opByte, keyHash, idHash: idParts.h, idFp: idParts.fp };
  } catch {
    return null;
  }
}

// Runtime decoding (strings needed only when a record is served or compared).
function decodePayload(buf: Buffer, needData: boolean): Rec | null {
  try {
    if (buf.length < 21) return null;
    let o = 0;
    const opByte = buf[o];
    o += 1;
    if (opByte !== 1 && opByte !== 2) return null;
    const nBig = buf.readBigUInt64BE(o);
    o += 8;
    if (nBig < 1n || nBig > BigInt(Number.MAX_SAFE_INTEGER)) return null;
    const idLen = buf.readUInt32BE(o);
    o += 4;
    if (idLen % 2 !== 0 || o + idLen > buf.length) return null;
    const id = buf.toString('utf16le', o, o + idLen);
    o += idLen;
    const keyLen = buf.readUInt32BE(o);
    o += 4;
    if (keyLen % 2 !== 0 || o + keyLen > buf.length) return null;
    const key = buf.toString('utf16le', o, o + keyLen);
    o += keyLen;
    const dataLen = buf.readUInt32BE(o);
    o += 4;
    if (dataLen % 2 !== 0 || o + dataLen !== buf.length) return null;
    const data = needData ? buf.toString('utf16le', o, o + dataLen) : '';
    return { n: Number(nBig), op: opByte === 1 ? 'put' : 'remove', id, key, data };
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------- startup replay

function applyMeta(meta: Meta, offset: number, n: number): void {
  if ((n - 1) % CHECKPOINT === 0) checkpoints.push(offset);
  keyTable.insert(meta.keyHash, n);
  idTable.set(meta.idHash, meta.idFp, n);
}

function scanWAL(): void {
  const size = fs.fstatSync(fd).size;
  let cache = Buffer.alloc(0);
  let cacheStart = 0;

  const readBytes = (off: number, len: number): Buffer | null => {
    if (off >= cacheStart && off + len <= cacheStart + cache.length) {
      return cache.subarray(off - cacheStart, off - cacheStart + len);
    }
    if (off + len > size) return null;
    const want = Math.min(SCAN_CHUNK, size - off);
    if (want < len) return null;
    const b = Buffer.allocUnsafe(want);
    let got = 0;
    try {
      while (got < want) {
        const r = fs.readSync(fd, b, got, want - got, off + got);
        if (r <= 0) break;
        got += r;
      }
    } catch {
      return null;
    }
    if (got < len) return null;
    cache = b.subarray(0, got);
    cacheStart = off;
    return cache.subarray(0, len);
  };

  let pos = 0;
  let committedEnd = 0;
  let count = 0;
  let pending: { offset: number; meta: Meta }[] = [];

  while (pos < size) {
    const hdr = readBytes(pos, 8);
    if (!hdr) break;
    const len = hdr.readUInt32BE(0);
    const crc = hdr.readUInt32BE(4);
    if (len === 0 || len > MAX_PAYLOAD) break;
    const payload = readBytes(pos + 8, len);
    if (!payload) break;
    if (crc32(payload) !== crc) break;
    const frameEnd = pos + 8 + len;

    if (payload[0] === 3) {
      // Commit frame: it must point exactly at its own end.
      if (payload.length !== 9) break;
      let ce: bigint;
      try {
        ce = payload.readBigUInt64BE(1);
      } catch {
        break;
      }
      if (ce !== BigInt(frameEnd)) break;
      // Validate the whole batch before promoting any of it.
      let ok = true;
      for (let i = 0; i < pending.length; i++) {
        if (pending[i].meta.n !== count + 1 + i) {
          ok = false;
          break;
        }
      }
      if (!ok) break;
      for (const p of pending) {
        count++;
        applyMeta(p.meta, p.offset, count);
      }
      pending = [];
      committedEnd = frameEnd;
    } else {
      const meta = parseMeta(payload);
      if (!meta) break;
      pending.push({ offset: pos, meta });
      if (pending.length > MAX_PENDING_FRAMES) break;
    }
    pos = frameEnd;
  }

  // Anything after the last valid commit frame is unacknowledged and goes.
  if (committedEnd < size) {
    try {
      fs.ftruncateSync(fd, committedEnd);
      fs.fsyncSync(fd);
    } catch {
      needsTruncate = true;
    }
  }
  endOffset = committedEnd;
  lastN = count;
}

// ---------------------------------------------------------------- async file io

function fsRead(fd: number, buffer: Buffer, offset: number, length: number, position: number): Promise<number> {
  return new Promise((resolve, reject) => {
    fs.read(fd, buffer, offset, length, position, (err, bytesRead) => {
      if (err) reject(err);
      else resolve(bytesRead);
    });
  });
}

function fsWrite(fd: number, buffer: Buffer, offset: number, length: number, position: number | null): Promise<number> {
  return new Promise((resolve, reject) => {
    fs.write(fd, buffer, offset, length, position, (err, written) => {
      if (err) reject(err);
      else resolve(written);
    });
  });
}

function fsFsync(fd: number): Promise<void> {
  return new Promise((resolve, reject) => {
    fs.fsync(fd, (err) => (err ? reject(err) : resolve()));
  });
}

function fsFtruncate(fd: number, len: number): Promise<void> {
  return new Promise((resolve, reject) => {
    fs.ftruncate(fd, len, (err) => (err ? reject(err) : resolve()));
  });
}

async function readFullInto(buffer: Buffer, bufOffset: number, length: number, position: number): Promise<void> {
  let done = 0;
  while (done < length) {
    const r = await fsRead(fd, buffer, bufOffset + done, length - done, position + done);
    if (r <= 0) throw new Error('unexpected eof');
    done += r;
  }
}

async function readFull(buffer: Buffer, length: number, position: number): Promise<void> {
  await readFullInto(buffer, 0, length, position);
}

async function appendAll(buffer: Buffer): Promise<void> {
  let done = 0;
  while (done < buffer.length) {
    const w = await fsWrite(fd, buffer, done, buffer.length - done, null);
    if (w <= 0) throw new Error('short write');
    done += w;
  }
}

function locate(n: number): { offset: number; startN: number } {
  const ck = Math.floor((n - 1) / CHECKPOINT);
  const off = checkpoints[ck];
  if (off === undefined) throw new Error('no checkpoint');
  return { offset: off, startN: ck * CHECKPOINT + 1 };
}

// Read one committed record, scanning forward from its checkpoint. Commit
// frames encountered on the way are skipped and do not count as changes.
async function readRecord(n: number): Promise<Rec> {
  if (n < 1 || n > lastN) throw new Error('out of range');
  const loc = locate(n);
  let pos = loc.offset;
  let k = loc.startN;
  const hdr = Buffer.allocUnsafe(9);
  while (k <= n) {
    await readFull(hdr, 9, pos);
    const len = hdr.readUInt32BE(0);
    const crc = hdr.readUInt32BE(4);
    const type = hdr[8];
    if (len < 1 || len > MAX_PAYLOAD) throw new Error('bad record length');
    if (type === 3) {
      pos += 8 + len;
      continue;
    }
    if (k === n) {
      const payload = Buffer.allocUnsafe(len);
      payload[0] = type;
      if (len > 1) await readFullInto(payload, 1, len - 1, pos + 9);
      if (crc32(payload) !== crc) throw new Error('crc mismatch');
      const rec = decodePayload(payload, true);
      if (!rec) throw new Error('bad record');
      return rec;
    }
    pos += 8 + len;
    k++;
  }
  throw new Error('no such record');
}

// Sequential record reader used to stream a /since range with one pass.
async function* readRange(fromN: number, toN: number): AsyncGenerator<Rec> {
  if (fromN > toN) return;
  if (fromN < 1 || toN > lastN) throw new Error('out of range');
  const loc = locate(fromN);
  let pos = loc.offset;
  let k = loc.startN;
  const hdr = Buffer.allocUnsafe(9);
  while (k <= toN) {
    await readFull(hdr, 9, pos);
    const len = hdr.readUInt32BE(0);
    const crc = hdr.readUInt32BE(4);
    const type = hdr[8];
    if (len < 1 || len > MAX_PAYLOAD) throw new Error('bad record length');
    if (type === 3) {
      pos += 8 + len;
      continue;
    }
    if (k >= fromN) {
      const payload = Buffer.allocUnsafe(len);
      payload[0] = type;
      if (len > 1) await readFullInto(payload, 1, len - 1, pos + 9);
      if (crc32(payload) !== crc) throw new Error('crc mismatch');
      const rec = decodePayload(payload, true);
      if (!rec) throw new Error('bad record');
      yield rec;
    }
    pos += 8 + len;
    k++;
  }
}

// After a failed write/truncate the file may still hold an unacknowledged
// tail. Refuse to append until it has been cut back to endOffset.
async function ensureClean(): Promise<boolean> {
  if (!needsTruncate) return true;
  try {
    await fsFtruncate(fd, endOffset);
    await fsFsync(fd);
    needsTruncate = false;
    return true;
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------- long-poll waiters

type Waiter = { n: number; done: boolean; timer: any; wake: () => void };
const waiters = new Set<Waiter>();

function waitForChange(n: number, ms: number): Promise<void> {
  if (lastN > n || ms <= 0) return Promise.resolve();
  return new Promise((resolve) => {
    const w: Waiter = {
      n,
      done: false,
      timer: null,
      wake: () => {
        if (w.done) return;
        w.done = true;
        clearTimeout(w.timer);
        waiters.delete(w);
        resolve();
      },
    };
    w.timer = setTimeout(w.wake, ms);
    waiters.add(w);
  });
}

function wakeWaiters(): void {
  if (waiters.size === 0) return;
  for (const w of Array.from(waiters)) {
    if (lastN > w.n) w.wake();
  }
}

// ---------------------------------------------------------------- writer

type PendKey = { key: string; op: string; id: string; data: string; n: number };
type NewEntry = {
  task: Task;
  n: number;
  offset: number;
  buf: Buffer;
  keyHash: number;
  idHash: number;
  idFp: number;
  op: 'put' | 'remove';
};
type Outcome =
  | { t: 'now'; task: Task; status: number; body: unknown }
  | { t: 'new'; entry: NewEntry }
  | { t: 'same'; task: Task; n: number }
  | { t: 'conflict'; task: Task }
  | { t: 'absent'; task: Task };

function sameRequest(rec: { op: string; id: string; data: string }, task: Task): boolean {
  if (rec.op !== task.kind) return false;
  if (rec.id !== task.id) return false;
  if (task.kind === 'put') return rec.data === task.data;
  return true;
}

function resolveOutcome(oc: Outcome, committed: boolean): void {
  switch (oc.t) {
    case 'now':
      oc.task.resolve(oc.status, oc.body);
      return;
    case 'new':
      if (committed) oc.entry.task.resolve(200, { n: oc.entry.n });
      else oc.entry.task.resolve(507, { error: 'insufficient storage' });
      return;
    case 'same':
      if (committed) oc.task.resolve(200, { n: oc.n });
      else oc.task.resolve(507, { error: 'insufficient storage' });
      return;
    case 'conflict':
      if (committed) oc.task.resolve(409, { error: 'key conflict' });
      else oc.task.resolve(507, { error: 'insufficient storage' });
      return;
    case 'absent':
      oc.task.resolve(404, { error: 'not found' });
      return;
  }
}

async function processBatch(batch: Task[]): Promise<void> {
  const pendingKeys = new Map<string, PendKey>();
  const pendingIds = new Map<string, boolean>();
  const newEntries: NewEntry[] = [];
  const buffers: Buffer[] = [];
  const outcomes: Outcome[] = [];
  let nextN = lastN + 1;
  let dataEnd = endOffset;

  for (const task of batch) {
    const keyHash = hashKeyString(task.key);

    // 1. Key lookup: pending entries from this batch first, then durable ones.
    let found: PendKey | Rec | null = null;
    let fromPending = false;
    const pend = pendingKeys.get(task.key);
    if (pend !== undefined) {
      found = pend;
      fromPending = true;
    }

    let readFailed = false;
    if (!found) {
      const cands = keyTable.candidates(keyHash);
      for (const n of cands) {
        let rec: Rec;
        try {
          rec = await readRecord(n);
        } catch {
          readFailed = true;
          break;
        }
        if (rec.key === task.key) {
          found = rec;
          break;
        }
      }
    }

    if (readFailed) {
      outcomes.push({ t: 'now', task, status: 500, body: { error: 'storage read failed' } });
      continue;
    }

    if (found) {
      if (sameRequest(found, task)) {
        if (fromPending) outcomes.push({ t: 'same', task, n: found.n });
        else outcomes.push({ t: 'now', task, status: 200, body: { n: found.n } });
      } else if (fromPending) {
        outcomes.push({ t: 'conflict', task });
      } else {
        outcomes.push({ t: 'now', task, status: 409, body: { error: 'key conflict' } });
      }
      continue;
    }

    // 2. A remove needs the id to exist right now (including earlier work in
    //    this same batch). A 404 writes nothing and therefore uses no key.
    if (task.kind === 'remove') {
      let exists: boolean;
      const p = pendingIds.get(task.id);
      if (p !== undefined) {
        exists = p;
      } else {
        const ip = hashIdString(task.id);
        const ent = idTable.get(ip.h, ip.fp);
        exists = false;
        if (ent !== 0) {
          try {
            const rec = await readRecord(ent);
            if (rec.id === task.id) exists = rec.op === 'put';
          } catch {
            outcomes.push({ t: 'now', task, status: 500, body: { error: 'storage read failed' } });
            continue;
          }
        }
      }
      if (!exists) {
        outcomes.push({ t: 'absent', task });
        continue;
      }
    }

    // 3. Accept a new change.
    const n = nextN++;
    const buf = encodeRecord(task.kind, n, task.id, task.key, task.data);
    const offset = dataEnd;
    dataEnd += buf.length;
    buffers.push(buf);

    pendingKeys.set(task.key, { key: task.key, op: task.kind, id: task.id, data: task.data, n });
    pendingIds.set(task.id, task.kind === 'put');
    const ip = hashIdString(task.id);
    const entry: NewEntry = {
      task,
      n,
      offset,
      buf,
      keyHash,
      idHash: ip.h,
      idFp: ip.fp,
      op: task.kind,
    };
    newEntries.push(entry);
    // Resolved only after the batch is durable (or known to have failed).
    outcomes.push({ t: 'new', entry });
  }

  if (newEntries.length === 0) {
    for (const oc of outcomes) resolveOutcome(oc, true);
    return;
  }

  // One commit frame makes the whole batch atomic on replay.
  const commitEnd = dataEnd + COMMIT_FRAME_LEN;
  buffers.push(encodeCommit(commitEnd));

  let wrote = false;
  if (await ensureClean()) {
    try {
      for (const b of buffers) await appendAll(b);
      await fsFsync(fd);
      wrote = true;
    } catch {
      // The change was not acknowledged, so it must not exist. Cut back to
      // the last durable byte; if that fails, refuse further appends.
      let rolled = true;
      try {
        await fsFtruncate(fd, endOffset);
        await fsFsync(fd);
      } catch {
        rolled = false;
      }
      if (!rolled) needsTruncate = true;
    }
  }

  if (!wrote) {
    for (const oc of outcomes) resolveOutcome(oc, false);
    return;
  }

  // Publish atomically (no awaits between these updates).
  for (const e of newEntries) {
    if ((e.n - 1) % CHECKPOINT === 0) checkpoints.push(e.offset);
    keyTable.insert(e.keyHash, e.n);
    idTable.set(e.idHash, e.idFp, e.n);
  }
  endOffset = commitEnd;
  lastN = nextN - 1;
  wakeWaiters();
  for (const oc of outcomes) resolveOutcome(oc, true);
}

const queue: Task[] = [];
let draining = false;

function enqueue(task: Task): void {
  queue.push(task);
  if (!draining) drain().catch(() => {});
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function drain(): Promise<void> {
  if (draining) return;
  draining = true;
  try {
    while (queue.length > 0) {
      // Let a few concurrent writers pile up so one fsync covers them all.
      await delay(1);
      if (queue.length === 0) continue;
      const batch = queue.splice(0, BATCH_MAX);
      try {
        await processBatch(batch);
      } catch {
        for (const t of batch) t.resolve(500, { error: 'internal' });
      }
    }
  } finally {
    draining = false;
    if (queue.length > 0) drain().catch(() => {});
  }
}

// ---------------------------------------------------------------- http

function send(res: any, status: number, body: unknown): void {
  try {
    if (res.writableEnded || res.destroyed) return;
    const s = JSON.stringify(body);
    res.writeHead(status, {
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Length': Buffer.byteLength(s),
    });
    res.end(s);
  } catch {
    try {
      res.destroy();
    } catch {}
  }
}

function readBody(req: any, max: number): Promise<Buffer | null> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    let tooLarge = false;
    let finished = false;
    const cleanup = () => {
      req.off('data', onData);
      req.off('end', onEnd);
      req.off('error', onError);
      req.off('aborted', onAbort);
      req.off('close', onClose);
    };
    const onData = (c: Buffer) => {
      if (tooLarge) return;
      size += c.length;
      if (size > max) {
        tooLarge = true;
        chunks.length = 0;
        return;
      }
      chunks.push(c);
    };
    const onEnd = () => {
      if (finished) return;
      finished = true;
      cleanup();
      resolve(tooLarge ? null : Buffer.concat(chunks, size));
    };
    const onError = (e: any) => {
      if (finished) return;
      finished = true;
      cleanup();
      reject(e);
    };
    const onAbort = () => onError(new Error('aborted'));
    const onClose = () => {
      if (!finished) onError(new Error('closed'));
    };
    req.on('data', onData);
    req.on('end', onEnd);
    req.on('error', onError);
    req.on('aborted', onAbort);
    req.on('close', onClose);
  });
}

async function handlePut(req: any, res: any): Promise<void> {
  let body: Buffer | null;
  try {
    body = await readBody(req, MAX_BODY);
  } catch {
    send(res, 400, { error: 'bad request' });
    return;
  }
  if (body === null) {
    send(res, 413, { error: 'request too large' });
    return;
  }
  let obj: any;
  try {
    obj = JSON.parse(body.toString('utf8'));
  } catch {
    send(res, 400, { error: 'invalid json' });
    return;
  }
  if (obj === null || typeof obj !== 'object' || Array.isArray(obj)) {
    send(res, 400, { error: 'invalid body' });
    return;
  }
  const id = obj.id;
  const data = obj.data;
  const key = obj.key;
  if (typeof id !== 'string' || id.length === 0 || id.length > MAX_ID) {
    send(res, 400, { error: 'invalid id' });
    return;
  }
  if (typeof key !== 'string' || key.length === 0 || key.length > MAX_KEY) {
    send(res, 400, { error: 'invalid key' });
    return;
  }
  if (typeof data !== 'string') {
    send(res, 400, { error: 'invalid data' });
    return;
  }
  if (data.length > MAX_DATA) {
    send(res, 413, { error: 'data too long' });
    return;
  }
  enqueue({ kind: 'put', id, key, data, resolve: (status, b) => send(res, status, b) });
}

async function handleRemove(req: any, res: any): Promise<void> {
  let body: Buffer | null;
  try {
    body = await readBody(req, MAX_BODY);
  } catch {
    send(res, 400, { error: 'bad request' });
    return;
  }
  if (body === null) {
    send(res, 400, { error: 'request too large' });
    return;
  }
  let obj: any;
  try {
    obj = JSON.parse(body.toString('utf8'));
  } catch {
    send(res, 400, { error: 'invalid json' });
    return;
  }
  if (obj === null || typeof obj !== 'object' || Array.isArray(obj)) {
    send(res, 400, { error: 'invalid body' });
    return;
  }
  const id = obj.id;
  const key = obj.key;
  if (typeof id !== 'string' || id.length === 0 || id.length > MAX_ID) {
    send(res, 400, { error: 'invalid id' });
    return;
  }
  if (typeof key !== 'string' || key.length === 0 || key.length > MAX_KEY) {
    send(res, 400, { error: 'invalid key' });
    return;
  }
  enqueue({ kind: 'remove', id, key, data: '', resolve: (status, b) => send(res, status, b) });
}

async function handleSince(u: URL, res: any): Promise<void> {
  const sp = u.searchParams;

  if (!sp.has('n')) {
    send(res, 400, { error: 'n required' });
    return;
  }
  const nRaw = sp.get('n') as string;
  if (!/^[0-9]+$/.test(nRaw)) {
    send(res, 400, { error: 'invalid n' });
    return;
  }
  let nBig: bigint;
  try {
    nBig = BigInt(nRaw);
  } catch {
    send(res, 400, { error: 'invalid n' });
    return;
  }

  let limit = 100;
  if (sp.has('limit')) {
    const raw = sp.get('limit') as string;
    if (!/^[0-9]+$/.test(raw)) {
      send(res, 400, { error: 'invalid limit' });
      return;
    }
    limit = Number(raw);
    if (!Number.isInteger(limit) || limit < 1 || limit > MAX_LIMIT) {
      send(res, 400, { error: 'invalid limit' });
      return;
    }
  }

  let waitMs = 0;
  if (sp.has('wait_ms')) {
    const raw = sp.get('wait_ms') as string;
    if (!/^[0-9]+$/.test(raw)) {
      send(res, 400, { error: 'invalid wait_ms' });
      return;
    }
    waitMs = Number(raw);
    if (!Number.isInteger(waitMs) || waitMs < 0 || waitMs > MAX_WAIT) {
      send(res, 400, { error: 'invalid wait_ms' });
      return;
    }
  }

  if (nBig > BigInt(lastN)) {
    send(res, 410, { error: 'gone' });
    return;
  }

  const n = Number(nBig);
  if (n === lastN && waitMs > 0) {
    await waitForChange(n, waitMs);
  }

  // One snapshot keeps `changes` and `last` consistent even if writers commit
  // while the response is being streamed.
  const snapshotLast = lastN;
  const end = Math.min(snapshotLast, n + limit);
  await streamSince(res, n, end, snapshotLast);
}

// Write one piece and resolve once the socket is ready for more, so a slow
// reader applies backpressure instead of growing our memory.
function writeChunk(res: any, s: string): Promise<void> {
  return new Promise((resolve) => {
    if (res.writableEnded || res.destroyed) {
      resolve();
      return;
    }
    let settled = false;
    const done = () => {
      if (settled) return;
      settled = true;
      res.off('drain', done);
      res.off('close', done);
      res.off('error', done);
      resolve();
    };
    res.on('drain', done);
    res.on('close', done);
    res.on('error', done);
    let ok: boolean;
    try {
      ok = res.write(s);
    } catch {
      done();
      return;
    }
    if (ok) done();
  });
}

function changeJson(rec: Rec): string {
  return rec.op === 'put'
    ? JSON.stringify({ n: rec.n, id: rec.id, op: 'put', data: rec.data })
    : JSON.stringify({ n: rec.n, id: rec.id, op: 'remove' });
}

// Streamed with chunked encoding so memory stays bounded by one record no
// matter how large the requested range is.
async function streamSince(res: any, n: number, end: number, last: number): Promise<void> {
  try {
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
  } catch {
    try {
      res.destroy();
    } catch {}
    return;
  }

  await writeChunk(res, '{"changes":[');
  let first = true;
  try {
    for await (const rec of readRange(n + 1, end)) {
      if (res.destroyed) return;
      await writeChunk(res, (first ? '' : ',') + changeJson(rec));
      first = false;
    }
  } catch {
    try {
      res.destroy();
    } catch {}
    return;
  }
  await writeChunk(res, '],"last":' + last + '}');
  try {
    res.end();
  } catch {
    try {
      res.destroy();
    } catch {}
  }
}

async function handleRequest(req: any, res: any): Promise<void> {
  // Client resets must never surface as unhandled emitter errors.
  req.on('error', () => {});
  res.on('error', () => {});
  let u: URL;
  try {
    u = new URL(req.url || '/', 'http://127.0.0.1');
  } catch {
    req.resume();
    send(res, 400, { error: 'bad url' });
    return;
  }
  const p = u.pathname;

  if (p === '/put') {
    if (req.method !== 'POST') {
      req.resume();
      send(res, 405, { error: 'method not allowed' });
      return;
    }
    await handlePut(req, res);
    return;
  }
  if (p === '/remove') {
    if (req.method !== 'POST') {
      req.resume();
      send(res, 405, { error: 'method not allowed' });
      return;
    }
    await handleRemove(req, res);
    return;
  }
  if (p === '/since') {
    if (req.method !== 'GET') {
      req.resume();
      send(res, 405, { error: 'method not allowed' });
      return;
    }
    await handleSince(u, res);
    return;
  }
  req.resume();
  send(res, 404, { error: 'not found' });
}

// ---------------------------------------------------------------- main

async function main(): Promise<void> {
  const dataDir = process.env.DATA_DIR;
  const portRaw = process.env.PORT;
  if (!dataDir) throw new Error('DATA_DIR is required');
  if (!portRaw) throw new Error('PORT is required');
  const port = Number(portRaw);
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error('invalid PORT');

  const walPath = path.join(dataDir, 'wal.log');
  fd = fs.openSync(walPath, 'a+');
  // Make the file's directory entry durable before anything is acknowledged.
  try {
    const dfd = fs.openSync(dataDir, 'r');
    try {
      fs.fsyncSync(dfd);
    } finally {
      fs.closeSync(dfd);
    }
  } catch {}

  scanWAL();

  const server = createServer((req, res) => {
    handleRequest(req, res).catch(() => {
      try {
        if (!res.headersSent) send(res, 500, { error: 'internal' });
        else res.destroy();
      } catch {}
    });
  });
  server.on('clientError', (_err, socket) => {
    try {
      socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
    } catch {}
  });
  server.on('error', (err) => {
    console.error(err);
    process.exit(1);
  });
  server.listen(port, '127.0.0.1');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
