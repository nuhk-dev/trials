// Change feed service. Run with: node app.ts (Node 24, types stripped).
import { createServer } from 'node:http';
import type { IncomingMessage, ServerResponse } from 'node:http';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { crc32 } from 'node:zlib';
import * as v8 from 'node:v8';
import { runInNewContext } from 'node:vm';

// A forced full GC now and then keeps garbage buffers and strings from
// piling up (V8 is lazy about freeing external memory), so RSS stays small.
let forceGc: (() => void) | null = null;
try {
  v8.setFlagsFromString('--expose_gc');
  const g = runInNewContext('gc');
  if (typeof g === 'function') forceGc = g as () => void;
} catch {
  forceGc = null;
}
const GC_EVERY = 24 << 20;
let churn = 0;
let gcPending = false;
function addChurn(bytes: number): void {
  churn += bytes;
  if (churn < GC_EVERY || gcPending || forceGc === null) return;
  churn = 0;
  gcPending = true;
  setImmediate(() => {
    gcPending = false;
    try {
      if (forceGc !== null) forceGc();
    } catch {
      // ignore
    }
  });
}

const PORT = Number(process.env.PORT ?? '8080');
const DATA_DIR = path.resolve(process.env.DATA_DIR ?? '.');
const LOG_FILE = path.join(DATA_DIR, 'feed.log');

// Record layout (little endian):
//  0 magic u32 | 4 bodyLen u32 | 8 crc32(body) u32 | body:
// 12 n f64 | 20 op u8 | 21 idLen u16 | 23 keyLen u16 | 25 dataLen u32 | 29 id | key | data
const MAGIC = 0x314b484e;
const PREFIX = 12;
const HDR = 29;
const FIXED_BODY = HDR - PREFIX; // 17
const OP_PUT = 1;
const OP_REMOVE = 2;
const MAX_NAME = 200;
const MAX_DATA = 32768;
const MAX_NAME_BYTES = MAX_NAME * 4;
const MAX_BODY_LEN = FIXED_BODY + 2 * MAX_NAME_BYTES + MAX_DATA * 4;
const PARTIAL_LEN = HDR + 2 * MAX_NAME_BYTES;
const MAX_REQ = 1 << 20;
const CHUNK = 8 << 20;
const READ_CAP = 1 << 20;
const BATCH_CAP = 8 << 20;

// ---------------------------------------------------------------- state

let fd = -1;
let count = 0; // highest durable n
let durableSize = 0; // bytes of the log that are durable and valid
let needTruncate = false; // file may hold junk past durableSize

let cap = 1024;
let offsets = new Float64Array(cap);
let keyHash = new Uint32Array(cap);
let idHash = new Uint32Array(cap);
let ops = new Uint8Array(cap);

function ensureCap(n: number): void {
  if (n < cap) return;
  let c = cap;
  while (c <= n) c *= 2;
  const o = new Float64Array(c); o.set(offsets); offsets = o;
  const k = new Uint32Array(c); k.set(keyHash); keyHash = k;
  const i = new Uint32Array(c); i.set(idHash); idHash = i;
  const p = new Uint8Array(c); p.set(ops); ops = p;
  cap = c;
}

type Table = { slots: Uint32Array; mask: number; size: number };

function newTable(): Table {
  return { slots: new Uint32Array(1024), mask: 1023, size: 0 };
}

const keyTable = newTable(); // key -> n of the change made with that key
const idTable = newTable(); // id -> n of the latest change for that id

function tFind(t: Table, hashes: Uint32Array, h: number, eq: (n: number) => boolean): number {
  let i = h & t.mask;
  for (;;) {
    const n = t.slots[i];
    if (n === 0 || (hashes[n] === h && eq(n))) return i;
    i = (i + 1) & t.mask;
  }
}

function tReserve(t: Table, hashes: Uint32Array): void {
  if ((t.size + 1) * 10 <= t.slots.length * 7) return;
  const old = t.slots;
  const size = old.length * 2;
  const s = new Uint32Array(size);
  const mask = size - 1;
  for (let j = 0; j < old.length; j++) {
    const n = old[j];
    if (n === 0) continue;
    let i = hashes[n] & mask;
    while (s[i] !== 0) i = (i + 1) & mask;
    s[i] = n;
  }
  t.slots = s;
  t.mask = mask;
}

function hashBytes(b: Buffer): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < b.length; i++) {
    h ^= b[i];
    h = Math.imul(h, 0x01000193);
  }
  h ^= h >>> 16;
  h = Math.imul(h, 0x85ebca6b);
  h ^= h >>> 13;
  h = Math.imul(h, 0xc2b2ae35);
  h ^= h >>> 16;
  return h >>> 0;
}

// ---------------------------------------------------------------- record access

let scanBuf: Buffer | null = null; // during recovery: current chunk
let scanStart = 0;

function readFullySync(buf: Buffer, pos: number): void {
  let done = 0;
  while (done < buf.length) {
    const r = fs.readSync(fd, buf, done, buf.length - done, pos + done);
    if (r <= 0) throw new Error('short read');
    done += r;
  }
}

function recEnd(n: number): number {
  return n < count ? offsets[n + 1] : durableSize;
}

// Bytes of durable record n; when !full only enough to cover id and key.
function recBuf(n: number, full: boolean): Buffer {
  const off = offsets[n];
  let len = recEnd(n) - off;
  if (!full && len > PARTIAL_LEN) len = PARTIAL_LEN;
  if (scanBuf !== null && off >= scanStart && off + len <= scanStart + scanBuf.length) {
    return scanBuf.subarray(off - scanStart, off - scanStart + len);
  }
  // Reused scratch: every caller is synchronous and done with it before the next call.
  const b = scratch.subarray(0, len);
  readFullySync(b, off);
  return b;
}

const scratch = Buffer.alloc(PREFIX + MAX_BODY_LEN);

function recId(b: Buffer): Buffer {
  return b.subarray(HDR, HDR + b.readUInt16LE(21));
}

function recKey(b: Buffer): Buffer {
  const il = b.readUInt16LE(21);
  return b.subarray(HDR + il, HDR + il + b.readUInt16LE(23));
}

function recData(b: Buffer): Buffer {
  const s = HDR + b.readUInt16LE(21) + b.readUInt16LE(23);
  return b.subarray(s, s + b.readUInt32LE(25));
}

function encode(buf: Buffer, at: number, n: number, op: number, idB: Buffer, keyB: Buffer, dataB: Buffer): number {
  const bodyLen = FIXED_BODY + idB.length + keyB.length + dataB.length;
  buf.writeUInt32LE(MAGIC, at);
  buf.writeUInt32LE(bodyLen, at + 4);
  buf.writeDoubleLE(n, at + 12);
  buf.writeUInt8(op, at + 20);
  buf.writeUInt16LE(idB.length, at + 21);
  buf.writeUInt16LE(keyB.length, at + 23);
  buf.writeUInt32LE(dataB.length, at + 25);
  let p = at + HDR;
  idB.copy(buf, p); p += idB.length;
  keyB.copy(buf, p); p += keyB.length;
  dataB.copy(buf, p);
  buf.writeUInt32LE(crc32(buf.subarray(at + PREFIX, at + PREFIX + bodyLen)), at + 8);
  return PREFIX + bodyLen;
}

// Record a durable change in the in-memory index.
function indexRecord(n: number, op: number, off: number, end: number, idB: Buffer, keyB: Buffer): void {
  ensureCap(n + 1);
  offsets[n] = off;
  ops[n] = op;
  keyHash[n] = hashBytes(keyB);
  idHash[n] = hashBytes(idB);
  count = n;
  durableSize = end;
  tReserve(keyTable, keyHash);
  const ks = tFind(keyTable, keyHash, keyHash[n], () => false);
  keyTable.slots[ks] = n;
  keyTable.size++;
  tReserve(idTable, idHash);
  const is = tFind(idTable, idHash, idHash[n], (m) => m !== n && recId(recBuf(m, false)).equals(idB));
  if (idTable.slots[is] === 0) idTable.size++;
  idTable.slots[is] = n;
}

function findKey(keyB: Buffer, h: number): number {
  const s = tFind(keyTable, keyHash, h, (m) => recKey(recBuf(m, false)).equals(keyB));
  return keyTable.slots[s];
}

function idExists(idB: Buffer, h: number): boolean {
  const s = tFind(idTable, idHash, h, (m) => recId(recBuf(m, false)).equals(idB));
  const m = idTable.slots[s];
  return m !== 0 && ops[m] === OP_PUT;
}

// ---------------------------------------------------------------- async fs helpers

function readAt(pos: number, len: number, into?: Buffer): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const b = into !== undefined && into.length >= len ? into.subarray(0, len) : Buffer.allocUnsafe(len);
    let done = 0;
    if (len === 0) { resolve(b); return; }
    const step = (): void => {
      fs.read(fd, b, done, len - done, pos + done, (err, r) => {
        if (err) { reject(err); return; }
        if (r <= 0) { reject(new Error('short read')); return; }
        done += r;
        if (done < len) step(); else resolve(b);
      });
    };
    step();
  });
}

function writeAll(b: Buffer, pos: number): Promise<void> {
  return new Promise((resolve, reject) => {
    let done = 0;
    const step = (): void => {
      fs.write(fd, b, done, b.length - done, pos + done, (err, w) => {
        if (err) { reject(err); return; }
        if (w <= 0) { reject(new Error('short write')); return; }
        done += w;
        if (done < b.length) step(); else resolve();
      });
    };
    if (b.length === 0) resolve(); else step();
  });
}

function syncP(): Promise<void> {
  return new Promise((resolve, reject) => fs.fdatasync(fd, (e) => (e ? reject(e) : resolve())));
}

function truncateP(len: number): Promise<void> {
  return new Promise((resolve, reject) => fs.ftruncate(fd, len, (e) => (e ? reject(e) : resolve())));
}

// ---------------------------------------------------------------- recovery

let ready = false;
let readyResolve: () => void = () => {};
const readyP = new Promise<void>((r) => { readyResolve = r; });

async function recover(): Promise<void> {
  const existed = fs.existsSync(LOG_FILE);
  fd = fs.openSync(LOG_FILE, fs.constants.O_RDWR | fs.constants.O_CREAT, 0o644);
  if (!existed) {
    try {
      fs.fsyncSync(fd);
      const dfd = fs.openSync(DATA_DIR, 'r');
      try { fs.fsyncSync(dfd); } finally { fs.closeSync(dfd); }
    } catch {
      // best effort; an empty log is equivalent to a missing one
    }
  }
  const size = fs.fstatSync(fd).size;
  let pos = 0;
  let stop = false;
  const chunkBuf = size > 0 ? Buffer.allocUnsafe(Math.min(CHUNK, size)) : null;
  while (!stop && pos < size && chunkBuf !== null) {
    const want = Math.min(CHUNK, size - pos);
    const buf = await readAt(pos, want, chunkBuf);
    scanBuf = buf;
    scanStart = pos;
    let p = 0;
    for (;;) {
      if (p + PREFIX > want) {
        if (pos + p + PREFIX > size) stop = true;
        break;
      }
      const bodyLen = buf.readUInt32LE(p + 4);
      if (buf.readUInt32LE(p) !== MAGIC || bodyLen < FIXED_BODY || bodyLen > MAX_BODY_LEN) { stop = true; break; }
      if (p + PREFIX + bodyLen > want) {
        if (pos + p + PREFIX + bodyLen > size) stop = true;
        break;
      }
      const body = buf.subarray(p + PREFIX, p + PREFIX + bodyLen);
      if (crc32(body) !== buf.readUInt32LE(p + 8)) { stop = true; break; }
      const n = buf.readDoubleLE(p + 12);
      const op = buf[p + 20];
      const il = buf.readUInt16LE(p + 21);
      const kl = buf.readUInt16LE(p + 23);
      const dl = buf.readUInt32LE(p + 25);
      if (n !== count + 1 || (op !== OP_PUT && op !== OP_REMOVE) || il === 0 || kl === 0 ||
          FIXED_BODY + il + kl + dl !== bodyLen || (op === OP_REMOVE && dl !== 0)) {
        stop = true;
        break;
      }
      const idB = buf.subarray(p + HDR, p + HDR + il);
      const keyB = buf.subarray(p + HDR + il, p + HDR + il + kl);
      const start = pos + p;
      indexRecord(n, op, start, start + PREFIX + bodyLen, idB, keyB);
      p += PREFIX + bodyLen;
    }
    if (p === 0) stop = true;
    pos += p;
  }
  scanBuf = null;
  durableSize = pos;
  if (pos < size) {
    try {
      fs.ftruncateSync(fd, pos);
      fs.fdatasyncSync(fd);
    } catch {
      needTruncate = true;
    }
  }
  ready = true;
  readyResolve();
}

// ---------------------------------------------------------------- writes

type WItem = {
  op: number;
  idS: string;
  keyS: string;
  dataS: string;
  idB: Buffer;
  keyB: Buffer;
  dataB: Buffer;
  idH: number;
  keyH: number;
  res: ServerResponse;
};

const queue: WItem[] = [];
let flushing = false;

function enqueue(it: WItem): void {
  queue.push(it);
  if (!flushing) void flushLoop();
}

async function flushLoop(): Promise<void> {
  flushing = true;
  try {
    while (queue.length > 0) {
      let bytes = 0;
      let k = 0;
      while (k < queue.length) {
        const sz = queue[k].dataB.length + 2 * MAX_NAME_BYTES + HDR;
        if (k > 0 && bytes + sz > BATCH_CAP) break;
        bytes += sz;
        k++;
      }
      const items = queue.splice(0, k);
      try {
        await processBatch(items);
      } catch (e) {
        console.error('batch failed', e);
        for (const it of items) {
          if (!it.res.headersSent) send(it.res, 500, { error: 'internal error' });
        }
      }
    }
  } finally {
    flushing = false;
  }
}

type Out = { it: WItem; status: number; n: number; dep: boolean };

// One reused write buffer; batches are processed one at a time.
let writeBuf = Buffer.allocUnsafe(0);

async function processBatch(items: WItem[]): Promise<void> {
  const outs: Out[] = [];
  const ovKeys = new Map<string, { n: number; op: number; id: string; data: string }>();
  const ovIds = new Map<string, boolean>();
  const recs: { n: number; it: WItem }[] = [];
  let next = count + 1;

  for (const it of items) {
    const ov = ovKeys.get(it.keyS);
    if (ov !== undefined) {
      const same = ov.op === it.op && ov.id === it.idS && (it.op === OP_REMOVE || ov.data === it.dataS);
      outs.push({ it, status: same ? 200 : 409, n: ov.n, dep: true });
      continue;
    }
    const dn = findKey(it.keyB, it.keyH);
    if (dn !== 0) {
      const b = recBuf(dn, true);
      const same = ops[dn] === it.op && recId(b).equals(it.idB) &&
        (it.op === OP_REMOVE || recData(b).equals(it.dataB));
      outs.push({ it, status: same ? 200 : 409, n: dn, dep: false });
      continue;
    }
    if (it.op === OP_REMOVE) {
      const o = ovIds.get(it.idS);
      const exists = o !== undefined ? o : idExists(it.idB, it.idH);
      if (!exists) {
        outs.push({ it, status: 404, n: 0, dep: o !== undefined });
        continue;
      }
    }
    const n = next++;
    ovKeys.set(it.keyS, { n, op: it.op, id: it.idS, data: it.dataS });
    ovIds.set(it.idS, it.op === OP_PUT);
    recs.push({ n, it });
    outs.push({ it, status: 200, n, dep: true });
  }

  let ok = true;
  if (recs.length > 0) {
    let total = 0;
    for (const r of recs) total += HDR + r.it.idB.length + r.it.keyB.length + r.it.dataB.length;
    if (writeBuf.length < total) {
      let c = Math.max(writeBuf.length, 1 << 16);
      while (c < total) c *= 2;
      writeBuf = Buffer.allocUnsafe(c);
    }
    const buf = writeBuf.subarray(0, total);
    addChurn(total);
    const lens: number[] = [];
    let at = 0;
    for (const r of recs) {
      const l = encode(buf, at, r.n, r.it.op, r.it.idB, r.it.keyB, r.it.dataB);
      lens.push(l);
      at += l;
    }
    const base = durableSize;
    try {
      if (needTruncate) {
        await truncateP(base);
        await syncP();
        needTruncate = false;
      }
      await writeAll(buf, base);
      await syncP();
    } catch (e) {
      ok = false;
      console.error('write failed', (e as Error).message);
      try {
        await truncateP(base);
        await syncP();
      } catch {
        needTruncate = true;
      }
    }
    if (ok) {
      let off = base;
      for (let i = 0; i < recs.length; i++) {
        const r = recs[i];
        indexRecord(r.n, r.it.op, off, off + lens[i], r.it.idB, r.it.keyB);
        off += lens[i];
      }
    }
  }

  for (const o of outs) {
    if (o.dep && !ok) send(o.it.res, 507, { error: 'insufficient storage' });
    else if (o.status === 200) send(o.it.res, 200, { n: o.n });
    else if (o.status === 409) send(o.it.res, 409, { error: 'key reused with a different request' });
    else send(o.it.res, 404, { error: 'no such id' });
  }
  if (ok && recs.length > 0) notifyWaiters();
}

// ---------------------------------------------------------------- reads

type Waiter = { n: number; limit: number; res: ServerResponse; timer: ReturnType<typeof setTimeout> | null };
const waiters = new Set<Waiter>();

function notifyWaiters(): void {
  for (const w of waiters) {
    if (w.n < count) {
      waiters.delete(w);
      if (w.timer !== null) clearTimeout(w.timer);
      void serveSince(w.res, w.n, w.limit);
    }
  }
}

// A few reused read buffers bound the memory used by concurrent reads.
const READ_SLOTS = 4;
const READ_BUF = Math.max(READ_CAP, PREFIX + MAX_BODY_LEN);
const readPool: Buffer[] = [];
const readWait: ((b: Buffer) => void)[] = [];
let readsActive = 0;

function acquireRead(): Promise<Buffer> {
  if (readsActive < READ_SLOTS) {
    readsActive++;
    return Promise.resolve(readPool.pop() ?? Buffer.allocUnsafe(READ_BUF));
  }
  return new Promise((resolve) => { readWait.push(resolve); });
}

function releaseRead(b: Buffer): void {
  const w = readWait.shift();
  if (w !== undefined) {
    w(b);
  } else {
    readsActive--;
    readPool.push(b);
  }
}

async function serveSince(res: ServerResponse, n: number, limit: number): Promise<void> {
  try {
    const last = count;
    const dsz = durableSize;
    if (n >= last) {
      send(res, 200, { changes: [], last });
      return;
    }
    const from = n + 1;
    const maxTo = Math.min(last, n + limit);
    const endOf = (m: number): number => (m < last ? offsets[m + 1] : dsz);
    const start = offsets[from];
    let to = from;
    let end = endOf(from);
    while (to < maxTo) {
      const e = endOf(to + 1);
      if (e - start > READ_CAP) break;
      to++;
      end = e;
    }
    const len = end - start;
    const changes: object[] = [];
    const slot = await acquireRead();
    try {
      const buf = await readAt(start, len, slot);
      addChurn(len);
      let p = 0;
      for (let m = from; m <= to; m++) {
        const bodyLen = buf.readUInt32LE(p + 4);
        const op = buf[p + 20];
        const il = buf.readUInt16LE(p + 21);
        const kl = buf.readUInt16LE(p + 23);
        const dl = buf.readUInt32LE(p + 25);
        const id = buf.toString('utf8', p + HDR, p + HDR + il);
        if (op === OP_PUT) {
          const ds = p + HDR + il + kl;
          changes.push({ n: m, id, op: 'put', data: buf.toString('utf8', ds, ds + dl) });
        } else {
          changes.push({ n: m, id, op: 'remove' });
        }
        p += PREFIX + bodyLen;
      }
    } finally {
      releaseRead(slot);
    }
    send(res, 200, { changes, last });
  } catch (e) {
    console.error('read failed', e);
    if (!res.headersSent) send(res, 500, { error: 'read failed' });
  }
}

// ---------------------------------------------------------------- http

function send(res: ServerResponse, status: number, obj: unknown): void {
  if (res.headersSent || res.destroyed) return;
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(body);
}

function readBody(req: IncomingMessage): Promise<Buffer | null> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    let over = false;
    let ended = false;
    req.on('data', (c: Buffer) => {
      if (over) return;
      size += c.length;
      if (size > MAX_REQ) {
        over = true;
        chunks.length = 0;
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      ended = true;
      resolve(over ? null : Buffer.concat(chunks));
    });
    req.on('error', (e) => reject(e));
    req.on('close', () => {
      if (!ended) reject(new Error('client went away'));
    });
  });
}

function cpLenOk(s: string, max: number): boolean {
  if (s.length <= max) return true;
  if (s.length > max * 2) return false;
  let c = 0;
  for (let i = 0; i < s.length; i++) {
    const x = s.charCodeAt(i);
    if (x >= 0xd800 && x <= 0xdbff) i++;
    if (++c > max) return false;
  }
  return true;
}

function validName(v: unknown): v is string {
  return typeof v === 'string' && v.length > 0 && v.isWellFormed() && cpLenOk(v, MAX_NAME);
}

async function handleWrite(req: IncomingMessage, res: ServerResponse, op: number): Promise<void> {
  let body: Buffer | null;
  try {
    body = await readBody(req);
  } catch {
    return;
  }
  if (body === null) {
    res.setHeader('Connection', 'close');
    send(res, 413, { error: 'request too large' });
    return;
  }
  addChurn(body.length * 3);
  let o: unknown;
  try {
    o = JSON.parse(body.toString('utf8'));
  } catch {
    send(res, 400, { error: 'malformed JSON' });
    return;
  }
  if (typeof o !== 'object' || o === null || Array.isArray(o)) {
    send(res, 400, { error: 'expected an object' });
    return;
  }
  const rec = o as Record<string, unknown>;
  const id = rec.id;
  const key = rec.key;
  if (!validName(id) || !validName(key)) {
    send(res, 400, { error: 'bad id or key' });
    return;
  }
  let data = '';
  if (op === OP_PUT) {
    const d = rec.data;
    if (typeof d !== 'string' || !d.isWellFormed()) {
      send(res, 400, { error: 'bad data' });
      return;
    }
    if (!cpLenOk(d, MAX_DATA)) {
      send(res, 413, { error: 'data too long' });
      return;
    }
    data = d;
  }
  if (!ready) await readyP;
  const idB = Buffer.from(id, 'utf8');
  const keyB = Buffer.from(key, 'utf8');
  const dataB = Buffer.from(data, 'utf8');
  enqueue({
    op, idS: id, keyS: key, dataS: data, idB, keyB, dataB,
    idH: hashBytes(idB), keyH: hashBytes(keyB), res,
  });
}

// Any run of digits is a number; a huge one becomes a large (or infinite)
// value, so a far-future n is 410 and an out-of-range limit is 400.
function parseIntParam(v: string | null): number | null {
  if (v === null) return null;
  if (v.length === 0 || !/^[0-9]+$/.test(v)) return NaN;
  return Number(v);
}

async function handleSince(qs: string, res: ServerResponse): Promise<void> {
  const sp = new URLSearchParams(qs);
  const n = parseIntParam(sp.get('n'));
  if (n === null || Number.isNaN(n)) {
    send(res, 400, { error: 'bad n' });
    return;
  }
  const lRaw = sp.get('limit');
  let limit = 100;
  if (lRaw !== null && lRaw !== '') {
    const l = parseIntParam(lRaw);
    if (l === null || Number.isNaN(l) || l < 1 || l > 1000) {
      send(res, 400, { error: 'bad limit' });
      return;
    }
    limit = l;
  }
  const wRaw = sp.get('wait_ms');
  let wait = 0;
  if (wRaw !== null && wRaw !== '') {
    const w = parseIntParam(wRaw);
    if (w === null || Number.isNaN(w) || w < 0 || w > 30000) {
      send(res, 400, { error: 'bad wait_ms' });
      return;
    }
    wait = w;
  }
  if (!ready) await readyP;
  if (n > count) {
    send(res, 410, { error: 'n is beyond the end of the feed', last: count });
    return;
  }
  if (n < count || wait === 0) {
    await serveSince(res, n, limit);
    return;
  }
  const w: Waiter = { n, limit, res, timer: null };
  w.timer = setTimeout(() => {
    if (waiters.delete(w)) void serveSince(res, n, limit);
  }, wait);
  waiters.add(w);
  res.on('close', () => {
    if (waiters.delete(w) && w.timer !== null) clearTimeout(w.timer);
  });
}

async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const url = req.url ?? '/';
  const q = url.indexOf('?');
  const p = q < 0 ? url : url.slice(0, q);
  const qs = q < 0 ? '' : url.slice(q + 1);
  if (p === '/put' || p === '/remove') {
    if (req.method !== 'POST') {
      req.resume();
      res.setHeader('Allow', 'POST');
      send(res, 405, { error: 'method not allowed' });
      return;
    }
    await handleWrite(req, res, p === '/put' ? OP_PUT : OP_REMOVE);
    return;
  }
  if (p === '/since') {
    req.resume();
    if (req.method !== 'GET') {
      res.setHeader('Allow', 'GET');
      send(res, 405, { error: 'method not allowed' });
      return;
    }
    await handleSince(qs, res);
    return;
  }
  req.resume();
  send(res, 404, { error: 'not found' });
}

const server = createServer((req, res) => {
  handle(req, res).catch((e) => {
    console.error('request failed', e);
    try {
      send(res, 500, { error: 'internal error' });
    } catch {
      // ignore
    }
  });
});
server.headersTimeout = 30000;
server.requestTimeout = 60000;
server.keepAliveTimeout = 10000;
server.on('clientError', (_err, socket) => {
  try {
    if (socket.writable) socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
    else socket.destroy();
  } catch {
    // ignore
  }
});
server.listen(PORT, '127.0.0.1');

recover().catch((e) => {
  console.error('recovery failed', e);
  process.exit(1);
});
