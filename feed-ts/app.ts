// Change feed: one ordered, durable list of changes over HTTP.
// Storage: a single append-only log file of checksummed records in $DATA_DIR.
// Only fsynced records are ever visible to readers; writes are group-committed.

import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { crc32 } from 'node:zlib';
import type { IncomingMessage, ServerResponse } from 'node:http';

if (!process.env.UV_THREADPOOL_SIZE) process.env.UV_THREADPOOL_SIZE = '16';

const PORT = Number(process.env.PORT ?? '8080');
const DATA_DIR = process.env.DATA_DIR ?? '.';
const LOG_PATH = path.join(DATA_DIR, 'feed.log');

const OP_PUT = 1;
const OP_REMOVE = 2;

// Record layout (little endian):
//  0 u32 bodyLen (= total - 8)
//  4 u32 crc32 of bytes [8, total)
//  8 u48 n
// 14 u8  op
// 15 u16 idLen (bytes)
// 17 u16 keyLen (bytes)
// 19 u32 dataLen (bytes)
// 23 id, key, data
const FIXED = 23;
const MAX_ID_CHARS = 200;
const MAX_DATA_CHARS = 32768;
const MAX_REC = FIXED + MAX_ID_CHARS * 4 * 2 + MAX_DATA_CHARS * 4;
const META_READ = 2048; // covers FIXED + id + key at their maximum sizes
const MAX_REQ_BYTES = 1 << 20;
const READ_CAP = 4 << 20; // max record bytes per /since answer (at least one record is always returned)
const SCAN_CHUNK = 8 << 20;
const MAX_BATCH = 1000;
const EMPTY = Buffer.alloc(0);

type Rec = { n: number; op: number; id: Buffer; key: Buffer; data: Buffer | null };
type Multi = Map<number, number | number[]>;
type UndoEntry = { m: Multi; h: number; prev: number | number[] | undefined };

// ---------- state ----------
let fd = -1;
let last = 0; // highest durable number
let size = 0; // durable length of the log
let offsets = new Float64Array(1 << 16); // offsets[n] = file offset of record n
const keyIdx: Multi = new Map(); // hash(key) -> record numbers whose key has that hash
const liveIdx: Multi = new Map(); // hash(id) -> numbers of the latest put of each live id with that hash
let pending: Map<number, Rec> | null = null; // records of the batch being written

function setOffset(n: number, off: number): void {
  if (n >= offsets.length) {
    let len = offsets.length;
    while (n >= len) len *= 2;
    const next = new Float64Array(len);
    next.set(offsets);
    offsets = next;
  }
  offsets[n] = off;
}

function hashBytes(b: Uint8Array): number {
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
  return h & 0x3fffffff; // small integer key: compact in a Map
}

function mmList(m: Multi, h: number): number[] {
  const v = m.get(h);
  if (v === undefined) return [];
  return typeof v === 'number' ? [v] : v;
}

function mmPut(m: Multi, h: number, list: number[], undo: UndoEntry[] | null): void {
  if (undo) undo.push({ m, h, prev: m.get(h) });
  if (list.length === 0) m.delete(h);
  else m.set(h, list.length === 1 ? list[0] : list);
}

// ---------- low level io ----------
function readFullySync(buf: Buffer, pos: number): number {
  let got = 0;
  while (got < buf.length) {
    const r = fs.readSync(fd, buf, got, buf.length - got, pos + got);
    if (r === 0) break;
    got += r;
  }
  return got;
}

function preadAsync(buf: Buffer, off: number, len: number, pos: number): Promise<number> {
  return new Promise((resolve, reject) => {
    fs.read(fd, buf, off, len, pos, (err, n) => (err ? reject(err) : resolve(n)));
  });
}

async function readFullyAsync(buf: Buffer, pos: number): Promise<number> {
  let got = 0;
  while (got < buf.length) {
    const r = await preadAsync(buf, got, buf.length - got, pos + got);
    if (r === 0) break;
    got += r;
  }
  return got;
}

function pwriteAsync(buf: Buffer, off: number, len: number, pos: number): Promise<number> {
  return new Promise((resolve, reject) => {
    fs.write(fd, buf, off, len, pos, (err, n) => (err ? reject(err) : resolve(n)));
  });
}

async function writeAll(buf: Buffer, pos: number): Promise<void> {
  let done = 0;
  while (done < buf.length) {
    const w = await pwriteAsync(buf, done, buf.length - done, pos + done);
    if (w <= 0) {
      const e = new Error('no space left') as Error & { code: string };
      e.code = 'ENOSPC';
      throw e;
    }
    done += w;
  }
}

function fdatasyncAsync(): Promise<void> {
  return new Promise((resolve, reject) => {
    fs.fdatasync(fd, (err) => (err ? reject(err) : resolve()));
  });
}

function ftruncateAsync(len: number): Promise<void> {
  return new Promise((resolve, reject) => {
    fs.ftruncate(fd, len, (err) => (err ? reject(err) : resolve()));
  });
}

// ---------- records ----------
function encodeRec(n: number, op: number, id: Buffer, key: Buffer, data: Buffer): Buffer {
  const total = FIXED + id.length + key.length + data.length;
  const b = Buffer.allocUnsafe(total);
  b.writeUInt32LE(total - 8, 0);
  b.writeUIntLE(n, 8, 6);
  b[14] = op;
  b.writeUInt16LE(id.length, 15);
  b.writeUInt16LE(key.length, 17);
  b.writeUInt32LE(data.length, 19);
  id.copy(b, FIXED);
  key.copy(b, FIXED + id.length);
  data.copy(b, FIXED + id.length + key.length);
  b.writeUInt32LE(crc32(b.subarray(8)) >>> 0, 4);
  return b;
}

// Reads record n (pending or durable). Without wantData only id and key are guaranteed.
function readRec(n: number, wantData: boolean): Rec {
  const p = pending ? pending.get(n) : undefined;
  if (p) return p;
  const off = offsets[n];
  const end = n < last ? offsets[n + 1] : size;
  const total = end - off;
  const len = wantData ? total : Math.min(total, META_READ);
  const b = Buffer.allocUnsafe(len);
  if (readFullySync(b, off) < len) throw new Error('short read of record ' + n);
  const op = b[14];
  const idLen = b.readUInt16LE(15);
  const keyLen = b.readUInt16LE(17);
  const dataLen = b.readUInt32LE(19);
  const id = b.subarray(FIXED, FIXED + idLen);
  const key = b.subarray(FIXED + idLen, FIXED + idLen + keyLen);
  const ds = FIXED + idLen + keyLen;
  const data = wantData ? b.subarray(ds, ds + dataLen) : null;
  return { n, op, id, key, data };
}

function findKey(key: Buffer): number {
  for (const n of mmList(keyIdx, hashBytes(key))) {
    if (readRec(n, false).key.equals(key)) return n;
  }
  return 0;
}

function liveHas(id: Buffer): boolean {
  for (const n of mmList(liveIdx, hashBytes(id))) {
    if (readRec(n, false).id.equals(id)) return true;
  }
  return false;
}

// Adds record n to the indexes. Records it refers to must be readable via readRec.
function applyIndex(n: number, op: number, id: Buffer, key: Buffer, undo: UndoEntry[] | null): void {
  const kh = hashBytes(key);
  const klist = mmList(keyIdx, kh);
  mmPut(keyIdx, kh, klist.concat([n]), undo);

  const ih = hashBytes(id);
  const lst = mmList(liveIdx, ih);
  let idx = -1;
  for (let i = 0; i < lst.length; i++) {
    if (readRec(lst[i], false).id.equals(id)) {
      idx = i;
      break;
    }
  }
  let next: number[];
  if (op === OP_PUT) {
    next = lst.slice();
    if (idx >= 0) next[idx] = n;
    else next.push(n);
  } else {
    if (idx < 0) return;
    next = lst.filter((_, j) => j !== idx);
  }
  mmPut(liveIdx, ih, next, undo);
}

// ---------- recovery ----------
function recover(): void {
  const created = !fs.existsSync(LOG_PATH);
  fd = fs.openSync(LOG_PATH, fs.constants.O_RDWR | fs.constants.O_CREAT, 0o644);
  if (created) {
    try {
      const d = fs.openSync(DATA_DIR, 'r');
      try {
        fs.fsyncSync(d);
      } finally {
        fs.closeSync(d);
      }
    } catch {
      // best effort
    }
  }
  const fileSize = fs.fstatSync(fd).size;
  let buf = Buffer.alloc(0);
  let bufStart = 0;
  const ensure = (at: number, len: number): boolean => {
    if (at + len > fileSize) return false;
    if (at < bufStart || at + len > bufStart + buf.length) {
      const want = Math.min(Math.max(len, SCAN_CHUNK), fileSize - at);
      const nb = Buffer.allocUnsafe(want);
      const got = readFullySync(nb, at);
      if (got < len) return false;
      buf = nb.subarray(0, got);
      bufStart = at;
    }
    return true;
  };

  let pos = 0;
  for (;;) {
    if (!ensure(pos, FIXED)) break;
    let o = pos - bufStart;
    const total = buf.readUInt32LE(o) + 8;
    if (total < FIXED || total > MAX_REC) break;
    if (!ensure(pos, total)) break;
    o = pos - bufStart;
    const crc = buf.readUInt32LE(o + 4);
    if ((crc32(buf.subarray(o + 8, o + total)) >>> 0) !== crc) break;
    const rn = buf.readUIntLE(o + 8, 6);
    const op = buf[o + 14];
    const idLen = buf.readUInt16LE(o + 15);
    const keyLen = buf.readUInt16LE(o + 17);
    const dataLen = buf.readUInt32LE(o + 19);
    if (rn !== last + 1 || (op !== OP_PUT && op !== OP_REMOVE)) break;
    if (FIXED + idLen + keyLen + dataLen !== total) break;
    const id = Buffer.from(buf.subarray(o + FIXED, o + FIXED + idLen));
    const key = Buffer.from(buf.subarray(o + FIXED + idLen, o + FIXED + idLen + keyLen));
    setOffset(rn, pos);
    applyIndex(rn, op, id, key, null);
    last = rn;
    pos += total;
    size = pos;
  }
  size = pos;
  if (pos < fileSize) {
    // torn or never-acknowledged tail
    try {
      fs.ftruncateSync(fd, pos);
      fs.fdatasyncSync(fd);
    } catch {
      // writes go to position `size` regardless
    }
  }
}

// ---------- writer (group commit) ----------
type Job = {
  op: number;
  id: Buffer;
  key: Buffer;
  data: Buffer;
  res: ServerResponse;
  status: number;
  body: unknown;
  dep: boolean;
};

const queue: Job[] = [];
let writing = false;

function enqueue(job: Job): void {
  queue.push(job);
  if (!writing) void runWriter();
}

async function runWriter(): Promise<void> {
  writing = true;
  try {
    while (queue.length > 0) {
      const batch = queue.splice(0, MAX_BATCH);
      try {
        await processBatch(batch);
      } catch (e) {
        console.error('batch failed', e);
        pending = null;
        for (const j of batch) send(j.res, 500, { error: 'internal error' });
      }
    }
  } finally {
    writing = false;
  }
}

async function processBatch(batch: Job[]): Promise<void> {
  const undo: UndoEntry[] = [];
  const bufs: Buffer[] = [];
  let bytes = 0;
  const startLast = last;
  const startSize = size;
  let next = last;
  pending = new Map();

  for (const j of batch) {
    try {
      j.dep = pending.size > 0;
      const kn = findKey(j.key);
      if (kn > 0) {
        if (kn > startLast) j.dep = true;
        const r = readRec(kn, true);
        const same =
          r.op === j.op && r.id.equals(j.id) && (j.op === OP_REMOVE || (r.data !== null && r.data.equals(j.data)));
        if (same) {
          j.status = 200;
          j.body = { n: kn };
        } else {
          j.status = 409;
          j.body = { error: 'key already used for a different request' };
        }
        continue;
      }
      if (j.op === OP_REMOVE && !liveHas(j.id)) {
        j.status = 404;
        j.body = { error: 'no such id' };
        continue;
      }
      const n = ++next;
      const data = j.op === OP_PUT ? j.data : EMPTY;
      pending.set(n, { n, op: j.op, id: j.id, key: j.key, data });
      const b = encodeRec(n, j.op, j.id, j.key, data);
      bufs.push(b);
      setOffset(n, startSize + bytes);
      bytes += b.length;
      applyIndex(n, j.op, j.id, j.key, undo);
      j.status = 200;
      j.body = { n };
      j.dep = true;
    } catch (e) {
      console.error('job failed', e);
      j.status = 500;
      j.body = { error: 'internal error' };
      j.dep = false;
    }
  }

  if (bufs.length > 0) {
    try {
      await writeAll(Buffer.concat(bufs, bytes), startSize);
      await fdatasyncAsync();
      last = next;
      size = startSize + bytes;
    } catch (e) {
      for (let i = undo.length - 1; i >= 0; i--) {
        const u = undo[i];
        if (u.prev === undefined) u.m.delete(u.h);
        else u.m.set(u.h, u.prev);
      }
      try {
        await ftruncateAsync(startSize);
        await fdatasyncAsync();
      } catch {
        // the next write overwrites from startSize anyway
      }
      const code = (e as { code?: string }).code;
      const full = code === 'ENOSPC' || code === 'EDQUOT' || code === 'EFBIG';
      if (!full) console.error('write failed', e);
      for (const j of batch) {
        if (j.dep) {
          j.status = full ? 507 : 500;
          j.body = { error: full ? 'disk full' : 'write failed' };
        }
      }
    }
  }
  pending = null;

  for (const j of batch) send(j.res, j.status, j.body);
  if (last > startLast) wakeWaiters();
}

// ---------- readers ----------
type Waiter = { n: number; limit: number; res: ServerResponse; timer: NodeJS.Timeout | null; done: boolean };
const waiters = new Set<Waiter>();

function finishWaiter(w: Waiter): void {
  w.done = true;
  waiters.delete(w);
  if (w.timer) clearTimeout(w.timer);
  w.timer = null;
}

function wakeWaiters(): void {
  for (const w of Array.from(waiters)) {
    if (w.n < last) {
      finishWaiter(w);
      void serveSince(w.res, w.n, w.limit);
    }
  }
}

async function serveSince(res: ServerResponse, n: number, limit: number): Promise<void> {
  try {
    const L = last;
    const S = size;
    if (n >= L) {
      send(res, 200, { changes: [], last: L });
      return;
    }
    const endOf = (k: number): number => (k < L ? offsets[k + 1] : S);
    const from = n + 1;
    const to = Math.min(n + limit, L);
    const start = offsets[from];
    let m = from;
    while (m < to && endOf(m + 1) - start <= READ_CAP) m++;
    const endPos = endOf(m);
    const buf = Buffer.allocUnsafe(endPos - start);
    const got = await readFullyAsync(buf, start);
    if (got < buf.length) throw new Error('short read');
    const changes: unknown[] = [];
    let p = 0;
    while (p < buf.length) {
      const total = buf.readUInt32LE(p) + 8;
      const rn = buf.readUIntLE(p + 8, 6);
      const op = buf[p + 14];
      const idLen = buf.readUInt16LE(p + 15);
      const keyLen = buf.readUInt16LE(p + 17);
      const dataLen = buf.readUInt32LE(p + 19);
      const id = buf.toString('utf8', p + FIXED, p + FIXED + idLen);
      if (op === OP_PUT) {
        const ds = p + FIXED + idLen + keyLen;
        changes.push({ n: rn, id, op: 'put', data: buf.toString('utf8', ds, ds + dataLen) });
      } else {
        changes.push({ n: rn, id, op: 'remove' });
      }
      p += total;
    }
    send(res, 200, { changes, last: L });
  } catch (e) {
    console.error('read failed', e);
    send(res, 500, { error: 'read failed' });
  }
}

function parseIntParam(v: string | null, def: number, min: number, max: number): number {
  if (v === null || v === '') return def;
  if (!/^\d{1,16}$/.test(v)) return NaN;
  const x = Number(v);
  if (!Number.isSafeInteger(x) || x < min || x > max) return NaN;
  return x;
}

function handleSince(url: URL, res: ServerResponse): void {
  const q = url.searchParams;
  const nRaw = q.get('n');
  if (nRaw === null || nRaw === '') return send(res, 400, { error: 'n is required' });
  const n = parseIntParam(nRaw, 0, 0, Number.MAX_SAFE_INTEGER);
  const limit = parseIntParam(q.get('limit'), 100, 1, 1000);
  const waitMs = parseIntParam(q.get('wait_ms'), 0, 0, 30000);
  if (Number.isNaN(n) || Number.isNaN(limit) || Number.isNaN(waitMs)) {
    return send(res, 400, { error: 'bad query' });
  }
  if (n > last) return send(res, 410, { error: 'n is beyond the feed', last });
  if (n < last || waitMs === 0) {
    void serveSince(res, n, limit);
    return;
  }
  const w: Waiter = { n, limit, res, timer: null, done: false };
  w.timer = setTimeout(() => {
    if (w.done) return;
    finishWaiter(w);
    void serveSince(res, n, limit);
  }, waitMs);
  res.on('close', () => {
    if (!w.done) finishWaiter(w);
  });
  waiters.add(w);
}

// ---------- writes ----------
function tooLong(s: string, max: number): boolean {
  if (s.length <= max) return false;
  let c = 0;
  for (const _ of s) {
    if (++c > max) return true;
  }
  return false;
}

function goodName(v: unknown): v is string {
  return typeof v === 'string' && v.length > 0 && v.isWellFormed() && !tooLong(v, MAX_ID_CHARS);
}

function readBody(req: IncomingMessage): Promise<Buffer | null> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let over = false;
    req.on('data', (c: Buffer) => {
      if (over) return;
      total += c.length;
      if (total > MAX_REQ_BYTES) {
        over = true;
        chunks.length = 0;
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => resolve(over ? null : Buffer.concat(chunks, total)));
    req.on('error', reject);
  });
}

async function handleWrite(req: IncomingMessage, res: ServerResponse, op: number): Promise<void> {
  let raw: Buffer | null;
  try {
    raw = await readBody(req);
  } catch {
    return;
  }
  if (raw === null) return send(res, 413, { error: 'request too large' });
  let body: unknown;
  try {
    body = JSON.parse(raw.toString('utf8'));
  } catch {
    return send(res, 400, { error: 'invalid json' });
  }
  if (typeof body !== 'object' || body === null || Array.isArray(body)) {
    return send(res, 400, { error: 'expected an object' });
  }
  const o = body as Record<string, unknown>;
  if (!goodName(o.id)) return send(res, 400, { error: 'bad id' });
  if (!goodName(o.key)) return send(res, 400, { error: 'bad key' });
  let data = EMPTY;
  if (op === OP_PUT) {
    const d = o.data;
    if (typeof d !== 'string' || !d.isWellFormed()) return send(res, 400, { error: 'bad data' });
    if (tooLong(d, MAX_DATA_CHARS)) return send(res, 413, { error: 'data too long' });
    data = Buffer.from(d, 'utf8');
  }
  enqueue({
    op,
    id: Buffer.from(o.id, 'utf8'),
    key: Buffer.from(o.key, 'utf8'),
    data,
    res,
    status: 500,
    body: null,
    dep: false,
  });
}

// ---------- http ----------
function send(res: ServerResponse, status: number, body: unknown): void {
  if (res.headersSent || res.writableEnded || res.destroyed) return;
  const s = JSON.stringify(body);
  res.writeHead(status, {
    'Content-Type': 'application/json',
    'Content-Length': Buffer.byteLength(s),
  });
  res.end(s);
}

function route(req: IncomingMessage, res: ServerResponse): void {
  let url: URL;
  try {
    url = new URL(req.url ?? '/', 'http://localhost');
  } catch {
    req.resume();
    return send(res, 400, { error: 'bad url' });
  }
  const p = url.pathname;
  if (p === '/put' || p === '/remove') {
    if (req.method !== 'POST') {
      req.resume();
      return send(res, 405, { error: 'method not allowed' });
    }
    void handleWrite(req, res, p === '/put' ? OP_PUT : OP_REMOVE);
    return;
  }
  if (p === '/since') {
    req.resume();
    if (req.method !== 'GET') return send(res, 405, { error: 'method not allowed' });
    return handleSince(url, res);
  }
  req.resume();
  send(res, 404, { error: 'not found' });
}

recover();

const server = http.createServer((req, res) => {
  try {
    route(req, res);
  } catch (e) {
    console.error('request failed', e);
    send(res, 500, { error: 'internal error' });
  }
});
server.headersTimeout = 20_000;
server.requestTimeout = 60_000;
server.keepAliveTimeout = 5_000;
server.on('clientError', (_err, socket) => {
  try {
    if (socket.writable) socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
    else socket.destroy();
  } catch {
    // ignore
  }
});
server.listen({ port: PORT, host: '127.0.0.1', backlog: 1024 }, () => {
  console.log(`feed listening on 127.0.0.1:${PORT}, last=${last}`);
});
