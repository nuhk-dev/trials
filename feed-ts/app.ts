// Change feed: one ordered, durable list of changes over HTTP.
// Run as `node app.ts` (Node 24, types stripped). No enums, no namespaces.

import * as http from 'node:http';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as zlib from 'node:zlib';
import type { IncomingMessage, ServerResponse } from 'node:http';

if (!process.env.UV_THREADPOOL_SIZE) process.env.UV_THREADPOOL_SIZE = '16';

const PORT = Number(process.env.PORT ?? '8080');
const DATA_DIR = process.env.DATA_DIR ?? '.';
const LOG_PATH = path.join(DATA_DIR, 'feed.log');

// Record layout (little endian):
//  0 magic u32 | 4 crc32 of bytes [8, end) u32 | 8 n f64 | 16 op u32
// 20 idLen u32 | 24 keyLen u32 | 28 dataLen u32 | 32 id | key | data (UTF-8)
const MAGIC = 0x4e46454c;
const HDR = 32;
const OP_PUT = 1;
const OP_REMOVE = 2;
const MAX_NAME_CP = 200;
const MAX_DATA_CP = 32768;
const MAX_NAME_BYTES = 800;
const MAX_DATA_BYTES = 131072;
const MAX_BODY = 1 << 20;
const READ_CHUNK = 128 * 1024;
const BATCH_MAX = 256;
const BATCH_BYTES = 8 << 20;
const EMPTY = Buffer.alloc(0);

type Rec = { n: number; op: number; id: Buffer; key: Buffer; data: Buffer };
type WReq = {
  op: number;
  id: Buffer;
  key: Buffer;
  data: Buffer;
  done: (status: number, body: object) => void;
};
type IndexMap = Map<number, number | number[]>;
type Undo = Array<[IndexMap, number, number | number[] | undefined]>;

// ---------------------------------------------------------------- state

let fd: number | null = null;
let committedLast = 0; // highest durable (fsynced) change number
let logEnd = 0; // byte length of the durable log
let offsets = new Float64Array(1 << 16); // offsets[n] = start of record n; offsets[last+1] = logEnd
const keyIndex: IndexMap = new Map(); // hash(key) -> n(s) of records carrying that key
const idIndex: IndexMap = new Map(); // hash(id) -> n(s) of the latest put of each live id
const pending = new Map<number, Rec>(); // records of the batch being written
const waiters = new Set<() => void>();
const utf8 = new TextDecoder('utf-8', { fatal: true });

function setOffset(i: number, v: number): void {
  if (i >= offsets.length) {
    let len = offsets.length;
    while (len <= i) len *= 2;
    const a = new Float64Array(len);
    a.set(offsets);
    offsets = a;
  }
  offsets[i] = v;
}

function hashBuf(b: Buffer): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < b.length; i++) {
    h ^= b[i];
    h = Math.imul(h, 0x01000193);
  }
  return (h >>> 0) & 0x3fffffff;
}

function idxList(m: IndexMap, h: number): number[] {
  const v = m.get(h);
  if (v === undefined) return [];
  return typeof v === 'number' ? [v] : v;
}

function idxSet(m: IndexMap, h: number, list: number[], undo: Undo | null): void {
  if (undo) undo.push([m, h, m.get(h)]);
  if (list.length === 0) m.delete(h);
  else if (list.length === 1) m.set(h, list[0]);
  else m.set(h, list);
}

// ---------------------------------------------------------------- records

function encodeRecord(r: Rec): Buffer {
  const total = HDR + r.id.length + r.key.length + r.data.length;
  const b = Buffer.allocUnsafe(total);
  b.writeUInt32LE(MAGIC, 0);
  b.writeUInt32LE(0, 4);
  b.writeDoubleLE(r.n, 8);
  b.writeUInt32LE(r.op, 16);
  b.writeUInt32LE(r.id.length, 20);
  b.writeUInt32LE(r.key.length, 24);
  b.writeUInt32LE(r.data.length, 28);
  let p = HDR;
  r.id.copy(b, p);
  p += r.id.length;
  r.key.copy(b, p);
  p += r.key.length;
  r.data.copy(b, p);
  b.writeUInt32LE(zlib.crc32(b.subarray(8)) >>> 0, 4);
  return b;
}

function parseRecord(b: Buffer, o: number): Rec {
  const n = b.readDoubleLE(o + 8);
  const op = b.readUInt32LE(o + 16);
  const il = b.readUInt32LE(o + 20);
  const kl = b.readUInt32LE(o + 24);
  const dl = b.readUInt32LE(o + 28);
  let p = o + HDR;
  const id = b.subarray(p, p + il);
  p += il;
  const key = b.subarray(p, p + kl);
  p += kl;
  const data = b.subarray(p, p + dl);
  return { n, op, id, key, data };
}

function readFullSync(f: number, b: Buffer, pos: number): number {
  let got = 0;
  while (got < b.length) {
    const r = fs.readSync(f, b, got, b.length - got, pos + got);
    if (r === 0) break;
    got += r;
  }
  return got;
}

function preadAsync(f: number, b: Buffer, off: number, len: number, pos: number): Promise<number> {
  return new Promise((resolve, reject) => {
    fs.read(f, b, off, len, pos, (err, n) => (err ? reject(err) : resolve(n)));
  });
}

async function readFullAsync(f: number, b: Buffer, pos: number): Promise<void> {
  let got = 0;
  while (got < b.length) {
    const r = await preadAsync(f, b, got, b.length - got, pos + got);
    if (r === 0) throw new Error('short read');
    got += r;
  }
}

function pwriteAsync(f: number, b: Buffer, off: number, len: number, pos: number): Promise<number> {
  return new Promise((resolve, reject) => {
    fs.write(f, b, off, len, pos, (err, n) => (err ? reject(err) : resolve(n)));
  });
}

async function writeFullAsync(f: number, b: Buffer, pos: number): Promise<void> {
  let done = 0;
  while (done < b.length) {
    const w = await pwriteAsync(f, b, done, b.length - done, pos + done);
    if (w <= 0) throw new Error('short write');
    done += w;
  }
}

function fdatasyncAsync(f: number): Promise<void> {
  return new Promise((resolve, reject) => {
    fs.fdatasync(f, (err) => (err ? reject(err) : resolve()));
  });
}

function ftruncateAsync(f: number, len: number): Promise<void> {
  return new Promise((resolve, reject) => {
    fs.ftruncate(f, len, (err) => (err ? reject(err) : resolve()));
  });
}

// Full record n, from the batch in flight or from the durable log.
function readRecordSync(n: number): Rec {
  const p = pending.get(n);
  if (p) return p;
  const f = fd as number;
  const start = offsets[n];
  const h = Buffer.allocUnsafe(HDR);
  if (readFullSync(f, h, start) < HDR) throw new Error('short read');
  const total = HDR + h.readUInt32LE(20) + h.readUInt32LE(24) + h.readUInt32LE(28);
  const b = Buffer.allocUnsafe(total);
  if (readFullSync(f, b, start) < total) throw new Error('short read');
  return parseRecord(b, 0);
}

// Only the id bytes of record n.
function readIdSync(n: number): Buffer {
  const p = pending.get(n);
  if (p) return p.id;
  const b = Buffer.allocUnsafe(HDR + MAX_NAME_BYTES);
  const got = readFullSync(fd as number, b, offsets[n]);
  if (got < HDR) throw new Error('short read');
  const il = b.readUInt32LE(20);
  if (HDR + il > got) throw new Error('short read');
  return b.subarray(HDR, HDR + il);
}

function findKey(key: Buffer, kh: number): Rec | null {
  for (const n of idxList(keyIndex, kh)) {
    const r = readRecordSync(n);
    if (r.key.equals(key)) return r;
  }
  return null;
}

function findLiveId(id: Buffer, ih: number): number {
  for (const n of idxList(idIndex, ih)) {
    if (readIdSync(n).equals(id)) return n;
  }
  return 0;
}

// Index a new record n. `live` is the n of the id's current put (0 if none).
function indexRecord(n: number, op: number, kh: number, ih: number, live: number, undo: Undo | null): void {
  idxSet(keyIndex, kh, idxList(keyIndex, kh).concat([n]), undo);
  const list = idxList(idIndex, ih).filter((x) => x !== live);
  if (op === OP_PUT) list.push(n);
  idxSet(idIndex, ih, list, undo);
}

// ---------------------------------------------------------------- startup

function fsyncDir(): void {
  try {
    const d = fs.openSync(DATA_DIR, 'r');
    try {
      fs.fsyncSync(d);
    } finally {
      fs.closeSync(d);
    }
  } catch {
    // some platforms cannot fsync a directory
  }
}

function openLog(): number {
  const f = fs.openSync(LOG_PATH, fs.constants.O_RDWR | fs.constants.O_CREAT, 0o644);
  fsyncDir();
  return f;
}

function ensureFd(): number {
  if (fd === null) fd = openLog();
  return fd;
}

function recover(): void {
  setOffset(1, 0);
  const existed = fs.existsSync(LOG_PATH);
  try {
    fd = existed ? fs.openSync(LOG_PATH, fs.constants.O_RDWR) : openLog();
  } catch (e) {
    if (existed) throw e;
    fd = null; // e.g. disk full: start empty, create on first write
    return;
  }
  const f = fd;
  const size = fs.fstatSync(f).size;
  const CH = 8 << 20;
  const buf = Buffer.allocUnsafe(Math.min(CH, Math.max(size, HDR)));
  let bufStart = 0;
  let bufLen = 0;
  const ensure = (pos: number, len: number): boolean => {
    if (pos + len > size) return false;
    if (pos >= bufStart && pos + len <= bufStart + bufLen) return true;
    const want = Math.min(buf.length, size - pos);
    const got = readFullSync(f, buf.subarray(0, want), pos);
    bufStart = pos;
    bufLen = got;
    return pos + len <= bufStart + bufLen;
  };
  let pos = 0;
  let n = 1;
  for (;;) {
    if (!ensure(pos, HDR)) break;
    let o = pos - bufStart;
    if (buf.readUInt32LE(o) !== MAGIC) break;
    const op = buf.readUInt32LE(o + 16);
    const il = buf.readUInt32LE(o + 20);
    const kl = buf.readUInt32LE(o + 24);
    const dl = buf.readUInt32LE(o + 28);
    if (op !== OP_PUT && op !== OP_REMOVE) break;
    if (il < 1 || il > MAX_NAME_BYTES || kl < 1 || kl > MAX_NAME_BYTES || dl > MAX_DATA_BYTES) break;
    if (op === OP_REMOVE && dl !== 0) break;
    const total = HDR + il + kl + dl;
    if (!ensure(pos, total)) break;
    o = pos - bufStart;
    if ((zlib.crc32(buf.subarray(o + 8, o + total)) >>> 0) !== buf.readUInt32LE(o + 4)) break;
    if (buf.readDoubleLE(o + 8) !== n) break;
    const r = parseRecord(buf, o);
    const kh = hashBuf(r.key);
    const ih = hashBuf(r.id);
    const live = findLiveId(r.id, ih);
    indexRecord(n, op, kh, ih, live, null);
    setOffset(n + 1, pos + total);
    pos += total;
    n++;
  }
  committedLast = n - 1;
  logEnd = pos;
  if (pos < size) {
    try {
      fs.ftruncateSync(f, pos); // drop a torn or never-acknowledged tail
    } catch (e) {
      console.error('truncate failed', e);
    }
  }
  // Whatever survived the crash may still sit only in the page cache: make it
  // durable before any reader can see it.
  try {
    fs.fsyncSync(f);
  } catch (e) {
    console.error('fsync at startup failed', e);
  }
}

// ---------------------------------------------------------------- writes

const wq: WReq[] = [];
let running = false;

function enqueue(r: WReq): void {
  wq.push(r);
  if (!running) void runLoop();
}

async function runLoop(): Promise<void> {
  running = true;
  try {
    while (wq.length > 0) {
      const batch: WReq[] = [];
      let est = 0;
      while (wq.length > 0 && batch.length < BATCH_MAX) {
        const r = wq[0];
        const sz = HDR + r.id.length + r.key.length + r.data.length;
        if (batch.length > 0 && est + sz > BATCH_BYTES) break;
        batch.push(wq.shift() as WReq);
        est += sz;
      }
      try {
        await processBatch(batch);
      } catch (e) {
        console.error('batch failed', e);
      }
    }
  } finally {
    running = false;
  }
}

function isDiskFull(e: unknown): boolean {
  const code = (e as { code?: string } | null)?.code;
  return code === 'ENOSPC' || code === 'EDQUOT' || code === 'EFBIG';
}

type Result = { r: WReq; status: number; body: object; needsCommit: boolean };

async function processBatch(batch: WReq[]): Promise<void> {
  const undo: Undo = [];
  const startNext = committedLast + 1;
  let next = startNext;
  const bufs: Buffer[] = [];
  let bytes = 0;
  const results: Result[] = [];

  for (const r of batch) {
    try {
      const kh = hashBuf(r.key);
      const prev = findKey(r.key, kh);
      if (prev) {
        const same =
          prev.op === r.op && prev.id.equals(r.id) && (r.op !== OP_PUT || prev.data.equals(r.data));
        if (same) results.push({ r, status: 200, body: { n: prev.n }, needsCommit: prev.n >= startNext });
        else results.push({ r, status: 409, body: { error: 'key already used for a different request' }, needsCommit: false });
        continue;
      }
      const ih = hashBuf(r.id);
      const live = findLiveId(r.id, ih);
      if (r.op === OP_REMOVE && live === 0) {
        results.push({ r, status: 404, body: { error: 'no such id' }, needsCommit: false });
        continue;
      }
      const n = next++;
      const rec: Rec = { n, op: r.op, id: r.id, key: r.key, data: r.op === OP_PUT ? r.data : EMPTY };
      const b = encodeRecord(rec);
      setOffset(n, logEnd + bytes);
      bytes += b.length;
      setOffset(n + 1, logEnd + bytes);
      bufs.push(b);
      pending.set(n, rec);
      indexRecord(n, r.op, kh, ih, live, undo);
      results.push({ r, status: 200, body: { n }, needsCommit: true });
    } catch (e) {
      console.error('request failed', e);
      results.push({ r, status: 500, body: { error: 'internal error' }, needsCommit: false });
    }
  }

  let ok = true;
  let full = false;
  if (bufs.length > 0) {
    try {
      const f = ensureFd();
      await writeFullAsync(f, bufs.length === 1 ? bufs[0] : Buffer.concat(bufs, bytes), logEnd);
      await fdatasyncAsync(f);
    } catch (e) {
      ok = false;
      full = isDiskFull(e);
      if (!full) console.error('write failed', e);
    }
    if (ok) {
      logEnd += bytes;
      committedLast = next - 1;
      pending.clear();
    } else {
      for (let i = undo.length - 1; i >= 0; i--) {
        const [m, h, v] = undo[i];
        if (v === undefined) m.delete(h);
        else m.set(h, v);
      }
      pending.clear();
      setOffset(startNext, logEnd);
      if (fd !== null) {
        try {
          await ftruncateAsync(fd, logEnd);
        } catch {
          // later writes go to logEnd explicitly; recovery stops at bad bytes
        }
      }
    }
  }

  for (const x of results) {
    if (x.needsCommit && !ok) {
      if (full) x.r.done(507, { error: 'disk full' });
      else x.r.done(500, { error: 'write failed' });
    } else {
      x.r.done(x.status, x.body);
    }
  }
  if (ok && bufs.length > 0) wakeWaiters();
}

function wakeWaiters(): void {
  const ws = [...waiters];
  waiters.clear();
  for (const w of ws) w();
}

// ---------------------------------------------------------------- http helpers

function send(res: ServerResponse, status: number, obj: object, close = false, extra?: Record<string, string>): void {
  if (res.headersSent || res.writableEnded || res.destroyed) return;
  const body = JSON.stringify(obj);
  const h: Record<string, string | number> = {
    'content-type': 'application/json',
    'content-length': Buffer.byteLength(body),
  };
  if (close) h['connection'] = 'close';
  if (extra) for (const k of Object.keys(extra)) h[k] = extra[k];
  res.writeHead(status, h);
  res.end(body);
}

function readBody(req: IncomingMessage): Promise<Buffer | null> {
  return new Promise((resolve, reject) => {
    const cl = req.headers['content-length'];
    if (cl !== undefined && Number(cl) > MAX_BODY) {
      req.resume();
      resolve(null);
      return;
    }
    const chunks: Buffer[] = [];
    let size = 0;
    let over = false;
    let ended = false;
    req.on('data', (c: Buffer) => {
      if (over) return;
      size += c.length;
      if (size > MAX_BODY) {
        over = true;
        chunks.length = 0;
        resolve(null);
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      ended = true;
      if (!over) resolve(Buffer.concat(chunks));
    });
    req.on('error', (e) => reject(e));
    req.on('close', () => {
      if (!ended && !over) reject(new Error('aborted'));
    });
  });
}

function cpOver(s: string, max: number): boolean {
  if (s.length <= max) return false;
  if (s.length > 2 * max) return true;
  let c = 0;
  for (let i = 0; i < s.length; i++) {
    const ch = s.charCodeAt(i);
    if (ch >= 0xd800 && ch <= 0xdbff && i + 1 < s.length) {
      const d = s.charCodeAt(i + 1);
      if (d >= 0xdc00 && d <= 0xdfff) i++;
    }
    c++;
  }
  return c > max;
}

function validName(v: unknown): v is string {
  return typeof v === 'string' && v.length > 0 && !cpOver(v, MAX_NAME_CP) && v.isWellFormed();
}

// ---------------------------------------------------------------- handlers

async function handleWrite(req: IncomingMessage, res: ServerResponse, op: number): Promise<void> {
  let body: Buffer | null;
  try {
    body = await readBody(req);
  } catch {
    res.destroy();
    return;
  }
  if (body === null) {
    send(res, 413, { error: 'body too large' }, true);
    return;
  }
  let obj: unknown;
  try {
    obj = JSON.parse(utf8.decode(body));
  } catch {
    send(res, 400, { error: 'malformed JSON' });
    return;
  }
  if (typeof obj !== 'object' || obj === null || Array.isArray(obj)) {
    send(res, 400, { error: 'body must be an object' });
    return;
  }
  const o = obj as Record<string, unknown>;
  const id = o.id;
  const key = o.key;
  if (!validName(id)) {
    send(res, 400, { error: 'bad id' });
    return;
  }
  if (!validName(key)) {
    send(res, 400, { error: 'bad key' });
    return;
  }
  let dataB = EMPTY;
  if (op === OP_PUT) {
    const data = o.data;
    if (typeof data !== 'string') {
      send(res, 400, { error: 'bad data' });
      return;
    }
    if (cpOver(data, MAX_DATA_CP)) {
      send(res, 413, { error: 'data too long' });
      return;
    }
    if (!data.isWellFormed()) {
      send(res, 400, { error: 'bad data' });
      return;
    }
    dataB = Buffer.from(data, 'utf8');
  }
  const idB = Buffer.from(id, 'utf8');
  const keyB = Buffer.from(key, 'utf8');
  const [status, out] = await new Promise<[number, object]>((resolve) => {
    enqueue({ op, id: idB, key: keyB, data: dataB, done: (s, b) => resolve([s, b]) });
  });
  send(res, status, out);
}

function changeJson(r: Rec): string {
  const id = JSON.stringify(r.id.toString('utf8'));
  if (r.op === OP_PUT) {
    return `{"n":${r.n},"id":${id},"op":"put","data":${JSON.stringify(r.data.toString('utf8'))}}`;
  }
  return `{"n":${r.n},"id":${id},"op":"remove"}`;
}

function waitDrainOrClose(res: ServerResponse): Promise<void> {
  return new Promise((resolve) => {
    const f = (): void => {
      res.off('drain', f);
      res.off('close', f);
      resolve();
    };
    res.on('drain', f);
    res.on('close', f);
  });
}

const DIGITS = /^[0-9]+$/;

async function handleSince(req: IncomingMessage, res: ServerResponse, query: string): Promise<void> {
  req.resume();
  let closed = false;
  res.on('close', () => {
    closed = true;
  });
  const q = new URLSearchParams(query);
  const nS = q.get('n');
  if (nS === null || !DIGITS.test(nS)) {
    send(res, 400, { error: 'bad n' });
    return;
  }
  let limit = 100;
  const lS = q.get('limit');
  if (lS !== null) {
    if (!DIGITS.test(lS) || lS.length > 5) {
      send(res, 400, { error: 'bad limit' });
      return;
    }
    limit = Number(lS);
    if (limit < 1 || limit > 1000) {
      send(res, 400, { error: 'bad limit' });
      return;
    }
  }
  let wait = 0;
  const wS = q.get('wait_ms');
  if (wS !== null) {
    if (!DIGITS.test(wS) || wS.length > 6) {
      send(res, 400, { error: 'bad wait_ms' });
      return;
    }
    wait = Number(wS);
    if (wait > 30000) {
      send(res, 400, { error: 'bad wait_ms' });
      return;
    }
  }
  const n = Number(nS);
  if (n > committedLast) {
    send(res, 410, { error: 'n is above the last change', last: committedLast });
    return;
  }
  if (n === committedLast && wait > 0) {
    await new Promise<void>((resolve) => {
      let done = false;
      const finish = (): void => {
        if (done) return;
        done = true;
        clearTimeout(t);
        waiters.delete(finish);
        res.off('close', finish);
        resolve();
      };
      const t = setTimeout(finish, wait);
      waiters.add(finish);
      res.on('close', finish);
    });
    if (closed) return;
  }

  const last = committedLast;
  const end = Math.min(n + limit, last);
  if (end <= n) {
    send(res, 200, { changes: [], last });
    return;
  }
  res.writeHead(200, { 'content-type': 'application/json' });
  try {
    let first = true;
    let i = n + 1;
    let head = '{"changes":[';
    while (i <= end) {
      const start = offsets[i];
      let j = i + 1;
      while (j <= end && offsets[j + 1] - start <= READ_CHUNK) j++;
      const stop = offsets[j];
      const buf = Buffer.allocUnsafe(stop - start);
      await readFullAsync(fd as number, buf, start);
      if (closed) return;
      let s = head;
      head = '';
      for (let k = i; k < j; k++) {
        const r = parseRecord(buf, offsets[k] - start);
        s += (first ? '' : ',') + changeJson(r);
        first = false;
      }
      i = j;
      if (!res.write(s)) await waitDrainOrClose(res);
      if (closed) return;
    }
    res.end(`],"last":${last}}`);
  } catch (e) {
    console.error('read failed', e);
    res.destroy();
  }
}

function handler(req: IncomingMessage, res: ServerResponse): void {
  const url = req.url ?? '/';
  const qi = url.indexOf('?');
  const p = qi >= 0 ? url.slice(0, qi) : url;
  const query = qi >= 0 ? url.slice(qi + 1) : '';
  const fail = (e: unknown): void => {
    console.error('handler error', e);
    if (!res.headersSent) send(res, 500, { error: 'internal error' });
    else res.destroy();
  };
  if (p === '/put' || p === '/remove') {
    if (req.method !== 'POST') {
      req.resume();
      send(res, 405, { error: 'method not allowed' }, false, { allow: 'POST' });
      return;
    }
    handleWrite(req, res, p === '/put' ? OP_PUT : OP_REMOVE).catch(fail);
  } else if (p === '/since') {
    if (req.method !== 'GET') {
      req.resume();
      send(res, 405, { error: 'method not allowed' }, false, { allow: 'GET' });
      return;
    }
    handleSince(req, res, query).catch(fail);
  } else {
    req.resume();
    send(res, 404, { error: 'not found' });
  }
}

// ---------------------------------------------------------------- main

recover(); // throws (and exits) if the log cannot be opened

process.on('uncaughtException', (e) => console.error('uncaught', e));
process.on('unhandledRejection', (e) => console.error('unhandled', e));

const server = http.createServer(handler);
server.keepAliveTimeout = 5000;
server.headersTimeout = 30000;
server.requestTimeout = 120000;
server.timeout = 0;
server.on('clientError', (_e, socket) => {
  try {
    if (socket.writable) socket.end('HTTP/1.1 400 Bad Request\r\nconnection: close\r\ncontent-length: 0\r\n\r\n');
    else socket.destroy();
  } catch {
    socket.destroy();
  }
});
server.on('error', (e) => {
  console.error('server error', e);
  process.exit(1);
});
server.listen(PORT, '127.0.0.1');
