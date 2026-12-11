import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import type { IncomingMessage, ServerResponse } from 'node:http';

const MAX_STR = 200; // max length for id and key
const MAX_DATA = 32768; // max length for data
const MAX_BODY = 256 * 1024; // max request body we will even read
const LOG_NAME = 'feed.log';
const FREE_MARGIN = 256 * 1024; // refuse writes unless this much space is left beyond the batch

type Op = 'put' | 'remove';

interface PendingOp {
  op: Op;
  id: string;
  data: string | undefined;
  k: string; // sha256 of the key
  r: string; // sha256 of the whole request
  res: ServerResponse;
}

interface Waiter {
  n: number;
  limit: number;
  res: ServerResponse;
  timer: ReturnType<typeof setTimeout>;
}

interface Store {
  dir: string;
  fd: number;
  offsets: number[]; // offsets[i] = byte offset of change i+1
  lens: number[]; // lens[i] = byte length of record i+1 (incl newline)
  keys: Map<string, { r: string; n: number }>; // key hash -> request hash + n
  present: Set<string>; // ids that exist right now
  last: number; // highest durable n
  cleanLen: number; // byte length of durable log (end of last whole record)
  pending: PendingOp[];
  drainScheduled: boolean;
  waiters: Waiter[];
}

export interface Started {
  port: number;
  close: () => Promise<void>;
}

function sha256hex(s: string): string {
  return crypto.createHash('sha256').update(s, 'utf8').digest('hex');
}

function respond(res: ServerResponse, code: number, body: unknown): void {
  try {
    res.writeHead(code, { 'content-type': 'application/json' });
    res.end(JSON.stringify(body));
  } catch {
    /* socket already gone */
  }
}

// ---------- record bytes ----------
//
// A record is one JSON line with a fixed field order:
//   {"n":N,"op":"put","id":<json-string>,"k":"<64hex>","r":"<64hex>","data":<json-string>}
//   {"n":N,"op":"remove","id":<json-string>,"k":"<64hex>","r":"<64hex>"}
// so every response can be assembled from raw byte slices without ever parsing
// or copying the (up to 32 KiB) data field. Anchors searched from the record
// start cannot match inside earlier field values: n is digits, op is a fixed
// word, and id is JSON-escaped (a raw `"` can never appear inside it).

const A_N = Buffer.from('{"n":');
const A_OP = Buffer.from(',"op":"');
const A_ID = Buffer.from(',"id":');
const A_K = Buffer.from(',"k":"');
const A_R = Buffer.from(',"r":"');
const A_DATA = Buffer.from(',"data":');

interface ParsedRec {
  n: number;
  op: Op;
  nS: number;
  nE: number; // raw n digits
  idS: number;
  idE: number; // raw JSON string incl. quotes
  k: string;
  r: string;
  dS: number;
  dE: number; // raw data JSON string (only when op === 'put')
}

function findBytes(buf: Buffer, needle: Buffer, from: number, end: number): number {
  const i = buf.indexOf(needle, from);
  return i >= from && i + needle.length <= end ? i : -1;
}

// Parse record bytes buf[s..e) (e excludes the trailing newline). Null if not
// a record of our exact shape.
function parseRecBytes(buf: Buffer, s: number, e: number): ParsedRec | null {
  if (e - s < 32) return null;
  if (buf.compare(A_N, 0, 5, s, s + 5) !== 0) return null;
  if (buf[e - 1] !== 0x7d) return null; // '}'
  const iOp = findBytes(buf, A_OP, s + 5, e);
  if (iOp < 0) return null;
  const nS = s + 5;
  const nE = iOp;
  let p = iOp + A_OP.length;
  if (e - p < 13) return null;
  let op: Op;
  const probe = buf.toString('latin1', p, p + 7);
  if (probe.startsWith('put"')) {
    op = 'put';
    p += 4;
  } else if (probe.startsWith('remove"')) {
    op = 'remove';
    p += 7;
  } else {
    return null;
  }
  if (buf.compare(A_ID, 0, 6, p, p + 6) !== 0) return null;
  const iK = findBytes(buf, A_K, p + 6, e);
  if (iK < 0) return null;
  const idS = p + 6;
  const idE = iK;
  if (idE - idS < 2 || buf[idS] !== 0x22 || buf[idE - 1] !== 0x22) return null; // quoted
  const kS = iK + A_K.length;
  if (kS + 64 + 1 + A_R.length + 64 + 1 > e) return null;
  if (buf[kS + 64] !== 0x22) return null; // k is exactly 64 chars
  const k = buf.toString('latin1', kS, kS + 64);
  const iR = kS + 64 + 1;
  if (buf.compare(A_R, 0, 6, iR, iR + 6) !== 0) return null;
  const rS = iR + 6;
  if (buf[rS + 64] !== 0x22) return null;
  const r = buf.toString('latin1', rS, rS + 64);
  const after = rS + 65;
  let dS = 0;
  let dE = 0;
  if (op === 'put') {
    if (e - after < 8 + 3) return null; // ,"data":""} at minimum
    if (buf.compare(A_DATA, 0, 8, after, after + 8) !== 0) return null;
    dS = after + 8;
    dE = e - 1; // before the final '}'
    if (dE - dS < 2 || buf[dS] !== 0x22 || buf[dE - 1] !== 0x22) return null;
  } else if (after !== e - 1) {
    return null;
  }
  const nStr = buf.toString('latin1', nS, nE);
  if (!/^\d+$/.test(nStr)) return null;
  const n = Number(nStr);
  return { n, op, nS, nE, idS, idE, k, r, dS, dE };
}

// ---------- log ----------

function truncateTo(st: Store, len: number): void {
  try {
    fs.ftruncateSync(st.fd, len);
  } catch {
    /* best effort */
  }
}

// Ingest one whole record line (without newline). Returns false on corruption.
// Only header bytes are touched; the data field is never parsed or copied.
function ingest(st: Store, line: Buffer, offset: number): boolean {
  if (line.length === 0) return false;
  const rec = parseRecBytes(line, 0, line.length);
  if (rec === null) return false;
  const want = st.last + 1;
  if (rec.n !== want) return false;
  let id: unknown;
  try {
    id = JSON.parse(line.toString('utf8', rec.idS, rec.idE));
  } catch {
    return false;
  }
  if (typeof id !== 'string') return false;
  st.offsets.push(offset);
  st.lens.push(line.length + 1);
  st.keys.set(rec.k, { r: rec.r, n: want });
  if (rec.op === 'put') st.present.add(id);
  else st.present.delete(id);
  st.last = want;
  st.cleanLen = offset + line.length + 1;
  return true;
}

// Stream the log from disk, rebuilding all in-memory state. A torn or invalid
// tail is truncated away so numbering stays gapless.
function replay(st: Store): void {
  const CHUNK = 1 << 20;
  const buf = Buffer.allocUnsafe(CHUNK);
  let carry = Buffer.alloc(0);
  let lineStart = 0; // file offset where the current line begins
  let readPos = 0;
  for (;;) {
    let rd = 0;
    try {
      rd = fs.readSync(st.fd, buf, 0, CHUNK, readPos);
    } catch {
      break;
    }
    if (rd <= 0) break;
    readPos += rd;
    const data =
      carry.length > 0 ? Buffer.concat([carry, buf.subarray(0, rd)]) : buf.subarray(0, rd);
    let i = 0;
    for (;;) {
      const nl = data.indexOf(0x0a, i);
      if (nl < 0) break;
      const thisStart = lineStart;
      const ok = ingest(st, data.subarray(i, nl), thisStart);
      lineStart += nl - i + 1;
      i = nl + 1;
      if (!ok) {
        truncateTo(st, thisStart);
        return;
      }
    }
    carry = i < data.length ? Buffer.from(data.subarray(i)) : Buffer.alloc(0);
  }
  if (carry.length > 0) truncateTo(st, lineStart); // unterminated tail
}

function openStore(dataDir: string): Store {
  fs.mkdirSync(dataDir, { recursive: true });
  const fd = fs.openSync(path.join(dataDir, LOG_NAME), fs.constants.O_RDWR | fs.constants.O_CREAT, 0o644);
  const st: Store = {
    dir: dataDir,
    fd,
    offsets: [],
    lens: [],
    keys: new Map(),
    present: new Set(),
    last: 0,
    cleanLen: 0,
    pending: [],
    drainScheduled: false,
    waiters: [],
  };
  replay(st);
  return st;
}

function readLineBuf(st: Store, n: number): Buffer | null {
  const off = st.offsets[n - 1];
  const len = st.lens[n - 1];
  const b = Buffer.allocUnsafe(len);
  let got = 0;
  while (got < len) {
    const r = fs.readSync(st.fd, b, got, len - got, off + got);
    if (r <= 0) return null;
    got += r;
  }
  return b;
}

// ---------- write path (group commit) ----------

function scheduleDrain(st: Store): void {
  if (!st.drainScheduled) {
    st.drainScheduled = true;
    setImmediate(() => drain(st));
  }
}

interface Deferred {
  res: ServerResponse;
  code: number;
  body: unknown;
}

interface Candidate {
  item: PendingOp;
  n: number;
  line: Buffer;
  offset: number;
}

// Is there room to append `need` more bytes? A full disk is answered with 507
// before we ever touch the log, so neither write nor fsync can stall or fail
// once the volume is full. If statfs cannot tell us, fall through and rely on
// the ENOSPC handling in the write itself.
function hasRoom(st: Store, need: number): boolean {
  try {
    const sf = fs.statfsSync(st.dir);
    const bsize = Number(sf.bsize);
    const bavail = Number(sf.bavail);
    if (!Number.isFinite(bsize) || bsize <= 0 || !Number.isFinite(bavail)) return true;
    const free = bavail * bsize;
    if (!Number.isFinite(free)) return true;
    return free > need + FREE_MARGIN;
  } catch {
    return true;
  }
}

function isFullErr(err: unknown): boolean {
  const code = (err as NodeJS.ErrnoException | null)?.code;
  return code === 'ENOSPC' || code === 'EDQUOT' || code === 'EROFS';
}

function drain(st: Store): void {
  st.drainScheduled = false;
  const batch = st.pending;
  st.pending = [];
  if (batch.length === 0) return;
  try {
    commitBatch(st, batch);
  } catch {
    // Whatever went wrong, every queued request still gets an answer and the
    // server stays alive; the log is rolled back so numbers stay gapless.
    truncateTo(st, st.cleanLen);
    for (const item of batch) respond(item.res, 500, { error: 'internal error' });
  }
}

function commitBatch(st: Store, batch: PendingOp[]): void {
  const startClean = st.cleanLen;
  const deferred: Deferred[] = [];
  const batchKeys = new Map<string, { r: string; n: number }>();
  const idView = new Map<string, boolean>(); // effective presence within this batch
  const cand: Candidate[] = [];
  let total = 0;
  for (const item of batch) {
    const known = batchKeys.get(item.k) ?? st.keys.get(item.k);
    if (known !== undefined) {
      if (known.r === item.r) deferred.push({ res: item.res, code: 200, body: { n: known.n } });
      else deferred.push({ res: item.res, code: 409, body: { error: 'key conflict' } });
      continue;
    }
    if (item.op === 'remove') {
      const exists = idView.has(item.id) ? idView.get(item.id) === true : st.present.has(item.id);
      if (!exists) {
        deferred.push({ res: item.res, code: 404, body: { error: 'no such id' } });
        continue;
      }
      idView.set(item.id, false);
    } else {
      idView.set(item.id, true);
    }
    const n = st.last + cand.length + 1;
    const rec: Record<string, unknown> = { n, op: item.op, id: item.id, k: item.k, r: item.r };
    if (item.op === 'put') rec.data = item.data;
    const line = Buffer.from(JSON.stringify(rec) + '\n', 'utf8');
    batchKeys.set(item.k, { r: item.r, n });
    cand.push({ item, n, line, offset: 0 });
    total += line.length;
  }
  if (cand.length > 0) {
    if (!hasRoom(st, total)) {
      for (const c of cand) deferred.push({ res: c.item.res, code: 507, body: { error: 'storage full' } });
    } else {
      try {
        let pos = startClean;
        for (const c of cand) {
          c.offset = pos;
          let off = 0;
          while (off < c.line.length) {
            const w = fs.writeSync(st.fd, c.line, off, c.line.length - off, pos + off);
            if (w <= 0) throw new Error('short write');
            off += w;
          }
          pos += c.line.length;
        }
        fs.fsyncSync(st.fd);
        // Durable and acknowledged together: publish, then answer.
        for (const c of cand) {
          st.offsets.push(c.offset);
          st.lens.push(c.line.length);
          st.keys.set(c.item.k, { r: c.item.r, n: c.n });
          if (c.item.op === 'put') st.present.add(c.item.id);
          else st.present.delete(c.item.id);
          st.last = c.n;
          st.cleanLen = c.offset + c.line.length;
          respond(c.item.res, 200, { n: c.n });
        }
        if (cand.length > 0) notifyWaiters(st);
      } catch (err) {
        // Nothing of this batch is durable or visible: roll the file back to
        // the last committed record and fail every candidate (readers and
        // later writes keep working; space returning needs no restart).
        truncateTo(st, startClean);
        const full = isFullErr(err);
        const body = full ? { error: 'storage full' } : { error: 'internal error' };
        for (const c of cand) deferred.push({ res: c.item.res, code: full ? 507 : 500, body });
      }
    }
  }
  for (const d of deferred) respond(d.res, d.code, d.body);
}

// ---------- read path ----------

// Answer /since by streaming raw record slices straight to the socket: the
// data field is copied zero times through the JS heap, so memory stays small
// no matter how large the feed or the page.
function waitDrain(res: ServerResponse): Promise<void> {
  if (res.writableEnded || res.destroyed) return Promise.resolve();
  return new Promise<void>((resolve) => {
    const done = () => {
      res.removeListener('drain', done);
      res.removeListener('close', done);
      resolve();
    };
    res.on('drain', done);
    res.on('close', done);
  });
}

async function respondSince(st: Store, res: ServerResponse, n: number, limit: number): Promise<void> {
  try {
    const last = st.last;
    const end = Math.min(last, n + limit);
    res.writeHead(200, { 'content-type': 'application/json' });
    res.write('{"changes":[');
    for (let i = n + 1; i <= end; i++) {
      if (res.destroyed || res.writableEnded) return;
      const b = readLineBuf(st, i);
      const p = b === null ? null : parseRecBytes(b, 0, b.length - 1);
      if (b === null || p === null) {
        res.destroy(); // should never happen: records [1, last] are whole
        return;
      }
      if (i > n + 1) res.write(',');
      res.write('{"n":');
      res.write(b.subarray(p.nS, p.nE));
      res.write(',"id":');
      res.write(b.subarray(p.idS, p.idE));
      res.write(',"op":"');
      res.write(p.op);
      res.write('"');
      if (p.op === 'put') {
        res.write(',"data":');
        res.write(b.subarray(p.dS, p.dE));
      }
      if (!res.write('}')) await waitDrain(res);
    }
    res.write('],"last":' + last + '}');
    res.end();
  } catch {
    try {
      res.destroy();
    } catch {
      /* ignore */
    }
  }
}

function notifyWaiters(st: Store): void {
  if (st.waiters.length === 0) return;
  const keep: Waiter[] = [];
  for (const w of st.waiters) {
    if (w.n < st.last) {
      clearTimeout(w.timer);
      void respondSince(st, w.res, w.n, w.limit);
    } else {
      keep.push(w);
    }
  }
  st.waiters = keep;
}

function removeWaiter(st: Store, w: Waiter): void {
  const i = st.waiters.indexOf(w);
  if (i >= 0) st.waiters.splice(i, 1);
}

const UINT = /^\d+$/;

function handleSince(st: Store, res: ServerResponse, u: URL): void {
  const nS = u.searchParams.get('n');
  if (nS === null || !UINT.test(nS)) return respond(res, 400, { error: 'n is required and must be a non-negative integer' });
  const n = Number(nS);
  let limit = 100;
  const limS = u.searchParams.get('limit');
  if (limS !== null) {
    if (!UINT.test(limS)) return respond(res, 400, { error: 'bad limit' });
    limit = Number(limS);
    if (limit < 1 || limit > 1000) return respond(res, 400, { error: 'limit out of range' });
  }
  let waitMs = 0;
  const wS = u.searchParams.get('wait_ms');
  if (wS !== null) {
    if (!UINT.test(wS)) return respond(res, 400, { error: 'bad wait_ms' });
    waitMs = Number(wS);
    if (waitMs > 30000) return respond(res, 400, { error: 'wait_ms out of range' });
  }
  if (n > st.last) return respond(res, 410, { error: 'n above the end of the feed' });
  if (n < st.last || waitMs === 0) return void respondSince(st, res, n, limit);
  const w: Waiter = {
    n,
    limit,
    res,
    timer: setTimeout(() => {
      removeWaiter(st, w);
      void respondSince(st, res, n, limit);
    }, waitMs),
  };
  res.on('close', () => {
    clearTimeout(w.timer);
    removeWaiter(st, w);
  });
  st.waiters.push(w);
}

function readBody(req: IncomingMessage): Promise<Buffer | 'big' | 'err'> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    let size = 0;
    let done = false;
    req.on('data', (c: Buffer) => {
      if (done) return;
      size += c.length;
      if (size > MAX_BODY) {
        done = true;
        resolve('big');
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      if (!done) {
        done = true;
        resolve(Buffer.concat(chunks));
      }
    });
    req.on('error', () => {
      if (!done) {
        done = true;
        resolve('err');
      }
    });
  });
}

async function handle(st: Store, req: IncomingMessage, res: ServerResponse): Promise<void> {
  try {
    let u: URL;
    try {
      u = new URL(req.url ?? '/', 'http://127.0.0.1');
    } catch {
      return respond(res, 400, { error: 'bad url' });
    }
    const p = u.pathname;
    const method = req.method ?? 'GET';
    if (p !== '/put' && p !== '/remove' && p !== '/since') {
      return respond(res, 404, { error: 'not found' });
    }
    if (method !== (p === '/since' ? 'GET' : 'POST')) {
      return respond(res, 405, { error: 'method not allowed' });
    }
    if (p === '/since') return handleSince(st, res, u);

    const body = await readBody(req);
    if (body === 'big') return respond(res, 413, { error: 'request body too large' });
    if (body === 'err') return respond(res, 400, { error: 'unreadable body' });
    let j: any;
    try {
      j = JSON.parse(body.toString('utf8'));
    } catch {
      return respond(res, 400, { error: 'invalid json' });
    }
    if (j === null || typeof j !== 'object' || Array.isArray(j)) {
      return respond(res, 400, { error: 'body must be an object' });
    }
    const id = j.id;
    const key = j.key;
    if (typeof id !== 'string' || id.length < 1 || id.length > MAX_STR) {
      return respond(res, 400, { error: 'bad id' });
    }
    if (typeof key !== 'string' || key.length < 1 || key.length > MAX_STR) {
      return respond(res, 400, { error: 'bad key' });
    }
    let data: string | undefined;
    if (p === '/put') {
      if (typeof j.data !== 'string') return respond(res, 400, { error: 'bad data' });
      if (j.data.length > MAX_DATA) return respond(res, 413, { error: 'data too long' });
      data = j.data;
    }
    const k = sha256hex('key\n' + key);
    const r = sha256hex(JSON.stringify([p, id, key, data ?? null]));
    st.pending.push({ op: p === '/put' ? 'put' : 'remove', id, data, k, r, res });
    scheduleDrain(st);
  } catch {
    respond(res, 500, { error: 'internal error' });
  }
}

// ---------- server ----------

export function start(opts: { dataDir: string; port?: number; host?: string }): Promise<Started> {
  const st = openStore(opts.dataDir);
  const host = opts.host ?? '127.0.0.1';
  const server = http.createServer((req, res) => {
    void handle(st, req, res);
  });
  server.on('error', () => {
    /* a stray server-level error must never take the process down */
  });
  return new Promise<Started>((resolve, reject) => {
    server.once('error', (err) => {
      try {
        fs.closeSync(st.fd);
      } catch {
        /* ignore */
      }
      reject(err);
    });
    server.listen(opts.port ?? 0, host, () => {
      const a = server.address();
      const port = typeof a === 'object' && a !== null ? a.port : opts.port ?? 0;
      resolve({
        port,
        close: async () => {
          for (const w of st.waiters) clearTimeout(w.timer);
          st.waiters = [];
          server.closeAllConnections?.();
          await new Promise<void>((r) => server.close(() => r()));
          try {
            fs.closeSync(st.fd);
          } catch {
            /* ignore */
          }
        },
      });
    });
  });
}

const argv1 = process.argv[1];
const isMain =
  argv1 !== undefined && path.resolve(argv1) === fileURLToPath(import.meta.url);
if (isMain) {
  // A stray async failure must never take the server down: a dead server
  // answers nothing, which is worse for readers and writers than one bad
  // request. The store only ever appends complete records, so surviving a
  // failed request cannot corrupt the feed.
  process.on('uncaughtException', (err) => {
    console.error('uncaught exception:', err);
  });
  process.on('unhandledRejection', (err) => {
    console.error('unhandled rejection:', err);
  });
  const port = Number(process.env.PORT) > 0 ? Number(process.env.PORT) : 3000;
  const dataDir = process.env.DATA_DIR !== undefined && process.env.DATA_DIR.length > 0 ? process.env.DATA_DIR : '.';
  start({ dataDir, port }).then(
    (s) => {
      console.log(`feed-ts listening on 127.0.0.1:${s.port}, data dir ${dataDir}`);
    },
    (err) => {
      console.error('failed to start:', err);
      process.exit(1);
    }
  );
}
