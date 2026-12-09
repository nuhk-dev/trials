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

// ---------- log ----------

function truncateTo(st: Store, len: number): void {
  try {
    fs.ftruncateSync(st.fd, len);
  } catch {
    /* best effort */
  }
}

// Ingest one whole record line (without newline). Returns false on corruption.
function ingest(st: Store, line: Buffer, offset: number): boolean {
  if (line.length === 0) return false;
  let rec: any;
  try {
    rec = JSON.parse(line.toString('utf8'));
  } catch {
    return false;
  }
  const n = st.last + 1;
  if (!rec || typeof rec !== 'object') return false;
  if (rec.n !== n) return false;
  if (rec.op !== 'put' && rec.op !== 'remove') return false;
  if (typeof rec.id !== 'string') return false;
  if (typeof rec.k !== 'string' || typeof rec.r !== 'string') return false;
  if (rec.op === 'put' && typeof rec.data !== 'string') return false;
  st.offsets.push(offset);
  st.lens.push(line.length + 1);
  st.keys.set(rec.k, { r: rec.r, n });
  if (rec.op === 'put') st.present.add(rec.id);
  else st.present.delete(rec.id);
  st.last = n;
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

function readChange(st: Store, n: number): { n: number; id: string; op: Op; data?: string } {
  const off = st.offsets[n - 1];
  const len = st.lens[n - 1];
  const b = Buffer.allocUnsafe(len);
  let got = 0;
  while (got < len) {
    const r = fs.readSync(st.fd, b, got, len - got, off + got);
    if (r <= 0) break;
    got += r;
  }
  const rec = JSON.parse(b.subarray(0, len - 1).toString('utf8'));
  const out: { n: number; id: string; op: Op; data?: string } = { n: rec.n, id: rec.id, op: rec.op };
  if (rec.op === 'put') out.data = rec.data;
  return out;
}

// ---------- write path (group commit) ----------

function scheduleDrain(st: Store): void {
  if (!st.drainScheduled) {
    st.drainScheduled = true;
    setImmediate(() => drain(st));
  }
}

interface Staged {
  item: PendingOp;
  n: number;
  offset: number;
  len: number;
}

interface Deferred {
  res: ServerResponse;
  code: number;
  body: unknown;
}

function drain(st: Store): void {
  st.drainScheduled = false;
  const batch = st.pending;
  st.pending = [];
  if (batch.length === 0) return;
  const startClean = st.cleanLen;
  const staged: Staged[] = [];
  const deferred: Deferred[] = [];
  const batchKeys = new Map<string, { r: string; n: number }>();
  const idView = new Map<string, boolean>(); // effective presence within this batch
  let committed = false;
  try {
    let pos = startClean;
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
      const n = st.last + staged.length + 1;
      const rec: Record<string, unknown> = { n, op: item.op, id: item.id, k: item.k, r: item.r };
      if (item.op === 'put') rec.data = item.data;
      const line = Buffer.from(JSON.stringify(rec) + '\n', 'utf8');
      let off = 0;
      while (off < line.length) {
        const w = fs.writeSync(st.fd, line, off, line.length - off, pos + off);
        if (w <= 0) throw new Error('short write');
        off += w;
      }
      staged.push({ item, n, offset: pos, len: line.length });
      batchKeys.set(item.k, { r: item.r, n });
      pos += line.length;
    }
    if (staged.length > 0) fs.fsyncSync(st.fd);
    committed = true;
    for (const s of staged) {
      st.offsets.push(s.offset);
      st.lens.push(s.len);
      st.keys.set(s.item.k, { r: s.item.r, n: s.n });
      if (s.item.op === 'put') st.present.add(s.item.id);
      else st.present.delete(s.item.id);
      st.last = s.n;
      st.cleanLen = s.offset + s.len;
    }
  } catch (err) {
    // Nothing of this batch is durable or visible: roll the file back to the
    // last committed record and fail everything (readers keep working).
    if (!committed) truncateTo(st, startClean);
    const any = err as NodeJS.ErrnoException;
    const full = any && (any.code === 'ENOSPC' || any.code === 'EDQUOT');
    for (const s of staged) {
      deferred.push({
        res: s.item.res,
        code: full ? 507 : 500,
        body: { error: full ? 'storage full' : 'internal error' },
      });
    }
    staged.length = 0;
  }
  for (const d of deferred) respond(d.res, d.code, d.body);
  for (const s of staged) respond(s.item.res, 200, { n: s.n });
  if (staged.length > 0) notifyWaiters(st);
}

// ---------- read path ----------

function respondSince(st: Store, res: ServerResponse, n: number, limit: number): void {
  const changes: unknown[] = [];
  const end = Math.min(st.last, n + limit);
  for (let i = n + 1; i <= end; i++) changes.push(readChange(st, i));
  respond(res, 200, { changes, last: st.last });
}

function notifyWaiters(st: Store): void {
  if (st.waiters.length === 0) return;
  const keep: Waiter[] = [];
  for (const w of st.waiters) {
    if (w.n < st.last) {
      clearTimeout(w.timer);
      respondSince(st, w.res, w.n, w.limit);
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
  if (n < st.last) return respondSince(st, res, n, limit);
  if (waitMs === 0) return respondSince(st, res, n, limit);
  const w: Waiter = {
    n,
    limit,
    res,
    timer: setTimeout(() => {
      removeWaiter(st, w);
      respondSince(st, res, n, limit);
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
