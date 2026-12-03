// Lease service: decides who holds each camera.
// Run: node app.ts   (env PORT, DATA_DIR)

import http from 'node:http';
import type { IncomingMessage, ServerResponse } from 'node:http';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import type { FileHandle } from 'node:fs/promises';
import path from 'node:path';

type Lease = { h: string; k: number; e: number };
type Cam = { m: number; lease: Lease | null };
type Result = { status: number; body: unknown };

const PORT = Number(process.env.PORT ?? '8080');
const DATA_DIR = path.resolve(process.env.DATA_DIR ?? './data');
const LOG = path.join(DATA_DIR, 'lease.log');
const TMP = path.join(DATA_DIR, 'lease.log.tmp');
const MAX_BODY = 64 * 1024;
const MAX_TTL = 86400000;
const COMPACT_BYTES = 8 * 1024 * 1024;

// ---------------------------------------------------------------- state

const cams = new Map<string, Cam>();

function getOrCreate(c: string): Cam {
  let x = cams.get(c);
  if (!x) {
    x = { m: 0, lease: null };
    cams.set(c, x);
  }
  return x;
}

// Every state change goes through apply(), both live and during replay.
// Records:
//   s: snapshot   {t,c,m,h?,k?,e?}
//   a: acquire    {t,c,h,k,e}
//   r: renew      {t,c,k,e}
//   x: release    {t,c,k}
function apply(r: any): void {
  if (!r || typeof r !== 'object' || typeof r.c !== 'string') return;
  const c = getOrCreate(r.c);
  switch (r.t) {
    case 's':
      if (typeof r.m === 'number' && r.m > c.m) c.m = r.m;
      if (typeof r.h === 'string' && typeof r.k === 'number' && typeof r.e === 'number') {
        c.lease = { h: r.h, k: r.k, e: r.e };
        if (r.k > c.m) c.m = r.k;
      }
      break;
    case 'a':
      if (typeof r.h === 'string' && typeof r.k === 'number' && typeof r.e === 'number') {
        c.lease = { h: r.h, k: r.k, e: r.e };
        if (r.k > c.m) c.m = r.k;
      }
      break;
    case 'r':
      if (c.lease && c.lease.k === r.k && typeof r.e === 'number') c.lease.e = r.e;
      break;
    case 'x':
      if (c.lease && c.lease.k === r.k) c.lease = null;
      break;
    default:
      break;
  }
}

function snapshotText(now: number): string {
  const parts: string[] = [];
  for (const [c, x] of cams) {
    const rec: any = { t: 's', c, m: x.m };
    if (x.lease && now < x.lease.e) {
      rec.h = x.lease.h;
      rec.k = x.lease.k;
      rec.e = x.lease.e;
    }
    parts.push(JSON.stringify(rec) + '\n');
  }
  return parts.join('');
}

// ---------------------------------------------------------------- startup (synchronous)

function writeAllSync(fd: number, buf: Buffer): void {
  let off = 0;
  while (off < buf.length) off += fs.writeSync(fd, buf, off, buf.length - off);
}

function fsyncDirSync(): void {
  try {
    const fd = fs.openSync(DATA_DIR, 'r');
    try {
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    // some platforms cannot fsync a directory
  }
}

fs.mkdirSync(DATA_DIR, { recursive: true });

let existing = '';
try {
  existing = fs.readFileSync(LOG, 'utf8');
} catch (e: any) {
  if (e && e.code !== 'ENOENT') throw e;
}
for (const line of existing.split('\n')) {
  if (!line) continue;
  let r: any;
  try {
    r = JSON.parse(line);
  } catch {
    continue; // torn tail after a crash
  }
  apply(r);
}
existing = '';

// Rewrite the log as a compact snapshot (also drops any torn tail).
let logBytes: number;
{
  const buf = Buffer.from(snapshotText(Date.now()), 'utf8');
  const fd = fs.openSync(TMP, 'w');
  try {
    writeAllSync(fd, buf);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(TMP, LOG);
  fsyncDirSync();
  logBytes = buf.length;
}

let fh: FileHandle = await fsp.open(LOG, 'a');

// ---------------------------------------------------------------- write-ahead log with group commit

let pending: string[] = [];
let nextWaiters: Array<() => void> = [];
let inflightWaiters: Array<() => void> = [];
let flushing = false;

function append(rec: unknown): void {
  pending.push(JSON.stringify(rec) + '\n');
}

// Resolves once every change made so far (including other requests') is on disk.
function durable(): Promise<void> {
  if (pending.length === 0) {
    if (!flushing) return Promise.resolve();
    return new Promise<void>((r) => inflightWaiters.push(r));
  }
  const p = new Promise<void>((r) => nextWaiters.push(r));
  if (!flushing) void flushLoop();
  return p;
}

async function writeAll(h: FileHandle, buf: Buffer): Promise<void> {
  let off = 0;
  while (off < buf.length) {
    const { bytesWritten } = await h.write(buf, off, buf.length - off, null);
    off += bytesWritten;
  }
}

async function fsyncDir(): Promise<void> {
  try {
    const d = await fsp.open(DATA_DIR, 'r');
    try {
      await d.sync();
    } finally {
      await d.close();
    }
  } catch {
    // some platforms cannot fsync a directory
  }
}

async function compact(): Promise<void> {
  // Snapshot is taken synchronously, so it includes every change so far.
  const buf = Buffer.from(snapshotText(Date.now()), 'utf8');
  const t = await fsp.open(TMP, 'w');
  try {
    await writeAll(t, buf);
    await t.sync();
  } finally {
    await t.close();
  }
  await fsp.rename(TMP, LOG);
  await fsyncDir();
  const old = fh;
  fh = await fsp.open(LOG, 'a');
  try {
    await old.close();
  } catch {
    // ignore
  }
  logBytes = buf.length;
}

async function flushLoop(): Promise<void> {
  flushing = true;
  try {
    while (pending.length > 0) {
      inflightWaiters = nextWaiters;
      nextWaiters = [];
      if (logBytes >= COMPACT_BYTES) {
        pending = []; // covered by the snapshot
        await compact();
      } else {
        const buf = Buffer.from(pending.join(''), 'utf8');
        pending = [];
        await writeAll(fh, buf);
        await fh.sync();
        logBytes += buf.length;
      }
      const ws = inflightWaiters;
      inflightWaiters = [];
      for (const w of ws) w();
    }
  } catch (err) {
    // Memory is now ahead of disk; the only safe move is to stop and replay on restart.
    console.error('fatal: storage failure', err);
    process.exit(1);
  }
  flushing = false;
}

// ---------------------------------------------------------------- validation

function isName(v: unknown): v is string {
  if (typeof v !== 'string' || v.length === 0 || v.length > 400) return false;
  if (v.length <= 200) return true;
  let n = 0;
  for (const _ of v) {
    n++;
    if (n > 200) return false;
  }
  return true;
}

function isTtl(v: unknown): v is number {
  return typeof v === 'number' && Number.isSafeInteger(v) && v >= 1 && v <= MAX_TTL;
}

function isToken(v: unknown): v is number {
  return typeof v === 'number' && Number.isSafeInteger(v) && v >= 1;
}

const BAD: Result = { status: 400, body: { error: 'bad request' } };
const CONFLICT: Result = { status: 409, body: { error: 'conflict' } };

// ---------------------------------------------------------------- operations

function liveLease(camera: string, now: number): Lease | null {
  const c = cams.get(camera);
  if (!c || !c.lease || now >= c.lease.e) return null;
  return c.lease;
}

function opAcquire(b: any): Result {
  if (!isName(b.camera) || !isName(b.holder) || !isTtl(b.ttl_ms)) return BAD;
  const now = Date.now();
  const cur = liveLease(b.camera, now);
  if (cur) return { status: 409, body: { holder: cur.h } };
  const c = cams.get(b.camera);
  const k = (c ? c.m : 0) + 1;
  const rec = { t: 'a', c: b.camera, h: b.holder, k, e: now + b.ttl_ms };
  apply(rec);
  append(rec);
  return { status: 200, body: { token: k } };
}

function opRenew(b: any): Result {
  if (!isName(b.camera) || !isName(b.holder) || !isToken(b.token) || !isTtl(b.ttl_ms)) return BAD;
  const now = Date.now();
  const cur = liveLease(b.camera, now);
  if (!cur || cur.k !== b.token || cur.h !== b.holder) return CONFLICT;
  const rec = { t: 'r', c: b.camera, k: b.token, e: now + b.ttl_ms };
  apply(rec);
  append(rec);
  return { status: 200, body: { token: b.token } };
}

function opRelease(b: any): Result {
  if (!isName(b.camera) || !isName(b.holder) || !isToken(b.token)) return BAD;
  const now = Date.now();
  const cur = liveLease(b.camera, now);
  if (!cur || cur.k !== b.token || cur.h !== b.holder) return CONFLICT;
  const rec = { t: 'x', c: b.camera, k: b.token };
  apply(rec);
  append(rec);
  return { status: 200, body: {} };
}

function opWrite(b: any): Result {
  if (!isName(b.camera) || !isToken(b.token)) return BAD;
  const c = cams.get(b.camera);
  if (!c || c.m !== b.token) return CONFLICT;
  return { status: 200, body: {} };
}

function opLease(camera: string | null): Result {
  if (!isName(camera)) return BAD;
  const cur = liveLease(camera, Date.now());
  if (!cur) return { status: 404, body: { error: 'not found' } };
  return { status: 200, body: { holder: cur.h, token: cur.k } };
}

// ---------------------------------------------------------------- HTTP

const ROUTES = new Map<string, string>([
  ['/acquire', 'POST'],
  ['/renew', 'POST'],
  ['/release', 'POST'],
  ['/write', 'POST'],
  ['/lease', 'GET'],
]);

function send(res: ServerResponse, status: number, body: unknown, close = false): void {
  if (res.headersSent || res.destroyed) return;
  const s = JSON.stringify(body);
  const headers: Record<string, string | number> = {
    'content-type': 'application/json',
    'content-length': Buffer.byteLength(s),
  };
  if (close) headers['connection'] = 'close';
  res.writeHead(status, headers);
  res.end(s);
}

// Resolves to the body, or null when it is over the limit.
function readBody(req: IncomingMessage): Promise<Buffer | null> {
  return new Promise((resolve, reject) => {
    const cl = req.headers['content-length'];
    if (cl !== undefined && Number(cl) > MAX_BODY) {
      resolve(null);
      return;
    }
    const chunks: Buffer[] = [];
    let n = 0;
    let done = false;
    req.on('data', (chunk: Buffer) => {
      if (done) return;
      n += chunk.length;
      if (n > MAX_BODY) {
        done = true;
        resolve(null);
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (done) return;
      done = true;
      resolve(Buffer.concat(chunks));
    });
    req.on('error', (e) => {
      if (done) return;
      done = true;
      reject(e);
    });
    req.on('close', () => {
      if (done) return;
      done = true;
      reject(new Error('connection closed'));
    });
  });
}

async function onRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const url = new URL(req.url ?? '/', 'http://localhost');
  const want = ROUTES.get(url.pathname);
  if (!want) {
    send(res, 404, { error: 'not found' });
    return;
  }
  if (req.method !== want) {
    res.setHeader('allow', want);
    send(res, 405, { error: 'method not allowed' });
    return;
  }

  let result: Result;
  if (want === 'GET') {
    result = opLease(url.searchParams.get('camera'));
  } else {
    let raw: Buffer | null;
    try {
      raw = await readBody(req);
    } catch {
      return; // client went away
    }
    if (raw === null) {
      send(res, 413, { error: 'body too large' }, true);
      res.once('finish', () => req.destroy());
      return;
    }
    let b: any;
    try {
      b = JSON.parse(raw.toString('utf8'));
    } catch {
      b = undefined;
    }
    if (!b || typeof b !== 'object' || Array.isArray(b)) {
      result = BAD;
    } else {
      switch (url.pathname) {
        case '/acquire':
          result = opAcquire(b);
          break;
        case '/renew':
          result = opRenew(b);
          break;
        case '/release':
          result = opRelease(b);
          break;
        default:
          result = opWrite(b);
          break;
      }
    }
  }

  // Never answer from state that is not yet on disk.
  await durable();
  send(res, result.status, result.body);
}

const server = http.createServer((req, res) => {
  onRequest(req, res).catch((err) => {
    console.error('request error', err);
    try {
      send(res, 500, { error: 'internal' });
    } catch {
      // ignore
    }
  });
});
server.headersTimeout = 30000;
server.requestTimeout = 60000;
server.keepAliveTimeout = 5000;
server.on('clientError', (_err, socket) => {
  try {
    if (socket.writable) socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
    else socket.destroy();
  } catch {
    // ignore
  }
});
server.on('error', (err) => {
  console.error('server error', err);
  process.exit(1);
});
server.listen(PORT, '127.0.0.1', () => {
  console.log(`lease service on 127.0.0.1:${PORT}, data in ${DATA_DIR}`);
});
