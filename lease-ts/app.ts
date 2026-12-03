// Lease service: decides who holds each camera.
// Node 24, run as `node app.ts` (types are stripped, not checked).

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';

type Cam = {
  max: number; // newest token ever issued for this camera
  holder: string | null; // current holder, null when free
  token: number; // token of the current lease
  exp: number; // wall-clock ms when the current lease ends
};

type Rec =
  | { o: 'a'; c: string; h: string; t: number; e: number }
  | { o: 'r'; c: string; t: number; e: number }
  | { o: 'x'; c: string; t: number };

const PORT = Number(process.env.PORT ?? 8080);
const DATA_DIR = process.env.DATA_DIR ?? './data';
const SNAP = path.join(DATA_DIR, 'snapshot.json');
const SNAP_TMP = path.join(DATA_DIR, 'snapshot.tmp');
const WAL = path.join(DATA_DIR, 'wal.log');

const BODY_LIMIT = 64 * 1024;
const MAX_TTL = 86400000;
const COMPACT_EVERY = 20000;

const cams = new Map<string, Cam>();

let gen = 0;
let walFd = -1;
let buffer: string[] = [];
let appendSeq = 0;
let durableSeq = 0;
let sinceCompact = 0;
let flushing = false;
let waiters: { seq: number; fn: () => void }[] = [];

// ---------- state ----------

function apply(r: Rec): void {
  let cam = cams.get(r.c);
  if (r.o === 'a') {
    if (!cam) {
      cam = { max: 0, holder: null, token: 0, exp: 0 };
      cams.set(r.c, cam);
    }
    if (r.t > cam.max) {
      cam.max = r.t;
      cam.holder = r.h;
      cam.token = r.t;
      cam.exp = r.e;
    }
  } else if (r.o === 'r') {
    if (cam && cam.holder !== null && cam.token === r.t) cam.exp = r.e;
  } else if (r.o === 'x') {
    if (cam && cam.token === r.t) cam.holder = null;
  }
}

// ---------- storage ----------

function writeAllSync(fd: number, data: string): void {
  const buf = Buffer.from(data, 'utf8');
  let off = 0;
  while (off < buf.length) {
    off += fs.writeSync(fd, buf, off, buf.length - off);
  }
}

function writeAll(fd: number, buf: Buffer): Promise<void> {
  return new Promise((resolve, reject) => {
    let off = 0;
    const step = (): void => {
      if (off >= buf.length) {
        resolve();
        return;
      }
      fs.write(fd, buf, off, buf.length - off, null, (err, n) => {
        if (err) {
          reject(err);
          return;
        }
        off += n;
        step();
      });
    };
    step();
  });
}

function fdatasync(fd: number): Promise<void> {
  return new Promise((resolve, reject) => {
    fs.fdatasync(fd, (err) => (err ? reject(err) : resolve()));
  });
}

function fsyncDir(): void {
  try {
    const d = fs.openSync(DATA_DIR, 'r');
    try {
      fs.fsyncSync(d);
    } finally {
      fs.closeSync(d);
    }
  } catch {
    // some platforms cannot fsync a directory; nothing more we can do
  }
}

function load(): void {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  if (fs.existsSync(SNAP)) {
    const snap = JSON.parse(fs.readFileSync(SNAP, 'utf8'));
    gen = snap.gen;
    for (const [c, max, holder, token, exp] of snap.cams) {
      cams.set(c, { max, holder, token, exp });
    }
  }
  if (fs.existsSync(WAL)) {
    const lines = fs.readFileSync(WAL, 'utf8').split('\n');
    let header: any = null;
    try {
      header = JSON.parse(lines[0]);
    } catch {
      header = null;
    }
    // A WAL from another generation is already contained in the snapshot.
    if (header && typeof header === 'object' && header.gen === gen) {
      for (let i = 1; i < lines.length; i++) {
        const line = lines[i];
        if (line === '') continue;
        let rec: Rec;
        try {
          rec = JSON.parse(line);
        } catch {
          break; // torn tail from a crash mid-write: never acknowledged
        }
        apply(rec);
      }
    }
  }
  // Start from a clean snapshot and a fresh WAL (also drops any torn tail).
  compact();
}

// Writes the whole in-memory state as a new snapshot generation and starts
// an empty WAL for it. Synchronous, so nothing interleaves with it.
function compact(): void {
  const nextGen = gen + 1;
  const list: [string, number, string | null, number, number][] = [];
  for (const [c, cam] of cams) list.push([c, cam.max, cam.holder, cam.token, cam.exp]);
  const fd = fs.openSync(SNAP_TMP, 'w');
  try {
    writeAllSync(fd, JSON.stringify({ gen: nextGen, cams: list }));
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(SNAP_TMP, SNAP);
  fsyncDir();
  gen = nextGen;

  if (walFd >= 0) {
    fs.closeSync(walFd);
    walFd = -1;
  }
  const wfd = fs.openSync(WAL, 'w');
  try {
    writeAllSync(wfd, JSON.stringify({ gen }) + '\n');
    fs.fsyncSync(wfd);
  } finally {
    fs.closeSync(wfd);
  }
  fsyncDir();
  walFd = fs.openSync(WAL, 'a');

  // Everything in memory is now durable via the snapshot.
  buffer = [];
  durableSeq = appendSeq;
  sinceCompact = 0;
}

function append(r: Rec): void {
  apply(r);
  buffer.push(JSON.stringify(r) + '\n');
  appendSeq++;
  sinceCompact++;
  if (!flushing) {
    flushing = true;
    setImmediate(flushLoop);
  }
}

function releaseWaiters(): void {
  let i = 0;
  while (i < waiters.length && waiters[i].seq <= durableSeq) i++;
  if (i === 0) return;
  const ready = waiters.slice(0, i);
  waiters = waiters.slice(i);
  for (const w of ready) {
    try {
      w.fn();
    } catch (e) {
      console.error(e);
    }
  }
}

// Group commit: everything appended while one fsync runs goes in the next.
async function flushLoop(): Promise<void> {
  try {
    while (buffer.length > 0) {
      const data = buffer.join('');
      buffer = [];
      const upto = appendSeq;
      await writeAll(walFd, Buffer.from(data, 'utf8'));
      await fdatasync(walFd);
      durableSeq = upto;
      if (sinceCompact >= COMPACT_EVERY) compact();
      releaseWaiters();
    }
  } catch (e) {
    // Cannot make anything durable: stop rather than answer wrongly.
    console.error('storage failure', e);
    process.exit(1);
  }
  flushing = false;
}

// ---------- HTTP ----------

function send(res: http.ServerResponse, status: number, body: unknown, close = false): void {
  if (res.headersSent || res.destroyed) return;
  const text = JSON.stringify(body);
  const headers: Record<string, string | number> = {
    'content-type': 'application/json',
    'content-length': Buffer.byteLength(text),
  };
  if (close) headers['connection'] = 'close';
  res.writeHead(status, headers);
  res.end(text);
}

// Answers only once every change seen so far is on disk.
function finish(res: http.ServerResponse, status: number, body: unknown): void {
  const need = appendSeq;
  if (need <= durableSeq) send(res, status, body);
  else waiters.push({ seq: need, fn: () => send(res, status, body) });
}

function validName(v: unknown): v is string {
  if (typeof v !== 'string' || v.length === 0) return false;
  if (v.length <= 200) return true;
  if (v.length > 400) return false;
  let n = 0;
  for (const _ of v) {
    n++;
    if (n > 200) return false;
  }
  return true;
}

function validTtl(v: unknown): v is number {
  return typeof v === 'number' && Number.isInteger(v) && v >= 1 && v <= MAX_TTL;
}

function validToken(v: unknown): v is number {
  return typeof v === 'number' && Number.isSafeInteger(v) && v >= 1;
}

function readBody(req: http.IncomingMessage, res: http.ServerResponse, cb: (body: any) => void): void {
  const tooBig = (): void => {
    send(res, 413, { error: 'body too large' }, true);
    res.on('finish', () => req.socket.destroy());
  };
  const cl = req.headers['content-length'];
  if (cl !== undefined && Number(cl) > BODY_LIMIT) {
    tooBig();
    return;
  }
  const chunks: Buffer[] = [];
  let size = 0;
  let done = false;
  req.on('data', (chunk: Buffer) => {
    if (done) return;
    size += chunk.length;
    if (size > BODY_LIMIT) {
      done = true;
      tooBig();
      return;
    }
    chunks.push(chunk);
  });
  req.on('end', () => {
    if (done) return;
    done = true;
    let body: any;
    try {
      body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    } catch {
      send(res, 400, { error: 'invalid json' });
      return;
    }
    if (typeof body !== 'object' || body === null || Array.isArray(body)) {
      send(res, 400, { error: 'body must be an object' });
      return;
    }
    cb(body);
  });
  req.on('error', () => {
    done = true;
  });
}

function held(cam: Cam | undefined, now: number): cam is Cam {
  return cam !== undefined && cam.holder !== null && cam.exp > now;
}

function doAcquire(res: http.ServerResponse, b: any): void {
  if (!validName(b.camera) || !validName(b.holder) || !validTtl(b.ttl_ms)) {
    send(res, 400, { error: 'bad request' });
    return;
  }
  const now = Date.now();
  const cam = cams.get(b.camera);
  if (held(cam, now)) {
    finish(res, 409, { holder: cam.holder });
    return;
  }
  const t = (cam ? cam.max : 0) + 1;
  append({ o: 'a', c: b.camera, h: b.holder, t, e: now + b.ttl_ms });
  finish(res, 200, { token: t });
}

function doRenew(res: http.ServerResponse, b: any): void {
  if (!validName(b.camera) || !validName(b.holder) || !validToken(b.token) || !validTtl(b.ttl_ms)) {
    send(res, 400, { error: 'bad request' });
    return;
  }
  const now = Date.now();
  const cam = cams.get(b.camera);
  if (!held(cam, now) || cam.holder !== b.holder || cam.token !== b.token) {
    finish(res, 409, { error: 'not the current lease' });
    return;
  }
  append({ o: 'r', c: b.camera, t: b.token, e: now + b.ttl_ms });
  finish(res, 200, { token: b.token });
}

function doRelease(res: http.ServerResponse, b: any): void {
  if (!validName(b.camera) || !validName(b.holder) || !validToken(b.token)) {
    send(res, 400, { error: 'bad request' });
    return;
  }
  const now = Date.now();
  const cam = cams.get(b.camera);
  if (!held(cam, now) || cam.holder !== b.holder || cam.token !== b.token) {
    finish(res, 409, { error: 'not the current lease' });
    return;
  }
  append({ o: 'x', c: b.camera, t: b.token });
  finish(res, 200, {});
}

function doWrite(res: http.ServerResponse, b: any): void {
  if (!validName(b.camera) || !validToken(b.token)) {
    send(res, 400, { error: 'bad request' });
    return;
  }
  const cam = cams.get(b.camera);
  if (cam && cam.max === b.token) finish(res, 200, {});
  else finish(res, 409, { error: 'stale token' });
}

function doLease(res: http.ServerResponse, url: URL): void {
  const camera = url.searchParams.get('camera');
  if (!validName(camera)) {
    send(res, 400, { error: 'bad request' });
    return;
  }
  const cam = cams.get(camera);
  if (held(cam, Date.now())) finish(res, 200, { holder: cam.holder, token: cam.token });
  else finish(res, 404, { error: 'not held' });
}

const POST_ROUTES: Record<string, (res: http.ServerResponse, b: any) => void> = {
  '/acquire': doAcquire,
  '/renew': doRenew,
  '/release': doRelease,
  '/write': doWrite,
};

function handle(req: http.IncomingMessage, res: http.ServerResponse): void {
  let url: URL;
  try {
    url = new URL(req.url ?? '/', 'http://localhost');
  } catch {
    send(res, 400, { error: 'bad url' });
    return;
  }
  const p = url.pathname;
  if (p === '/lease') {
    if (req.method !== 'GET') {
      send(res, 405, { error: 'method not allowed' });
      return;
    }
    doLease(res, url);
    return;
  }
  const route = Object.prototype.hasOwnProperty.call(POST_ROUTES, p) ? POST_ROUTES[p] : undefined;
  if (!route) {
    send(res, 404, { error: 'not found' });
    return;
  }
  if (req.method !== 'POST') {
    send(res, 405, { error: 'method not allowed' });
    return;
  }
  readBody(req, res, (b) => route(res, b));
}

load();

const server = http.createServer((req, res) => {
  try {
    handle(req, res);
  } catch (e) {
    console.error(e);
    send(res, 500, { error: 'internal error' });
  }
});
server.on('clientError', (_err, socket) => {
  try {
    socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
  } catch {
    socket.destroy();
  }
});
server.listen(PORT, '127.0.0.1', () => {
  console.log(`lease service on 127.0.0.1:${PORT}, data in ${DATA_DIR}`);
});
