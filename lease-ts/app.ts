import { createServer } from 'node:http';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { mkdir, open, readFile, truncate } from 'node:fs/promises';
import type { FileHandle } from 'node:fs/promises';
import { join } from 'node:path';

const MAX_BODY = 64 * 1024;
const MAX_TTL_MS = 86_400_000;

type Lease = {
  holder: string | null;
  token: number;
  expiresAt: number;
};

type WalRecord = {
  v: 1;
  camera: string;
  holder: string | null;
  token: number;
  expiresAt: number;
};

const leases = new Map<string, Lease>();

const dataDir = process.env.DATA_DIR;
if (dataDir === undefined || dataDir === '') {
  console.error('DATA_DIR must be set');
  process.exit(1);
}

const port = Number(process.env.PORT);
if (!Number.isInteger(port) || port < 0 || port > 65535) {
  console.error('PORT must be set to a valid port');
  process.exit(1);
}

const walPath = join(dataDir, 'lease.wal');

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

function isName(v: unknown): v is string {
  if (typeof v !== 'string' || v.length === 0) return false;
  let count = 0;
  for (const _ch of v) {
    count += 1;
    if (count > 200) return false;
  }
  return true;
}

function isTtl(v: unknown): v is number {
  return typeof v === 'number' && Number.isInteger(v) && v >= 1 && v <= MAX_TTL_MS;
}

function isToken(v: unknown): v is number {
  return typeof v === 'number' && Number.isInteger(v) && v >= 1;
}

function isWalToken(v: unknown): v is number {
  return typeof v === 'number' && Number.isSafeInteger(v) && v >= 1;
}

// ---------------------------------------------------------------------------
// Write-ahead log
// ---------------------------------------------------------------------------

function checksum(buf: Buffer): string {
  let h = 0x811c9dc5;
  for (let i = 0; i < buf.length; i += 1) {
    h ^= buf[i];
    h = Math.imul(h, 0x01000193);
  }
  return (h >>> 0).toString(16).padStart(8, '0');
}

function encodeRecord(rec: WalRecord): Buffer {
  const json = Buffer.from(JSON.stringify(rec), 'utf8');
  return Buffer.concat([
    Buffer.from(checksum(json) + ' ', 'ascii'),
    json,
    Buffer.from('\n', 'ascii'),
  ]);
}

function isWalRecord(r: unknown): r is WalRecord {
  if (r === null || typeof r !== 'object' || Array.isArray(r)) return false;
  const o = r as Record<string, unknown>;
  if (o.v !== 1) return false;
  if (!isName(o.camera)) return false;
  if (o.holder !== null && !isName(o.holder)) return false;
  if (!isWalToken(o.token)) return false;
  if (typeof o.expiresAt !== 'number' || !Number.isSafeInteger(o.expiresAt) || o.expiresAt < 0) {
    return false;
  }
  if (o.holder === null) {
    if (o.expiresAt !== 0) return false;
  } else if (o.expiresAt <= 0) {
    return false;
  }
  return true;
}

function decodeRecord(line: Buffer): WalRecord | null {
  if (line.length < 10) return null;
  if (line[8] !== 0x20) return null;
  const sum = line.subarray(0, 8).toString('ascii');
  const json = line.subarray(9);
  if (checksum(json) !== sum) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(json.toString('utf8'));
  } catch {
    return null;
  }
  return isWalRecord(parsed) ? parsed : null;
}

async function loadState(): Promise<void> {
  await mkdir(dataDir, { recursive: true });

  let raw: Buffer;
  try {
    raw = await readFile(walPath);
  } catch (err) {
    if ((err as any)?.code === 'ENOENT') raw = Buffer.alloc(0);
    else throw err;
  }

  let offset = 0;
  let good = 0;
  while (offset < raw.length) {
    const nl = raw.indexOf(0x0a, offset);
    if (nl === -1) break; // torn trailing record
    const rec = decodeRecord(raw.subarray(offset, nl));
    if (rec === null) break;
    const prev = leases.get(rec.camera);
    if (prev !== undefined && rec.token < prev.token) break;
    leases.set(rec.camera, {
      holder: rec.holder,
      token: rec.token,
      expiresAt: rec.expiresAt,
    });
    offset = nl + 1;
    good = offset;
  }

  // Drop a partially written tail so later appends start on a clean line.
  if (good < raw.length) {
    await truncate(walPath, good);
  }
}

type PendingWrite = {
  buf: Buffer;
  seq: number;
  resolve: () => void;
  reject: (err: unknown) => void;
};

let wal: FileHandle | null = null;
let pending: PendingWrite[] = [];
let flushing = false;

let appliedSeq = 0;
let durableSeq = 0;
let waiters: Array<{ seq: number; resolve: () => void }> = [];

function waitDurable(seq: number): Promise<void> {
  if (durableSeq >= seq) return Promise.resolve();
  return new Promise((resolve) => {
    waiters.push({ seq, resolve });
  });
}

function notifyDurable(seq: number): void {
  if (seq > durableSeq) durableSeq = seq;
  if (waiters.length === 0) return;
  const keep: Array<{ seq: number; resolve: () => void }> = [];
  for (const w of waiters) {
    if (w.seq <= durableSeq) w.resolve();
    else keep.push(w);
  }
  waiters = keep;
}

function persist(rec: WalRecord, seq: number): Promise<void> {
  let buf: Buffer;
  try {
    buf = encodeRecord(rec);
  } catch (err) {
    console.error('fatal: cannot encode log record', err);
    process.exit(1);
    throw err;
  }
  return new Promise((resolve, reject) => {
    pending.push({ buf, seq, resolve, reject });
    if (!flushing) {
      flushing = true;
      setImmediate(() => {
        flush().catch((err) => {
          console.error('fatal: log flush failed', err);
          process.exit(1);
        });
      });
    }
  });
}

async function writeAll(h: FileHandle, buf: Buffer): Promise<void> {
  let off = 0;
  while (off < buf.length) {
    const result = await h.write(buf, off, buf.length - off);
    if (result.bytesWritten <= 0) throw new Error('short write');
    off += result.bytesWritten;
  }
}

async function flush(): Promise<void> {
  try {
    while (pending.length > 0) {
      const batch = pending;
      pending = [];
      const h = wal;
      if (h === null) {
        console.error('fatal: wal not open');
        process.exit(1);
      }

      try {
        const buf = Buffer.concat(batch.map((p) => p.buf));
        await writeAll(h, buf);
        await h.sync();
      } catch (err) {
        // Continuing would let clients observe state that cannot survive a
        // restart.  Dying is safer: acked state is already durable.
        console.error('fatal: cannot persist lease state', err);
        process.exit(1);
      }

      let maxSeq = 0;
      for (const p of batch) {
        if (p.seq > maxSeq) maxSeq = p.seq;
      }
      notifyDurable(maxSeq);
      for (const p of batch) p.resolve();
    }
  } finally {
    flushing = false;
    if (pending.length > 0) {
      flushing = true;
      setImmediate(() => {
        flush().catch((err) => {
          console.error('fatal: log flush failed', err);
          process.exit(1);
        });
      });
    }
  }
}

// ---------------------------------------------------------------------------
// HTTP helpers
// ---------------------------------------------------------------------------

class BodyTooLargeError extends Error {}

function readBody(req: IncomingMessage): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let done = false;

    const fail = (err: unknown): void => {
      if (done) return;
      done = true;
      reject(err);
    };

    req.on('data', (chunk: Buffer) => {
      if (done) return;
      total += chunk.length;
      if (total > MAX_BODY) {
        fail(new BodyTooLargeError());
        req.pause();
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (done) return;
      done = true;
      resolve(Buffer.concat(chunks));
    });

    req.on('error', (err: Error) => fail(err));
    req.on('aborted', () => fail(new Error('request aborted')));
    req.on('close', () => {
      if (done) return;
      if (!req.complete) {
        fail(new Error('request closed'));
        return;
      }
      // Complete message, but 'end' has not run yet.  Give it one turn;
      // if it still does not fire, every body byte has already arrived.
      setImmediate(() => {
        if (done) return;
        done = true;
        resolve(Buffer.concat(chunks));
      });
    });
  });
}

function sendJson(
  res: ServerResponse,
  status: number,
  body: unknown,
  extraHeaders?: Record<string, string>,
): void {
  if (res.headersSent || res.writableEnded || res.destroyed) return;
  const buf = Buffer.from(JSON.stringify(body), 'utf8');
  const headers: Record<string, string | number> = {
    'Content-Type': 'application/json',
    'Content-Length': buf.length,
  };
  if (extraHeaders !== undefined) {
    for (const key of Object.keys(extraHeaders)) headers[key] = extraHeaders[key];
  }
  res.writeHead(status, headers);
  res.end(buf);
}

function drain(req: IncomingMessage): void {
  // Consume (and discard) any unread request body so keep-alive stays sane.
  req.on('error', () => {});
  req.resume();
}

function sendTooLarge(req: IncomingMessage, res: ServerResponse): void {
  if (!res.headersSent && !res.writableEnded && !res.destroyed) {
    const buf = Buffer.from('{"error":"payload too large"}', 'utf8');
    res.writeHead(413, {
      'Content-Type': 'application/json',
      'Content-Length': buf.length,
      Connection: 'close',
    });
    res.end(buf);
  }
  // Drain whatever the client is still sending; the response is already sent.
  drain(req);
}

// ---------------------------------------------------------------------------
// Endpoint handlers
// ---------------------------------------------------------------------------

async function handleLease(url: URL, res: ServerResponse): Promise<void> {
  const camera = url.searchParams.get('camera');
  if (!isName(camera)) {
    sendJson(res, 400, { error: 'bad request' });
    return;
  }

  const now = Date.now();
  const st = leases.get(camera);
  const seq = appliedSeq;
  const snapshot =
    st === undefined
      ? null
      : { holder: st.holder, token: st.token, expiresAt: st.expiresAt };

  await waitDurable(seq);

  if (snapshot !== null && snapshot.holder !== null && now < snapshot.expiresAt) {
    sendJson(res, 200, { holder: snapshot.holder, token: snapshot.token });
  } else {
    sendJson(res, 404, {});
  }
}

async function handleAcquire(
  body: Record<string, unknown>,
  res: ServerResponse,
): Promise<void> {
  const camera = body.camera;
  const holder = body.holder;
  const ttl = body.ttl_ms;
  if (!isName(camera) || !isName(holder) || !isTtl(ttl)) {
    sendJson(res, 400, { error: 'bad request' });
    return;
  }

  const now = Date.now();
  const prev = leases.get(camera);
  if (prev !== undefined && prev.holder !== null && now < prev.expiresAt) {
    sendJson(res, 409, { holder: prev.holder });
    return;
  }

  const token = (prev === undefined ? 0 : prev.token) + 1;
  const expiresAt = now + ttl;
  const next: Lease = { holder, token, expiresAt };
  leases.set(camera, next);

  const seq = (appliedSeq += 1);
  try {
    await persist({ v: 1, camera, holder, token, expiresAt }, seq);
  } catch (err) {
    console.error('persist failed', err);
    sendJson(res, 500, { error: 'storage failure' });
    return;
  }

  sendJson(res, 200, { token });
}

async function handleRenew(
  body: Record<string, unknown>,
  res: ServerResponse,
): Promise<void> {
  const camera = body.camera;
  const holder = body.holder;
  const token = body.token;
  const ttl = body.ttl_ms;
  if (!isName(camera) || !isName(holder) || !isToken(token) || !isTtl(ttl)) {
    sendJson(res, 400, { error: 'bad request' });
    return;
  }

  const now = Date.now();
  const cur = leases.get(camera);
  if (
    cur === undefined ||
    cur.holder === null ||
    cur.holder !== holder ||
    cur.token !== token ||
    now >= cur.expiresAt
  ) {
    sendJson(res, 409, {});
    return;
  }

  const expiresAt = now + ttl;
  leases.set(camera, { holder, token, expiresAt });

  const seq = (appliedSeq += 1);
  try {
    await persist({ v: 1, camera, holder, token, expiresAt }, seq);
  } catch (err) {
    console.error('persist failed', err);
    sendJson(res, 500, { error: 'storage failure' });
    return;
  }

  sendJson(res, 200, {});
}

async function handleRelease(
  body: Record<string, unknown>,
  res: ServerResponse,
): Promise<void> {
  const camera = body.camera;
  const holder = body.holder;
  const token = body.token;
  if (!isName(camera) || !isName(holder) || !isToken(token)) {
    sendJson(res, 400, { error: 'bad request' });
    return;
  }

  const now = Date.now();
  const cur = leases.get(camera);
  if (
    cur === undefined ||
    cur.holder === null ||
    cur.holder !== holder ||
    cur.token !== token ||
    now >= cur.expiresAt
  ) {
    sendJson(res, 409, {});
    return;
  }

  leases.set(camera, { holder: null, token: cur.token, expiresAt: 0 });

  const seq = (appliedSeq += 1);
  try {
    await persist({ v: 1, camera, holder: null, token: cur.token, expiresAt: 0 }, seq);
  } catch (err) {
    console.error('persist failed', err);
    sendJson(res, 500, { error: 'storage failure' });
    return;
  }

  sendJson(res, 200, {});
}

async function handleWrite(
  body: Record<string, unknown>,
  res: ServerResponse,
): Promise<void> {
  const camera = body.camera;
  const token = body.token;
  if (!isName(camera) || !isToken(token)) {
    sendJson(res, 400, { error: 'bad request' });
    return;
  }

  const cur = leases.get(camera);
  const newest = cur === undefined ? 0 : cur.token;
  const seq = appliedSeq;

  await waitDurable(seq);

  if (newest === token) sendJson(res, 200, {});
  else sendJson(res, 409, {});
}

// ---------------------------------------------------------------------------
// Request routing
// ---------------------------------------------------------------------------

const routes = new Map<string, string>([
  ['/acquire', 'POST'],
  ['/renew', 'POST'],
  ['/release', 'POST'],
  ['/lease', 'GET'],
  ['/write', 'POST'],
]);

async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
  // A client may vanish at any time; never let that become an uncaught
  // 'error' event on either stream.
  req.on('error', () => {});
  res.on('error', () => {});

  let url: URL;
  try {
    url = new URL(req.url ?? '/', 'http://127.0.0.1');
  } catch {
    drain(req);
    sendJson(res, 400, { error: 'bad request' });
    return;
  }

  const path = url.pathname;
  const expected = routes.get(path);
  if (expected === undefined) {
    drain(req);
    sendJson(res, 404, {});
    return;
  }

  const method = req.method ?? '';
  if (method !== expected) {
    drain(req);
    sendJson(res, 405, { error: 'method not allowed' }, { Allow: expected });
    return;
  }

  const contentLength = req.headers['content-length'];
  if (typeof contentLength === 'string' && Number(contentLength) > MAX_BODY) {
    sendTooLarge(req, res);
    return;
  }

  if (expected === 'GET') {
    drain(req);
    await handleLease(url, res);
    return;
  }

  let raw: Buffer;
  try {
    raw = await readBody(req);
  } catch (err) {
    if (err instanceof BodyTooLargeError) {
      sendTooLarge(req, res);
    } else if (!res.headersSent && !res.writableEnded) {
      res.destroy();
    }
    return;
  }

  let body: Record<string, unknown>;
  try {
    const parsed: unknown = raw.length === 0 ? null : JSON.parse(raw.toString('utf8'));
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      sendJson(res, 400, { error: 'bad request' });
      return;
    }
    body = parsed as Record<string, unknown>;
  } catch {
    sendJson(res, 400, { error: 'bad request' });
    return;
  }

  switch (path) {
    case '/acquire':
      await handleAcquire(body, res);
      return;
    case '/renew':
      await handleRenew(body, res);
      return;
    case '/release':
      await handleRelease(body, res);
      return;
    case '/write':
      await handleWrite(body, res);
      return;
    default:
      sendJson(res, 404, {});
      return;
  }
}

// ---------------------------------------------------------------------------
// Startup
// ---------------------------------------------------------------------------

await loadState();
wal = await open(walPath, 'a');

const server = createServer((req, res) => {
  void handle(req, res).catch((err) => {
    console.error('request error', err);
    drain(req);
    if (!res.headersSent && !res.writableEnded && !res.destroyed) {
      try {
        sendJson(res, 500, { error: 'internal error' });
      } catch {
        res.destroy();
      }
    } else {
      res.destroy();
    }
  });
});

server.on('error', (err) => {
  console.error('server error', err);
  process.exit(1);
});

server.listen(port, '127.0.0.1', () => {
  const addr = server.address();
  const actual = typeof addr === 'object' && addr !== null ? addr.port : port;
  console.log(`lease service listening on 127.0.0.1:${actual}`);
});
