import { createServer } from 'node:http';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { mkdirSync, readFileSync, truncateSync } from 'node:fs';
import { open } from 'node:fs/promises';
import { join } from 'node:path';
import { URL } from 'node:url';

const MAX_BODY = 64 * 1024;
const MAX_TTL_MS = 86_400_000;
const MAX_STRING_CHARS = 200;
const LOG_FILE = 'lease.log';

type Lease = {
  holder: string;
  token: number;
  expiry: number; // absolute epoch milliseconds
};

type CameraState = {
  lastToken: number;
  lease: Lease | null;
};

// ---------------------------------------------------------------------------
// Configuration and startup state
// ---------------------------------------------------------------------------

const dataDir = process.env.DATA_DIR;
if (!dataDir) {
  console.error('DATA_DIR is required');
  process.exit(1);
}

const port = Number(process.env.PORT);
if (!Number.isInteger(port) || port < 1 || port > 65535) {
  console.error('PORT is required and must be a valid TCP port');
  process.exit(1);
}

mkdirSync(dataDir, { recursive: true });
const logPath = join(dataDir, LOG_FILE);

const states = new Map<string, CameraState>();

// Apply one durable log record to the in-memory state.
function applyRecord(rec: unknown): void {
  if (typeof rec !== 'object' || rec === null) return;
  const r = rec as Record<string, unknown>;
  if (typeof r.c !== 'string') return;

  const token = r.k;
  if (typeof token !== 'number' || !Number.isInteger(token) || token < 1) return;

  let st = states.get(r.c);
  if (st === undefined) {
    st = { lastToken: 0, lease: null };
    states.set(r.c, st);
  }
  if (token > st.lastToken) st.lastToken = token;

  if (r.t === 'a') {
    if (typeof r.h !== 'string') return;
    if (typeof r.e !== 'number' || !Number.isFinite(r.e)) return;
    st.lease = { holder: r.h, token, expiry: r.e };
  } else if (r.t === 'r') {
    if (typeof r.e !== 'number' || !Number.isFinite(r.e)) return;
    if (st.lease !== null && st.lease.token === token) st.lease.expiry = r.e;
  } else if (r.t === 'x') {
    if (st.lease !== null && st.lease.token === token) st.lease = null;
  }
}

// Read the log, dropping an incomplete final record left by a crash. Returns
// the byte length of the valid prefix so later appends know where they start.
function loadLog(): number {
  let buf: Buffer;
  try {
    buf = readFileSync(logPath);
  } catch (err) {
    if ((err as { code?: string }).code === 'ENOENT') return 0;
    throw err;
  }

  let end = buf.length;
  if (end > 0 && buf[end - 1] !== 0x0a) {
    const nl = buf.lastIndexOf(0x0a);
    end = nl >= 0 ? nl + 1 : 0;
    truncateSync(logPath, end);
  }

  if (end > 0) {
    const text = buf.subarray(0, end).toString('utf8');
    for (const line of text.split('\n')) {
      if (line === '') continue;
      let rec: unknown;
      try {
        rec = JSON.parse(line);
      } catch {
        continue;
      }
      applyRecord(rec);
    }
  }
  return end;
}

let logSize = loadLog();
const logHandle = await open(logPath, 'a');

// ---------------------------------------------------------------------------
// Durable append with group commit
//
// Decisions are made synchronously (Node runs JS on one thread), then their
// records are queued. A single writer coalesces everything queued into one
// write, so concurrent requests share the disk cost. A caller is answered
// only after its record has been written to the OS: that survives kill -9,
// which is the failure model here. fdatasync runs in the background so a
// power loss cannot lose records either, without putting fsync latency on the
// request path.
// ---------------------------------------------------------------------------

type PendingWrite = {
  data: Buffer;
  resolve: () => void;
  reject: (err: unknown) => void;
};

const pendingWrites: PendingWrite[] = [];
let flushing = false;
let syncing = false;
let syncDirty = false;

// At most one background fdatasync at a time; remember if more data arrived
// while it was running so we can flush again.
function scheduleSync(): void {
  if (syncing) {
    syncDirty = true;
    return;
  }
  syncing = true;
  syncDirty = false;
  void logHandle
    .datasync()
    .catch(() => {})
    .then(() => {
      syncing = false;
      if (syncDirty) scheduleSync();
    });
}

function durableAppend(rec: object): Promise<void> {
  const data = Buffer.from(JSON.stringify(rec) + '\n', 'utf8');
  return new Promise<void>((resolve, reject) => {
    pendingWrites.push({ data, resolve, reject });
    flushWrites().catch(() => {
      // flushWrites already rejects the affected callers; nothing else to do.
    });
  });
}

async function flushWrites(): Promise<void> {
  if (flushing) return;
  flushing = true;
  try {
    while (pendingWrites.length > 0) {
      const batch = pendingWrites.splice(0, pendingWrites.length);
      const start = logSize;
      try {
        const data =
          batch.length === 1
            ? batch[0].data
            : Buffer.concat(batch.map((p) => p.data));

        let offset = 0;
        while (offset < data.length) {
          const result = await logHandle.write(
            data,
            offset,
            data.length - offset,
            null,
          );
          if (result.bytesWritten <= 0) throw new Error('short write');
          offset += result.bytesWritten;
        }

        logSize = start + data.length;
        for (const p of batch) p.resolve();
        scheduleSync();
      } catch (err) {
        // Remove whatever part of this batch reached the file so the next
        // record starts on a clean line.
        try {
          await logHandle.truncate(start);
          await logHandle.datasync();
          logSize = start;
        } catch {
          // If truncation fails there is nothing safe left to do.
        }
        for (const p of batch) p.reject(err);
      }
    }
  } catch (err) {
    const rest = pendingWrites.splice(0, pendingWrites.length);
    for (const p of rest) p.reject(err);
  } finally {
    flushing = false;
  }
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

function validString(v: unknown): v is string {
  if (typeof v !== 'string' || v.length === 0) return false;
  let count = 0;
  for (const _ of v) {
    count += 1;
    if (count > MAX_STRING_CHARS) return false;
  }
  return true;
}

function validTtl(v: unknown): v is number {
  return (
    typeof v === 'number' &&
    Number.isInteger(v) &&
    v >= 1 &&
    v <= MAX_TTL_MS
  );
}

function validToken(v: unknown): v is number {
  return typeof v === 'number' && Number.isInteger(v) && v >= 1;
}

// ---------------------------------------------------------------------------
// HTTP plumbing
// ---------------------------------------------------------------------------

type ReadResult =
  | { kind: 'ok'; body: Buffer }
  | { kind: 'too-large' }
  | { kind: 'error' };

function readBody(req: IncomingMessage): Promise<ReadResult> {
  return new Promise((resolve) => {
    const declared = req.headers['content-length'];
    if (typeof declared === 'string') {
      const n = Number(declared);
      if (Number.isFinite(n) && n > MAX_BODY) {
        resolve({ kind: 'too-large' });
        return;
      }
    }

    const chunks: Buffer[] = [];
    let total = 0;
    let done = false;

    const finish = (result: ReadResult): void => {
      if (done) return;
      done = true;
      resolve(result);
    };

    req.on('data', (chunk: Buffer) => {
      if (done) return;
      total += chunk.length;
      if (total > MAX_BODY) {
        finish({ kind: 'too-large' });
        req.pause();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => finish({ kind: 'ok', body: Buffer.concat(chunks, total) }));
    req.on('error', () => finish({ kind: 'error' }));
    req.on('aborted', () => finish({ kind: 'error' }));
  });
}

function sendJson(
  res: ServerResponse,
  status: number,
  body: unknown,
  headers?: Record<string, string>,
): void {
  const data = Buffer.from(JSON.stringify(body), 'utf8');
  try {
    res.writeHead(status, {
      'Content-Type': 'application/json',
      'Content-Length': String(data.length),
      ...(headers ?? {}),
    });
    res.end(data);
  } catch {
    // The peer is already gone; nothing useful to send.
  }
}

function rejectTooLarge(req: IncomingMessage, res: ServerResponse): void {
  // Drain whatever the peer is still sending (discarded) so that closing the
  // connection does not reset it before the 413 has been delivered.
  try {
    req.resume();
  } catch {
    // ignore
  }
  sendJson(res, 413, { error: 'payload too large' });
}

// ---------------------------------------------------------------------------
// Endpoint implementations
// ---------------------------------------------------------------------------

async function doAcquire(
  body: Record<string, unknown>,
  res: ServerResponse,
): Promise<void> {
  const camera = body.camera;
  const holder = body.holder;
  const ttl = body.ttl_ms;
  if (!validString(camera) || !validString(holder) || !validTtl(ttl)) {
    sendJson(res, 400, { error: 'bad request' });
    return;
  }

  // No awaits until the state update is complete: exactly one of any number
  // of simultaneous acquires can observe the camera as free.
  const now = Date.now();
  let st = states.get(camera);
  if (st === undefined) {
    st = { lastToken: 0, lease: null };
  }

  if (st.lease !== null && st.lease.expiry > now) {
    sendJson(res, 409, { holder: st.lease.holder });
    return;
  }

  const token = st.lastToken + 1;
  const expiry = now + ttl;
  st.lastToken = token;
  st.lease = { holder, token, expiry };
  states.set(camera, st);

  try {
    await durableAppend({ t: 'a', c: camera, h: holder, k: token, e: expiry });
  } catch {
    sendJson(res, 500, { error: 'internal' });
    return;
  }
  sendJson(res, 200, { token });
}

async function doRenew(
  body: Record<string, unknown>,
  res: ServerResponse,
): Promise<void> {
  const camera = body.camera;
  const holder = body.holder;
  const token = body.token;
  const ttl = body.ttl_ms;
  if (
    !validString(camera) ||
    !validString(holder) ||
    !validToken(token) ||
    !validTtl(ttl)
  ) {
    sendJson(res, 400, { error: 'bad request' });
    return;
  }

  const now = Date.now();
  const st = states.get(camera);
  if (
    st === undefined ||
    st.lease === null ||
    st.lease.expiry <= now ||
    st.lease.holder !== holder ||
    st.lease.token !== token
  ) {
    sendJson(res, 409, { error: 'conflict' });
    return;
  }

  const expiry = now + ttl;
  st.lease.expiry = expiry;
  try {
    await durableAppend({ t: 'r', c: camera, k: token, e: expiry });
  } catch {
    sendJson(res, 500, { error: 'internal' });
    return;
  }
  sendJson(res, 200, {});
}

async function doRelease(
  body: Record<string, unknown>,
  res: ServerResponse,
): Promise<void> {
  const camera = body.camera;
  const holder = body.holder;
  const token = body.token;
  if (!validString(camera) || !validString(holder) || !validToken(token)) {
    sendJson(res, 400, { error: 'bad request' });
    return;
  }

  const now = Date.now();
  const st = states.get(camera);
  if (
    st === undefined ||
    st.lease === null ||
    st.lease.expiry <= now ||
    st.lease.holder !== holder ||
    st.lease.token !== token
  ) {
    sendJson(res, 409, { error: 'conflict' });
    return;
  }

  st.lease = null;
  try {
    await durableAppend({ t: 'x', c: camera, k: token });
  } catch {
    sendJson(res, 500, { error: 'internal' });
    return;
  }
  sendJson(res, 200, {});
}

function doWrite(body: Record<string, unknown>, res: ServerResponse): void {
  const camera = body.camera;
  const token = body.token;
  if (!validString(camera) || !validToken(token)) {
    sendJson(res, 400, { error: 'bad request' });
    return;
  }

  // seq is deliberately ignored. The newest token ever issued is the last
  // token allocated for this camera, whether or not its lease is still live.
  const st = states.get(camera);
  if (st !== undefined && st.lastToken === token) {
    sendJson(res, 200, {});
  } else {
    sendJson(res, 409, { error: 'conflict' });
  }
}

// ---------------------------------------------------------------------------
// Routing
// ---------------------------------------------------------------------------

const POST_PATHS = new Set(['/acquire', '/renew', '/release', '/write']);

async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
  // A peer disappearing mid-request must never take the process down.
  req.on('error', () => {});
  res.on('error', () => {});

  let url: URL;
  try {
    url = new URL(req.url ?? '/', 'http://127.0.0.1');
  } catch {
    sendJson(res, 400, { error: 'bad request' });
    return;
  }

  const pathname = url.pathname;
  const method = req.method ?? '';

  if (pathname === '/lease') {
    if (method !== 'GET') {
      req.resume();
      sendJson(res, 405, { error: 'method not allowed' }, { Allow: 'GET' });
      return;
    }
    req.resume(); // discard any unexpected body so the connection stays sane
    const camera = url.searchParams.get('camera');
    if (!validString(camera)) {
      sendJson(res, 400, { error: 'bad request' });
      return;
    }
    const st = states.get(camera);
    const now = Date.now();
    if (st !== undefined && st.lease !== null && st.lease.expiry > now) {
      sendJson(res, 200, { holder: st.lease.holder, token: st.lease.token });
    } else {
      sendJson(res, 404, { error: 'not found' });
    }
    return;
  }

  if (!POST_PATHS.has(pathname)) {
    req.resume();
    sendJson(res, 404, { error: 'not found' });
    return;
  }

  if (method !== 'POST') {
    req.resume();
    sendJson(res, 405, { error: 'method not allowed' }, { Allow: 'POST' });
    return;
  }

  const read = await readBody(req);
  if (read.kind === 'too-large') {
    rejectTooLarge(req, res);
    return;
  }
  if (read.kind === 'error') {
    sendJson(res, 400, { error: 'bad request' });
    return;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(read.body.toString('utf8'));
  } catch {
    sendJson(res, 400, { error: 'bad request' });
    return;
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    sendJson(res, 400, { error: 'bad request' });
    return;
  }

  const body = parsed as Record<string, unknown>;
  if (pathname === '/acquire') {
    await doAcquire(body, res);
  } else if (pathname === '/renew') {
    await doRenew(body, res);
  } else if (pathname === '/release') {
    await doRelease(body, res);
  } else {
    doWrite(body, res);
  }
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

const server = createServer((req, res) => {
  void handle(req, res).catch(() => {
    if (!res.headersSent) {
      sendJson(res, 500, { error: 'internal' });
    } else {
      try {
        res.destroy();
      } catch {
        // ignore
      }
    }
  });
});

server.on('connection', (socket) => {
  socket.on('error', () => {});
});

server.on('clientError', (err, socket) => {
  if ((err as { code?: string }).code === 'ECONNRESET' || !socket.writable) {
    socket.destroy();
    return;
  }
  try {
    socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
  } catch {
    socket.destroy();
  }
});

server.on('error', (err) => {
  console.error(err);
  process.exit(1);
});

server.listen(port, '127.0.0.1');
