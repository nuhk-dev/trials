import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';

const BODY_LIMIT = 64 * 1024;
const MAX_TTL_MS = 86400000;
const MAX_NAME = 200;

type Lease = {
  holder: string;
  token: number;
  expiresAt: number;
};

type LogRecord =
  | { t: 'a'; c: string; h: string; k: number; e: number }
  | { t: 'r'; c: string; h: string; k: number; e: number }
  | { t: 'x'; c: string; h: string; k: number };

type Decision = {
  status: number;
  body: unknown;
  record?: LogRecord;
};

type Task = {
  decide: () => Decision;
  resolve: (decision: Decision) => void;
};

type BodyResult = { ok: true; buf: Buffer } | { ok: false };

const leases = new Map<string, Lease>();
const maxTokens = new Map<string, number>();

// Rebuild state from one log record. Returns false if the record is unusable,
// which makes startup stop replaying at that point.
function applyRecord(rec: any): boolean {
  if (rec === null || typeof rec !== 'object' || Array.isArray(rec)) return false;
  const t = rec.t;
  const c = rec.c;
  const h = rec.h;
  const k = rec.k;
  if (t !== 'a' && t !== 'r' && t !== 'x') return false;
  if (!isName(c) || !isName(h)) return false;
  if (typeof k !== 'number' || !Number.isInteger(k) || k < 1) return false;

  let expiresAt = 0;
  if (t === 'a' || t === 'r') {
    expiresAt = rec.e;
    if (typeof expiresAt !== 'number' || !Number.isFinite(expiresAt)) return false;
  }

  const previous = maxTokens.get(c);
  if (previous === undefined || k > previous) maxTokens.set(c, k);

  if (t === 'a') {
    leases.set(c, { holder: h, token: k, expiresAt: expiresAt });
  } else if (t === 'r') {
    const current = leases.get(c);
    if (current !== undefined && current.token === k && current.holder === h) {
      leases.set(c, { holder: h, token: k, expiresAt: expiresAt });
    }
  } else {
    const current = leases.get(c);
    if (current !== undefined && current.token === k && current.holder === h) {
      leases.delete(c);
    }
  }
  return true;
}

// Each record is framed as "<byte-length> <json>\n". A kill -9 can leave a
// torn final record; the length check detects it. Return the offset just past
// the last complete record so the caller can truncate the torn tail away.
function replayLog(logPath: string): number {
  let data: Buffer;
  try {
    data = fs.readFileSync(logPath);
  } catch (err) {
    if (err !== null && typeof err === 'object' && err.code === 'ENOENT') return 0;
    throw err;
  }

  let offset = 0;
  let validEnd = 0;
  while (offset < data.length) {
    const newline = data.indexOf(10, offset);
    if (newline === -1) break;
    const line = data.subarray(offset, newline);
    const next = newline + 1;
    if (line.length === 0) break;

    const space = line.indexOf(32);
    if (space <= 0) break;
    const lengthText = line.subarray(0, space).toString('latin1');
    if (lengthText.length === 0 || lengthText.length > 20) break;
    let digitsOnly = true;
    for (let i = 0; i < lengthText.length; i++) {
      const code = lengthText.charCodeAt(i);
      if (code < 48 || code > 57) {
        digitsOnly = false;
        break;
      }
    }
    if (!digitsOnly) break;
    const declared = Number(lengthText);
    if (!Number.isSafeInteger(declared)) break;
    const json = line.subarray(space + 1);
    if (json.length !== declared) break;

    let rec: any;
    try {
      rec = JSON.parse(json.toString('utf8'));
    } catch (err) {
      break;
    }
    if (!applyRecord(rec)) break;

    validEnd = next;
    offset = next;
  }
  return validEnd;
}

// fs.promises does not export write()/fsync() (those live on FileHandle), so
// drive the callback API and wrap it in promises.
function writeAll(fd: number, buf: Buffer): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    let offset = 0;
    if (buf.length === 0) {
      resolve();
      return;
    }
    function step(): void {
      try {
        fs.write(fd, buf, offset, buf.length - offset, null, (err, written) => {
          if (err) {
            reject(err);
            return;
          }
          if (typeof written !== 'number' || written <= 0) {
            reject(new Error('short write'));
            return;
          }
          offset += written;
          if (offset >= buf.length) resolve();
          else step();
        });
      } catch (err) {
        reject(err);
      }
    }
    step();
  });
}

function fsyncFd(fd: number): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    try {
      fs.fsync(fd, (err) => {
        if (err) reject(err);
        else resolve();
      });
    } catch (err) {
      reject(err);
    }
  });
}

async function persist(records: LogRecord[]): Promise<void> {
  let text = '';
  for (const rec of records) {
    const json = JSON.stringify(rec);
    text += String(Buffer.byteLength(json, 'utf8')) + ' ' + json + '\n';
  }
  const buf = Buffer.from(text, 'utf8');
  await writeAll(logFd, buf);
  try {
    await fsyncFd(logFd);
  } catch (err) {
    // Some exotic filesystems do not implement fsync. The write itself is
    // already in the kernel, which is enough to survive a process kill; only
    // rethrow real I/O failures.
    const code = err !== null && typeof err === 'object' ? err.code : undefined;
    if (
      code !== 'EINVAL' &&
      code !== 'ENOTSUP' &&
      code !== 'EOPNOTSUPP' &&
      code !== 'ENOSYS'
    ) {
      throw err;
    }
  }
}

// All API decisions are made by this single synchronous queue. Concurrent
// acquires are therefore serialised, so exactly one of them can win.
const queue: Task[] = [];
let draining = false;
let scheduled = false;

function startDrain(): void {
  draining = true;
  drain().catch((err) => {
    console.error('lease: queue failure', err);
    process.exit(1);
  });
}

// Wait one event-loop turn before draining, so requests that finished arriving
// in the same turn join one batch and share a single fsync.
function scheduleDrain(): void {
  if (draining || scheduled) return;
  scheduled = true;
  setImmediate(() => {
    scheduled = false;
    if (!draining) startDrain();
  });
}

function submit(decide: () => Decision): Promise<Decision> {
  return new Promise<Decision>((resolve) => {
    queue.push({ decide: decide, resolve: resolve });
    scheduleDrain();
  });
}

async function drain(): Promise<void> {
  try {
    while (queue.length > 0) {
      const batch = queue.splice(0, queue.length);
      const outcomes: Array<{ task: Task; decision: Decision }> = [];
      const records: LogRecord[] = [];

      for (const task of batch) {
        let decision: Decision;
        try {
          decision = task.decide();
        } catch (err) {
          decision = { status: 500, body: { error: 'internal' } };
        }
        outcomes.push({ task: task, decision: decision });
        if (decision.record !== undefined) records.push(decision.record);
      }

      if (records.length > 0) {
        try {
          await persist(records);
        } catch (err) {
          console.error('lease: persistence failure', err);
          // Nothing in this batch was acknowledged, and memory may now be
          // ahead of disk, so refuse every decision and stop.
          for (const item of outcomes) {
            try {
              item.task.resolve({ status: 500, body: { error: 'storage' } });
            } catch (ignored) {
              // The client may already be gone.
            }
          }
          process.exit(1);
        }
      }

      for (const item of outcomes) {
        try {
          item.task.resolve(item.decision);
        } catch (err) {
          // The client may already be gone; the decision still stands.
        }
      }
    }
  } finally {
    draining = false;
    if (queue.length > 0) scheduleDrain();
  }
}

function decideAcquire(camera: string, holder: string, ttlMs: number): Decision {
  const now = Date.now();
  const current = leases.get(camera);
  if (current !== undefined && current.expiresAt > now) {
    return { status: 409, body: { holder: current.holder } };
  }
  const previous = maxTokens.get(camera);
  const token = (previous === undefined ? 0 : previous) + 1;
  maxTokens.set(camera, token);
  const expiresAt = now + ttlMs;
  leases.set(camera, { holder: holder, token: token, expiresAt: expiresAt });
  return {
    status: 200,
    body: { token: token },
    record: { t: 'a', c: camera, h: holder, k: token, e: expiresAt },
  };
}

function decideRenew(camera: string, holder: string, token: number, ttlMs: number): Decision {
  const now = Date.now();
  const current = leases.get(camera);
  if (
    current !== undefined &&
    current.expiresAt > now &&
    current.token === token &&
    current.holder === holder
  ) {
    const expiresAt = now + ttlMs;
    leases.set(camera, { holder: holder, token: token, expiresAt: expiresAt });
    return {
      status: 200,
      body: {},
      record: { t: 'r', c: camera, h: holder, k: token, e: expiresAt },
    };
  }
  return { status: 409, body: {} };
}

function decideRelease(camera: string, holder: string, token: number): Decision {
  const now = Date.now();
  const current = leases.get(camera);
  if (
    current !== undefined &&
    current.expiresAt > now &&
    current.token === token &&
    current.holder === holder
  ) {
    leases.delete(camera);
    return {
      status: 200,
      body: {},
      record: { t: 'x', c: camera, h: holder, k: token },
    };
  }
  return { status: 409, body: {} };
}

function decideLease(camera: string): Decision {
  const now = Date.now();
  const current = leases.get(camera);
  if (current !== undefined && current.expiresAt > now) {
    return { status: 200, body: { holder: current.holder, token: current.token } };
  }
  return { status: 404, body: {} };
}

function decideWrite(camera: string, token: number): Decision {
  const newest = maxTokens.get(camera);
  if (newest !== undefined && token === newest) {
    return { status: 200, body: {} };
  }
  return { status: 409, body: {} };
}

// Count Unicode code points, so a name of 200 astral characters is accepted
// even though it occupies 400 UTF-16 code units.
function charCount(value: string): number {
  let count = 0;
  for (const _ch of value) count++;
  return count;
}

function isName(value: any): boolean {
  if (typeof value !== 'string') return false;
  const n = charCount(value);
  return n >= 1 && n <= MAX_NAME;
}

function isTtl(value: any): boolean {
  return typeof value === 'number' && Number.isInteger(value) && value >= 1 && value <= MAX_TTL_MS;
}

function isToken(value: any): boolean {
  return typeof value === 'number' && Number.isInteger(value) && value >= 1;
}

function sendJson(
  res: http.ServerResponse,
  status: number,
  body: unknown,
  headers?: { [key: string]: string },
): void {
  if (res.writableEnded || res.destroyed) return;
  let text = '{}';
  try {
    const encoded = JSON.stringify(body);
    if (typeof encoded === 'string') text = encoded;
  } catch (err) {
    text = '{}';
  }
  const buf = Buffer.from(text, 'utf8');
  const out: { [key: string]: string | number } = {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': buf.length,
  };
  if (headers !== undefined) {
    for (const key of Object.keys(headers)) out[key] = headers[key];
  }
  try {
    res.writeHead(status, out);
    res.end(buf);
  } catch (err) {
    try {
      res.destroy();
    } catch (ignored) {
      // Nothing left to do.
    }
  }
}

function discardBody(req: http.IncomingMessage): void {
  try {
    req.resume();
  } catch (err) {
    // Already ended or destroyed.
  }
}

function readBody(req: http.IncomingMessage, res: http.ServerResponse): Promise<BodyResult> {
  return new Promise<BodyResult>((resolve) => {
    let finished = false;
    const chunks: Buffer[] = [];
    let size = 0;

    function cleanup(): void {
      req.removeListener('data', onData);
      req.removeListener('end', onEnd);
      req.removeListener('error', onError);
      req.removeListener('aborted', onAborted);
    }

    function reject(status: number): void {
      if (finished) return;
      finished = true;
      cleanup();
      sendJson(res, status, { error: 'request rejected' }, { Connection: 'close' });
      discardBody(req);
      resolve({ ok: false });
    }

    function onData(chunk: Buffer): void {
      if (finished) return;
      size += chunk.length;
      if (size > BODY_LIMIT) {
        reject(413);
        return;
      }
      chunks.push(chunk);
    }

    function onEnd(): void {
      if (finished) return;
      finished = true;
      cleanup();
      resolve({ ok: true, buf: Buffer.concat(chunks, size) });
    }

    function onError(): void {
      if (finished) return;
      finished = true;
      cleanup();
      resolve({ ok: false });
    }

    function onAborted(): void {
      if (finished) return;
      finished = true;
      cleanup();
      resolve({ ok: false });
    }

    const declared = req.headers['content-length'];
    if (declared !== undefined) {
      const length = Number(declared);
      if (!Number.isFinite(length) || length < 0) {
        reject(400);
        return;
      }
      if (length > BODY_LIMIT) {
        reject(413);
        return;
      }
    }

    req.on('data', onData);
    req.on('end', onEnd);
    req.on('error', onError);
    req.on('aborted', onAborted);
  });
}

const routes = new Map<string, string>([
  ['/acquire', 'POST'],
  ['/renew', 'POST'],
  ['/release', 'POST'],
  ['/write', 'POST'],
  ['/lease', 'GET'],
]);

async function handle(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
  let url: URL;
  try {
    url = new URL(req.url === undefined ? '/' : req.url, 'http://127.0.0.1');
  } catch (err) {
    sendJson(res, 400, { error: 'bad request' }, { Connection: 'close' });
    discardBody(req);
    return;
  }

  const pathname = url.pathname;
  const expected = routes.get(pathname);
  if (expected === undefined) {
    sendJson(res, 404, { error: 'not found' }, { Connection: 'close' });
    discardBody(req);
    return;
  }
  if (req.method !== expected) {
    sendJson(
      res,
      405,
      { error: 'method not allowed' },
      { Allow: expected, Connection: 'close' },
    );
    discardBody(req);
    return;
  }

  if (expected === 'GET') {
    const declaredLength = req.headers['content-length'];
    if (declaredLength !== undefined) {
      const length = Number(declaredLength);
      if (!Number.isFinite(length) || length < 0) {
        sendJson(res, 400, { error: 'bad request' }, { Connection: 'close' });
        discardBody(req);
        return;
      }
      if (length > BODY_LIMIT) {
        sendJson(res, 413, { error: 'request rejected' }, { Connection: 'close' });
        discardBody(req);
        return;
      }
    }
    discardBody(req);
    const camera = url.searchParams.get('camera');
    if (camera === null || !isName(camera)) {
      sendJson(res, 400, { error: 'bad request' });
      return;
    }
    const decision = await submit(() => decideLease(camera));
    sendJson(res, decision.status, decision.body);
    return;
  }

  const bodyResult = await readBody(req, res);
  if (!bodyResult.ok) return;

  let body: any;
  try {
    body = JSON.parse(bodyResult.buf.toString('utf8'));
  } catch (err) {
    sendJson(res, 400, { error: 'bad request' });
    return;
  }
  if (body === null || typeof body !== 'object' || Array.isArray(body)) {
    sendJson(res, 400, { error: 'bad request' });
    return;
  }

  if (pathname === '/acquire') {
    const camera = body.camera;
    const holder = body.holder;
    const ttlMs = body.ttl_ms;
    if (!isName(camera) || !isName(holder) || !isTtl(ttlMs)) {
      sendJson(res, 400, { error: 'bad request' });
      return;
    }
    const decision = await submit(() => decideAcquire(camera, holder, ttlMs));
    sendJson(res, decision.status, decision.body);
    return;
  }

  if (pathname === '/renew') {
    const camera = body.camera;
    const holder = body.holder;
    const token = body.token;
    const ttlMs = body.ttl_ms;
    if (!isName(camera) || !isName(holder) || !isToken(token) || !isTtl(ttlMs)) {
      sendJson(res, 400, { error: 'bad request' });
      return;
    }
    const decision = await submit(() => decideRenew(camera, holder, token, ttlMs));
    sendJson(res, decision.status, decision.body);
    return;
  }

  if (pathname === '/release') {
    const camera = body.camera;
    const holder = body.holder;
    const token = body.token;
    if (!isName(camera) || !isName(holder) || !isToken(token)) {
      sendJson(res, 400, { error: 'bad request' });
      return;
    }
    const decision = await submit(() => decideRelease(camera, holder, token));
    sendJson(res, decision.status, decision.body);
    return;
  }

  const camera = body.camera;
  const token = body.token;
  if (!isName(camera) || !isToken(token)) {
    sendJson(res, 400, { error: 'bad request' });
    return;
  }
  const decision = await submit(() => decideWrite(camera, token));
  sendJson(res, decision.status, decision.body);
}

// --- startup ---------------------------------------------------------------

const dataDirRaw = process.env.DATA_DIR;
const dataDir =
  dataDirRaw !== undefined && dataDirRaw.length > 0
    ? dataDirRaw
    : path.join(process.cwd(), 'data');
fs.mkdirSync(dataDir, { recursive: true });

const logPath = path.join(dataDir, 'lease.log');
const validEnd = replayLog(logPath);
let fileSize = 0;
try {
  fileSize = fs.statSync(logPath).size;
} catch (err) {
  if (!(err !== null && typeof err === 'object' && err.code === 'ENOENT')) throw err;
}
if (fileSize > validEnd) {
  // Drop a torn tail so later appends can never sit behind an unreadable line.
  fs.truncateSync(logPath, validEnd);
}
const logFd = fs.openSync(logPath, 'a');

const portRaw = process.env.PORT;
let port = 3000;
if (portRaw !== undefined && portRaw.length > 0) {
  const parsed = Number(portRaw);
  if (Number.isInteger(parsed) && parsed >= 0 && parsed <= 65535) port = parsed;
}

const server = http.createServer((req, res) => {
  req.on('error', () => {});
  res.on('error', () => {});
  handle(req, res).catch((err) => {
    try {
      sendJson(res, 500, { error: 'internal' });
    } catch (ignored) {
      // The response is already gone.
    }
    try {
      req.destroy();
    } catch (ignored) {
      // Already destroyed.
    }
  });
});

server.on('clientError', (err, socket) => {
  try {
    if (socket.writable) {
      socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
    } else {
      socket.destroy();
    }
  } catch (ignored) {
    // Socket is already unusable.
  }
});

server.on('error', (err) => {
  console.error('lease: server error', err);
  process.exit(1);
});

server.listen(port, '127.0.0.1');
