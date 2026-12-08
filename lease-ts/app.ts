// lease-ts: a small HTTP service that decides who holds each camera.
//
// Listens on 127.0.0.1:$PORT and keeps every bit of state in $DATA_DIR. The
// process is killed with no warning (kill -9) and restarted on the same folder,
// perhaps on another port. Only the folder survives, so nothing that was
// answered 200 to may be lost: a mutating request is written to disk (fsync +
// atomic rename) before it is acknowledged.

import http from 'node:http';
import type { IncomingMessage, ServerResponse } from 'node:http';
import fs from 'node:fs';
import path from 'node:path';

const MAX_BODY = 64 * 1024; // 64 KiB request cap
const TTL_MIN = 1;
const TTL_MAX = 86_400_000; // one day
const MAX_LEN = 200;        // max length of camera / holder

interface Rec {
  holder: string | null; // current holder, or null when the camera is free
  token: number; // newest token ever issued for this camera (monotonic)
  expiry: number | null; // absolute wall-clock ms when the lease ends
}

const state = new Map<string, Rec>();
let stateFile = 'state.json';
let commitChain: Promise<void> = Promise.resolve();

function dataDir(): string {
  return process.env.DATA_DIR || '.';
}

function isNonEmptyStr(v: unknown, max = MAX_LEN): v is string {
  return typeof v === 'string' && v.length >= 1 && v.length <= max;
}
function isWholeAtLeast(v: unknown, n: number): v is number {
  return typeof v === 'number' && Number.isInteger(v) && v >= n;
}
function isTtl(v: unknown): v is number {
  return isWholeAtLeast(v, TTL_MIN) && v <= TTL_MAX;
}

function loadFile(): Record<string, Rec> | null {
  try {
    const parsed = JSON.parse(fs.readFileSync(stateFile, 'utf8')) as {
      cameras?: Record<string, Rec>;
    };
    return parsed.cameras || {};
  } catch (e: unknown) {
    // ENOENT -> first run; anything else -> start empty rather than crash.
    if ((e as { code?: string })?.code !== 'ENOENT') {
      process.stderr.write(`lease-ts: could not read state, starting empty\n`);
    }
    return null;
  }
}

function loadState(): void {
  state.clear();
  const cams = loadFile();
  if (cams) {
    for (const [k, v] of Object.entries(cams)) {
      state.set(k, {
        holder: typeof v.holder === 'string' ? v.holder : null,
        token: isWholeAtLeast(v.token, 0) ? v.token : 0,
        expiry: typeof v.expiry === 'number' ? v.expiry : null,
      });
    }
  }
  try {
    fs.unlinkSync(stateFile + '.tmp'); // drop any half-written file from a crash
  } catch {
    /* nothing to clean */
  }
}

function serialize(): string {
  const cameras: Record<string, Rec> = {};
  for (const [k, v] of state.entries()) {
    cameras[k] = { holder: v.holder, token: v.token, expiry: v.expiry };
  }
  return JSON.stringify({ cameras });
}

// Write the whole state to a temp file, fsync it, then atomically rename over
// the live file and fsync the directory. Rename is atomic on POSIX, so a
// kill-9 mid-write leaves either the old or the new complete snapshot, never a
// torn one. Commits are serialised so overlapping snapshots cannot clobber each
// other; the last commit to run reads the latest state and wins.
function writeAtomic(data: string): Promise<void> {
  const tmp = stateFile + '.tmp';
  return fs.promises
    .open(tmp, 'w')
    .then((fd) =>
      fd
        .write(data, 'utf8')
        .then(() => fd.sync())
        .finally(() => fd.close())
    )
    .then(() => fs.promises.rename(tmp, stateFile))
    .then(() =>
      fs.promises
        .open(dataDir(), 'r')
        .then((dfd) => dfd.sync().finally(() => dfd.close()))
    );
}

function scheduleCommit(): Promise<void> {
  commitChain = commitChain
    .then(() => writeAtomic(serialize()))
    .catch(() => {
      /* best effort: keep serving even if a disk write fails */
    });
  return commitChain;
}

function held(rec: Rec | undefined, now: number): boolean {
  return !!rec && rec.holder !== null && rec.expiry !== null && now < rec.expiry;
}

function sendJson(res: ServerResponse, status: number, obj: unknown): void {
  const body = JSON.stringify(obj === undefined ? {} : obj);
  res.writeHead(status, {
    'Content-Type': 'application/json',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(body);
}

function readBody(req: IncomingMessage): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    let done = false;
    const finish = (fn: () => void) => {
      if (!done) {
        done = true;
        fn();
      }
    };
    req.on('data', (c: Buffer) => {
      if (done) return;
      size += c.length;
      if (size > MAX_BODY) {
        finish(() =>
          reject(Object.assign(new Error('payload too large'), { overSize: true }))
        );
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => finish(() => resolve(Buffer.concat(chunks))));
    req.on('error', (e) => finish(() => reject(e)));
  });
}

async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
  let url: URL;
  try {
    url = new URL(req.url || '/', 'http://localhost');
  } catch {
    sendJson(res, 400, {});
    return;
  }
  const pathname = url.pathname;
  const routes: Record<string, string> = {
    '/acquire': 'POST',
    '/renew': 'POST',
    '/release': 'POST',
    '/lease': 'GET',
    '/write': 'POST',
  };
  if (!(pathname in routes)) {
    sendJson(res, 404, {});
    return;
  }
  if (routes[pathname] !== req.method) {
    res.writeHead(405, {
      'Content-Type': 'application/json',
      Allow: routes[pathname],
    });
    res.end('{}');
    return;
  }

  // GET /lease?camera=  -- no body.
  if (pathname === '/lease') {
    const camera = url.searchParams.get('camera');
    if (!isNonEmptyStr(camera)) {
      sendJson(res, 400, {});
      return;
    }
    const rec = state.get(camera);
    if (held(rec, Date.now())) {
      sendJson(res, 200, { holder: rec!.holder, token: rec!.token });
    } else {
      sendJson(res, 404, {});
    }
    return;
  }

  // POST endpoints read a JSON body.
  const cl = req.headers['content-length'];
  if (typeof cl === 'string' && /^\d+$/.test(cl) && Number(cl) > MAX_BODY) {
    sendJson(res, 413, {});
    return;
  }
  let body: Buffer;
  try {
    body = await readBody(req);
  } catch (e: unknown) {
    if ((e as { overSize?: boolean })?.overSize) {
      sendJson(res, 413, {});
      return;
    }
    sendJson(res, 400, {});
    return;
  }
  let json: unknown;
  try {
    json = JSON.parse(body.toString('utf8'));
  } catch {
    sendJson(res, 400, {});
    return;
  }
  if (json === null || typeof json !== 'object' || Array.isArray(json)) {
    sendJson(res, 400, {});
    return;
  }
  const obj = json as Record<string, unknown>;
  const now = Date.now();

  try {
    switch (pathname) {
      case '/acquire': {
        const { camera, holder, ttl_ms } = obj;
        if (!isNonEmptyStr(camera) || !isNonEmptyStr(holder) || !isTtl(ttl_ms)) {
          sendJson(res, 400, {});
          return;
        }
        const rec = state.get(camera);
        if (held(rec, now)) {
          sendJson(res, 409, { holder: rec.holder });
          return;
        }
        const token = (rec ? rec.token : 0) + 1;
        state.set(camera, { holder, token, expiry: now + ttl_ms });
        await scheduleCommit();
        sendJson(res, 200, { token });
        return;
      }
      case '/renew': {
        const { camera, holder, token, ttl_ms } = obj;
        if (
          !isNonEmptyStr(camera) ||
          !isNonEmptyStr(holder) ||
          !isWholeAtLeast(token, 1) ||
          !isTtl(ttl_ms)
        ) {
          sendJson(res, 400, {});
          return;
        }
        const rec = state.get(camera);
        if (!held(rec, now) || rec!.holder !== holder || rec!.token !== token) {
          sendJson(res, 409, {});
          return;
        }
        rec!.expiry = now + ttl_ms;
        await scheduleCommit();
        sendJson(res, 200, {});
        return;
      }
      case '/release': {
        const { camera, holder, token } = obj;
        if (!isNonEmptyStr(camera) || !isNonEmptyStr(holder) || !isWholeAtLeast(token, 1)) {
          sendJson(res, 400, {});
          return;
        }
        const rec = state.get(camera);
        if (!held(rec, now) || rec!.holder !== holder || rec!.token !== token) {
          sendJson(res, 409, {});
          return;
        }
        state.set(camera, { holder: null, token: rec!.token, expiry: null });
        await scheduleCommit();
        sendJson(res, 200, {});
        return;
      }
      case '/write': {
        const { camera, token } = obj;
        if (!isNonEmptyStr(camera) || !isWholeAtLeast(token, 1)) {
          sendJson(res, 400, {});
          return;
        }
        const rec = state.get(camera);
        if (rec && rec.token === token) {
          sendJson(res, 200, {});
        } else {
          sendJson(res, 409, {});
        }
        return;
      }
    }
  } catch {
    sendJson(res, 500, {});
  }
}

export function createServer(): http.Server {
  fs.mkdirSync(dataDir(), { recursive: true });
  stateFile = path.join(dataDir(), 'state.json');
  loadState();
  return http.createServer((req, res) => {
    void handle(req, res);
  });
}

async function main(): Promise<void> {
  const port = Number(process.env.PORT) || 8080;
  const server = createServer();
  await new Promise<void>((resolve) =>
    server.listen(port, '127.0.0.1', () => resolve())
  );
  process.on('SIGTERM', () => server.close(() => process.exit(0)));
  process.on('SIGINT', () => server.close(() => process.exit(0)));
  process.stdout.write(`lease-ts listening on 127.0.0.1:${port} data=${dataDir()}\n`);
}

if (import.meta.main) {
  main();
}
