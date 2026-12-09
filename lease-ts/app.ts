// Lease service: decides who holds each camera. Node 24, types stripped.
import http from 'node:http';
import fsp from 'node:fs/promises';
import type { FileHandle } from 'node:fs/promises';
import path from 'node:path';

const MAX_BODY = 64 * 1024; // 64 KiB
const MAX_STR = 200;
const MAX_TTL = 86_400_000;

type Camera = {
  holder: string | null;
  token: number; // token of the current lease (0 if none ever held)
  expires_at: number; // absolute wall-clock ms; held iff holder set and now < expires_at
  max: number; // newest token ever issued for this camera
};

const state = new Map<string, Camera>();

function getCamera(name: string): Camera {
  let c = state.get(name);
  if (!c) {
    c = { holder: null, token: 0, expires_at: 0, max: 0 };
    state.set(name, c);
  }
  return c;
}

function held(c: Camera | undefined, now: number): boolean {
  return c !== undefined && c.holder !== null && now < c.expires_at;
}

// ---- validation -------------------------------------------------------------

function isStr(v: unknown): v is string {
  return typeof v === 'string' && v.length >= 1 && [...v].length <= MAX_STR;
}

function isIntIn(v: unknown, min: number, max: number): v is number {
  return typeof v === 'number' && Number.isInteger(v) && v >= min && v <= max;
}

function isToken(v: unknown): v is number {
  return typeof v === 'number' && Number.isInteger(v) && v >= 1;
}

// ---- journal ----------------------------------------------------------------
// Append-only JSON-lines log of the post-change state of the camera touched by
// each operation answered 200. Durable (fsync) before the response is sent.

let journal: FileHandle | null = null;
type Pending = { line: string; resolve: () => void; reject: (e: unknown) => void };
const pending: Pending[] = [];
let flushing = false;

async function openJournal(dir: string): Promise<void> {
  await fsp.mkdir(dir, { recursive: true });
  const file = path.join(dir, 'leases.log');
  journal = await fsp.open(file, 'a');
  await journal.sync();
  try {
    const dh = await fsp.open(dir, 'r');
    try {
      await dh.sync();
    } finally {
      await dh.close();
    }
  } catch {
    // some filesystems reject fsync on directories; file fsync still applies
  }
  let text = '';
  try {
    text = await fsp.readFile(file, 'utf8');
  } catch {
    text = '';
  }
  const nl = text.lastIndexOf('\n');
  const complete = nl === -1 ? '' : text.slice(0, nl); // drop torn trailing write
  for (const line of complete.split('\n')) {
    if (line.length === 0) continue;
    let e: Record<string, unknown>;
    try {
      e = JSON.parse(line) as Record<string, unknown>;
    } catch {
      continue;
    }
    if (e === null || typeof e.c !== 'string') continue;
    state.set(e.c, {
      holder: typeof e.h === 'string' ? e.h : null,
      token: typeof e.t === 'number' && Number.isInteger(e.t) && e.t >= 0 ? e.t : 0,
      expires_at: typeof e.x === 'number' && Number.isFinite(e.x) ? e.x : 0,
      max: typeof e.m === 'number' && Number.isInteger(e.m) && e.m >= 0 ? e.m : 0,
    });
  }
}

function persist(name: string, c: Camera): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    pending.push({
      line: JSON.stringify({ c: name, h: c.holder, t: c.token, x: c.expires_at, m: c.max }) + '\n',
      resolve,
      reject,
    });
    if (!flushing) {
      flushing = true;
      void flush();
    }
  });
}

async function flush(): Promise<void> {
  try {
    while (pending.length > 0) {
      const batch = pending.splice(0, pending.length);
      try {
        for (const b of batch) await journal!.write(b.line);
        await journal!.sync(); // one fsync covers the whole batch
        for (const b of batch) b.resolve();
      } catch (e) {
        for (const b of batch) b.reject(e);
      }
    }
  } finally {
    flushing = false;
  }
}

// ---- http -------------------------------------------------------------------

function sendJson(res: http.ServerResponse, code: number, obj: unknown, extra: http.OutgoingHttpHeaders = {}): void {
  const body = JSON.stringify(obj);
  res.writeHead(code, {
    'Content-Type': 'application/json',
    'Content-Length': Buffer.byteLength(body),
    ...extra,
  });
  res.end(body);
}

type BodyResult = { ok: true; json: unknown } | { ok: false; code: number };

function readBody(req: http.IncomingMessage): Promise<BodyResult> {
  return new Promise<BodyResult>((resolve) => {
    const cl = req.headers['content-length'];
    if (typeof cl === 'string' && /^\d+$/.test(cl) && Number(cl) > MAX_BODY) {
      req.resume(); // drain so the client can read our answer
      resolve({ ok: false, code: 413 });
      return;
    }
    const chunks: Buffer[] = [];
    let size = 0;
    let settled = false;
    const fail = (code: number): void => {
      if (!settled) {
        settled = true;
        req.resume();
        resolve({ ok: false, code });
      }
    };
    req.on('data', (c: Buffer) => {
      if (settled) return;
      size += c.length;
      if (size > MAX_BODY) return fail(413);
      chunks.push(c);
    });
    req.on('end', () => {
      if (settled) return;
      settled = true;
      try {
        resolve({ ok: true, json: JSON.parse(Buffer.concat(chunks).toString('utf8')) });
      } catch {
        resolve({ ok: false, code: 400 });
      }
    });
    req.on('error', () => fail(400));
  });
}

const ROUTES: Record<string, string | undefined> = {
  '/acquire': 'POST',
  '/renew': 'POST',
  '/release': 'POST',
  '/write': 'POST',
  '/lease': 'GET',
};

async function handle(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
  let pathname: string;
  let params: URLSearchParams;
  try {
    const u = new URL(req.url ?? '/', 'http://127.0.0.1');
    pathname = u.pathname;
    params = u.searchParams;
  } catch {
    req.resume();
    return sendJson(res, 400, { error: 'bad url' });
  }
  const want = ROUTES[pathname];
  if (want === undefined) {
    req.resume();
    return sendJson(res, 404, { error: 'not found' });
  }
  if (req.method !== want) {
    req.resume();
    return sendJson(res, 405, { error: 'method not allowed' }, { Allow: want });
  }

  // GET /lease?camera=
  if (pathname === '/lease') {
    const cam = params.get('camera');
    if (cam === null || !isStr(cam)) return sendJson(res, 400, { error: 'bad camera' });
    const c = state.get(cam);
    if (held(c, Date.now())) return sendJson(res, 200, { holder: c!.holder, token: c!.token });
    return sendJson(res, 404, { error: 'not held' });
  }

  const body = await readBody(req);
  if (!body.ok) {
    return sendJson(res, body.code, { error: body.code === 413 ? 'body too large' : 'bad json' });
  }
  const b = body.json as Record<string, unknown> | null;
  if (b === null || typeof b !== 'object' || Array.isArray(b)) {
    return sendJson(res, 400, { error: 'bad body' });
  }

  if (pathname === '/acquire') {
    const { camera, holder, ttl_ms } = b;
    if (!isStr(camera) || !isStr(holder) || !isIntIn(ttl_ms, 1, MAX_TTL)) {
      return sendJson(res, 400, { error: 'bad request' });
    }
    const c = getCamera(camera);
    const now = Date.now();
    if (held(c, now)) return sendJson(res, 409, { holder: c.holder });
    const prev = { ...c };
    const token = c.max + 1;
    c.max = token;
    c.token = token;
    c.holder = holder;
    c.expires_at = now + ttl_ms;
    try {
      await persist(camera, c);
    } catch {
      Object.assign(c, prev);
      return sendJson(res, 500, { error: 'storage failure' });
    }
    return sendJson(res, 200, { token });
  }

  if (pathname === '/renew') {
    const { camera, holder, token, ttl_ms } = b;
    if (!isStr(camera) || !isStr(holder) || !isToken(token) || !isIntIn(ttl_ms, 1, MAX_TTL)) {
      return sendJson(res, 400, { error: 'bad request' });
    }
    const c = state.get(camera);
    const now = Date.now();
    if (!(c !== undefined && c.holder === holder && c.token === token && now < c.expires_at)) {
      return sendJson(res, 409, { error: 'not the current lease' });
    }
    const prev = { ...c };
    c.expires_at = now + ttl_ms;
    try {
      await persist(camera, c);
    } catch {
      Object.assign(c, prev);
      return sendJson(res, 500, { error: 'storage failure' });
    }
    return sendJson(res, 200, {});
  }

  if (pathname === '/release') {
    const { camera, holder, token } = b;
    if (!isStr(camera) || !isStr(holder) || !isToken(token)) {
      return sendJson(res, 400, { error: 'bad request' });
    }
    const c = state.get(camera);
    const now = Date.now();
    if (!(c !== undefined && c.holder === holder && c.token === token && now < c.expires_at)) {
      return sendJson(res, 409, { error: 'not the current lease' });
    }
    const prev = { ...c };
    c.holder = null;
    c.expires_at = 0;
    try {
      await persist(camera, c);
    } catch {
      Object.assign(c, prev);
      return sendJson(res, 500, { error: 'storage failure' });
    }
    return sendJson(res, 200, {});
  }

  // POST /write {camera, token, seq}  (seq may be ignored)
  const { camera, token } = b;
  if (!isStr(camera) || !isToken(token)) {
    return sendJson(res, 400, { error: 'bad request' });
  }
  const c = state.get(camera);
  if (c !== undefined && c.max >= 1 && token === c.max) return sendJson(res, 200, {});
  return sendJson(res, 409, { error: 'not the newest token' });
}

async function main(): Promise<void> {
  const portStr = process.env.PORT;
  const dir = process.env.DATA_DIR;
  if (portStr === undefined || dir === undefined) {
    console.error('PORT and DATA_DIR must be set');
    process.exit(1);
  }
  const port = Number(portStr);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    console.error('PORT must be a valid port number');
    process.exit(1);
  }
  await openJournal(dir);
  const server = http.createServer((req, res) => {
    handle(req, res).catch(() => {
      if (!res.headersSent) sendJson(res, 500, { error: 'internal' });
      else res.destroy();
    });
  });
  server.on('clientError', (_err, socket) => {
    socket.destroy();
  });
  server.listen(port, '127.0.0.1', () => {
    console.log(`listening on 127.0.0.1:${port}`);
  });
}

main().catch((e: unknown) => {
  console.error(e);
  process.exit(1);
});
