import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';

const PORT = Number(process.env.PORT ?? 3000);
const DATA_DIR = process.env.DATA_DIR ?? '.';
const MAX_BODY = 64 * 1024; // 64 KiB
const MAX_TTL = 86_400_000;
const MAX_STR = 200;
const POST_PATHS = new Set(['/acquire', '/renew', '/release', '/write']);

interface Lease {
  holder: string;
  token: number;
  expiry: number; // absolute epoch ms; a lease is live iff expiry > Date.now()
}

// Authoritative in-memory state, rebuilt from the on-disk log at startup.
const leases = new Map<string, Lease>();
const maxToken = new Map<string, number>(); // newest token EVER issued per camera

fs.mkdirSync(DATA_DIR, { recursive: true });
const logPath = path.join(DATA_DIR, 'leases.jsonl');
const logFd = fs.openSync(logPath, 'a');

function apply(rec: any): void {
  if (!rec || typeof rec.c !== 'string' || !Number.isInteger(rec.t)) return;
  const t: number = rec.t;
  if ((rec.op === 'a' || rec.op === 'r') && typeof rec.h === 'string' && Number.isInteger(rec.x)) {
    maxToken.set(rec.c, Math.max(maxToken.get(rec.c) ?? 0, t));
    if (rec.op === 'a') {
      leases.set(rec.c, { holder: rec.h, token: t, expiry: rec.x });
    } else {
      const cur = leases.get(rec.c);
      if (cur && cur.token === t) cur.expiry = rec.x;
    }
  } else if (rec.op === 'x') {
    const cur = leases.get(rec.c);
    if (cur && cur.token === t) leases.delete(rec.c);
  }
}

function replay(): void {
  let raw: string;
  try {
    raw = fs.readFileSync(logPath, 'utf8');
  } catch {
    return;
  }
  const lines = raw.split('\n');
  lines.pop(); // drop "" after last "\n" and any partial trailing line
  for (const line of lines) {
    if (!line) continue;
    let rec: unknown;
    try {
      rec = JSON.parse(line);
    } catch {
      continue;
    }
    apply(rec);
  }
}

// One write+fdatasync per state change, serialized so log order is exact.
// Responses are sent only after fdatasync returns, so a 200 is never lost.
let tail: Promise<unknown> = Promise.resolve();
function persist(rec: Record<string, unknown>): Promise<void> {
  const buf = Buffer.from(JSON.stringify(rec) + '\n', 'utf8');
  const p = tail.then(
    () =>
      new Promise<void>((resolve, reject) => {
        fs.write(logFd, buf, 0, buf.length, (err) => {
          if (err) {
            reject(err);
            return;
          }
          fs.fdatasync(logFd, (e) => (e ? reject(e) : resolve()));
        });
      }),
  );
  tail = p.catch(() => undefined);
  return p;
}

const isStr = (v: unknown): v is string =>
  typeof v === 'string' && v.length > 0 && v.length <= MAX_STR;
const isToken = (v: unknown): v is number =>
  typeof v === 'number' && Number.isInteger(v) && v >= 1;
const isTtl = (v: unknown): v is number => isToken(v) && v <= MAX_TTL;

function send(res: http.ServerResponse, status: number, obj: unknown): void {
  if (res.headersSent || res.writableEnded || res.destroyed) return;
  const body = JSON.stringify(obj ?? {});
  res.writeHead(status, {
    'content-type': 'application/json',
    'content-length': Buffer.byteLength(body),
  });
  res.end(body);
}

interface Body {
  status: number; // 200 = parsed ok; 400/413 = reject with this status
  value: any;
}

function readJson(req: http.IncomingMessage): Promise<Body> {
  return new Promise((resolve) => {
    let settled = false;
    const done = (b: Body) => {
      if (!settled) {
        settled = true;
        resolve(b);
      }
    };
    const cl = Number(req.headers['content-length']);
    if (Number.isFinite(cl) && cl > MAX_BODY) {
      done({ status: 413, value: null });
      return;
    }
    const chunks: Buffer[] = [];
    let size = 0;
    req.on('data', (ch: Buffer) => {
      size += ch.length;
      if (size > MAX_BODY) {
        chunks.length = 0;
        done({ status: 413, value: null });
        return;
      }
      chunks.push(ch);
    });
    req.on('end', () => {
      try {
        const value = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
          done({ status: 200, value });
        } else {
          done({ status: 400, value: null });
        }
      } catch {
        done({ status: 400, value: null });
      }
    });
    req.on('aborted', () => done({ status: 400, value: null }));
    req.on('error', () => done({ status: 400, value: null }));
  });
}

async function handle(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
  const url = new URL(req.url ?? '/', 'http://127.0.0.1');
  const p = url.pathname;
  const method = req.method ?? 'GET';

  if (p === '/lease') {
    if (method !== 'GET') return send(res, 405, {});
    const cam = url.searchParams.get('camera');
    if (!isStr(cam)) return send(res, 400, {});
    const cur = leases.get(cam);
    if (cur && cur.expiry > Date.now()) {
      return send(res, 200, { holder: cur.holder, token: cur.token });
    }
    return send(res, 404, {});
  }

  if (!POST_PATHS.has(p)) return send(res, 404, {});
  if (method !== 'POST') return send(res, 405, {});

  const b = await readJson(req);
  if (b.status !== 200) {
    send(res, b.status, {});
    req.socket?.end();
    return;
  }
  const v = b.value;

  if (p === '/acquire') {
    if (!isStr(v.camera) || !isStr(v.holder) || !isTtl(v.ttl_ms)) {
      return send(res, 400, {});
    }
    const now = Date.now();
    const cur = leases.get(v.camera);
    // Check and set happen with no await between them, so exactly one of any
    // number of simultaneous acquires wins.
    if (cur && cur.expiry > now) return send(res, 409, { holder: cur.holder });
    const token = (maxToken.get(v.camera) ?? 0) + 1;
    const expiry = now + v.ttl_ms;
    leases.set(v.camera, { holder: v.holder, token, expiry });
    maxToken.set(v.camera, token);
    try {
      await persist({ op: 'a', c: v.camera, h: v.holder, t: token, x: expiry });
    } catch {
      return send(res, 500, {});
    }
    return send(res, 200, { token });
  }

  if (p === '/renew') {
    if (!isStr(v.camera) || !isStr(v.holder) || !isToken(v.token) || !isTtl(v.ttl_ms)) {
      return send(res, 400, {});
    }
    const cur = leases.get(v.camera);
    if (!cur || cur.holder !== v.holder || cur.token !== v.token || cur.expiry <= Date.now()) {
      return send(res, 409, {});
    }
    const expiry = Date.now() + v.ttl_ms;
    cur.expiry = expiry;
    try {
      await persist({ op: 'r', c: v.camera, h: v.holder, t: v.token, x: expiry });
    } catch {
      return send(res, 500, {});
    }
    return send(res, 200, {});
  }

  if (p === '/release') {
    if (!isStr(v.camera) || !isStr(v.holder) || !isToken(v.token)) {
      return send(res, 400, {});
    }
    const cur = leases.get(v.camera);
    if (!cur || cur.holder !== v.holder || cur.token !== v.token || cur.expiry <= Date.now()) {
      return send(res, 409, {});
    }
    leases.delete(v.camera);
    try {
      await persist({ op: 'x', c: v.camera, t: v.token });
    } catch {
      return send(res, 500, {});
    }
    return send(res, 200, {});
  }

  // /write
  if (!isStr(v.camera) || !isToken(v.token)) return send(res, 400, {});
  if (maxToken.get(v.camera) === v.token) return send(res, 200, {});
  return send(res, 409, {});
}

replay();

const server = http.createServer((req, res) => {
  handle(req, res).catch(() => send(res, 500, {}));
});

server.listen(PORT, '127.0.0.1');
