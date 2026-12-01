// HTTP front end. Routing, request shape, clock, freshness gating and grants.
import http from 'node:http';
import fs from 'node:fs';
import { decodeUtf8, parseJson } from './json.ts';
import { getKeyMap, keysFresh, lookupUnknownKid, startScheduler } from './jwks.ts';
import { validateToken, keyUsableFor, verifySignature } from './token.ts';

const PORT = Number(process.env.PORT);
const CLOCK_FILE = process.env.CLOCK_FILE;
const MAX_BODY_BYTES = 1024 * 1024;

function readClock(): number | null {
  if (typeof CLOCK_FILE !== 'string' || CLOCK_FILE.length === 0) return null;
  try {
    const raw = fs.readFileSync(CLOCK_FILE, 'utf8');
    const s = raw.trim();
    if (!/^-?[0-9]+$/.test(s)) return null;
    const n = Number(s);
    if (!Number.isFinite(n) || !Number.isInteger(n)) return null;
    return n;
  } catch {
    return null;
  }
}

function sendJson(res: any, status: number, obj: any): void {
  if (res.headersSent || res.writableEnded) return;
  let body: string;
  try {
    body = JSON.stringify(obj);
  } catch {
    body = '{}';
  }
  try {
    res.writeHead(status, {
      'Content-Type': 'application/json',
      'Content-Length': Buffer.byteLength(body),
    });
    res.end(body);
  } catch {
    try { res.destroy(); } catch { /* ignore */ }
  }
}

async function processCheck(bodyBuf: Buffer): Promise<{ status: number; body: any }> {
  let text: string;
  try {
    text = decodeUtf8(bodyBuf);
  } catch {
    return { status: 400, body: {} };
  }

  let body: any;
  try {
    body = parseJson(text);
  } catch {
    return { status: 400, body: {} };
  }

  if (!(body instanceof Map) || body.size !== 3) return { status: 400, body: {} };
  const token = body.get('token');
  const action = body.get('action');
  const camera = body.get('camera');
  if (typeof token !== 'string' || typeof action !== 'string' || typeof camera !== 'string') {
    return { status: 400, body: {} };
  }

  const now = readClock();
  if (now === null) return { status: 503, body: {} };
  if (!keysFresh()) return { status: 503, body: {} };

  const t = validateToken(token, now);
  if (t === null) return { status: 401, body: {} };

  let km = getKeyMap();
  let rec = km.get(t.kid);
  if (!km.has(t.kid)) {
    await lookupUnknownKid(t.kid);
    if (!keysFresh()) return { status: 503, body: {} };
    km = getKeyMap();
    rec = km.get(t.kid);
  }

  if (rec === undefined || rec === null) return { status: 401, body: {} };
  if (!keyUsableFor(rec, t.alg)) return { status: 401, body: {} };
  if (!verifySignature(rec, t.alg, t.signingInput, t.signature)) return { status: 401, body: {} };

  for (const g of t.grants) {
    if (g.get('action') === action && (g.get('camera') === camera || g.get('camera') === '*')) {
      return { status: 200, body: { sub: t.sub } };
    }
  }
  return { status: 403, body: {} };
}

function handleRequest(req: any, res: any): void {
  req.on('error', () => { /* client went away */ });
  res.on('error', () => { /* client went away */ });

  let pathname: string;
  try {
    pathname = new URL(req.url || '/', 'http://127.0.0.1').pathname;
  } catch {
    pathname = '/';
  }

  if (pathname !== '/check') {
    req.resume();
    sendJson(res, 404, {});
    return;
  }

  if (req.method !== 'POST') {
    req.resume();
    res.setHeader('Allow', 'POST');
    sendJson(res, 405, {});
    return;
  }

  let total = 0;
  let tooLarge = false;
  const chunks: Buffer[] = [];

  req.on('data', (chunk: Buffer) => {
    total += chunk.length;
    if (total > MAX_BODY_BYTES) {
      tooLarge = true;
      if (chunks.length > 0) chunks.length = 0;
    } else if (!tooLarge) {
      chunks.push(chunk);
    }
  });

  req.on('end', () => {
    if (tooLarge) {
      sendJson(res, 400, {});
      return;
    }
    processCheck(Buffer.concat(chunks)).then(
      (result) => sendJson(res, result.status, result.body),
      () => sendJson(res, 503, {})
    );
  });

  req.on('error', () => { /* client went away */ });
}

const server = http.createServer(handleRequest);
server.headersTimeout = 10000;
server.requestTimeout = 15000;
server.keepAliveTimeout = 5000;

const listenPort = Number.isInteger(PORT) && PORT >= 0 && PORT <= 65535 ? PORT : 8080;
server.listen(listenPort, '127.0.0.1');

// Fetch keys in the background; listening never waits for the key server.
startScheduler();
