import * as http from 'node:http';
import * as https from 'node:https';
import * as crypto from 'node:crypto';
import { readFile } from 'node:fs/promises';

const PORT = Number(process.env.PORT);
const ISSUER = process.env.ISSUER;
const AUDIENCE = process.env.AUDIENCE;
const JWKS_URL = process.env.JWKS_URL;
const CLOCK_FILE = process.env.CLOCK_FILE;

const MAX_TOKEN = 8192;
const MAX_JWKS = 256 * 1024;
const MAX_BODY = 1024 * 1024;
const FETCH_TIMEOUT = 2000;
const REFRESH_MS = 5000;
const RETRY_MS = 1000;
const STALE_MS = 20000;
const UNKNOWN_FETCH_MS = 1000;

type KeyEntry = {
  kid: string;
  kty: string;
  alg: string | null;
  use: string | null;
  key: any;
  ok: boolean;
};

let keyMap: Map<string, KeyEntry[]> = new Map();
let hasSuccess = false;
let lastSuccess = 0;
let lastUnknownFetch = -Infinity;
let inFlight: Promise<boolean> | null = null;
let timer: any = null;

function hasOwn(o: any, k: string): boolean {
  return Object.prototype.hasOwnProperty.call(o, k);
}

function isObj(v: any): boolean {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function isTimeNum(v: any): boolean {
  return typeof v === 'number' && Number.isFinite(v) && v >= 0;
}

function decodeUtf8(buf: Buffer): string {
  return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(buf);
}

// Strict JSON parser. Objects use a null prototype; duplicate names at any
// depth are rejected, as are all syntax forms outside RFC 8259.
function parseJsonStrict(text: string): any {
  let i = 0;
  const n = text.length;

  function fail(): never {
    throw new Error('json');
  }

  function ws(): void {
    while (i < n) {
      const c = text.charCodeAt(i);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) i++;
      else break;
    }
  }

  function value(): any {
    ws();
    if (i >= n) fail();
    const c = text.charCodeAt(i);
    if (c === 0x7b) return obj();
    if (c === 0x5b) return arr();
    if (c === 0x22) return str();
    if (c === 0x74) { word('true'); return true; }
    if (c === 0x66) { word('false'); return false; }
    if (c === 0x6e) { word('null'); return null; }
    if (c === 0x2d || (c >= 0x30 && c <= 0x39)) return num();
    return fail();
  }

  function word(w: string): void {
    if (!text.startsWith(w, i)) fail();
    i += w.length;
  }

  function obj(): any {
    i++;
    const o = Object.create(null);
    const seen = new Set();
    ws();
    if (i < n && text.charCodeAt(i) === 0x7d) { i++; return o; }
    while (true) {
      ws();
      if (i >= n || text.charCodeAt(i) !== 0x22) fail();
      const k = str();
      if (seen.has(k)) fail();
      seen.add(k);
      ws();
      if (i >= n || text.charCodeAt(i) !== 0x3a) fail();
      i++;
      const v = value();
      Object.defineProperty(o, k, { value: v, enumerable: true, writable: true, configurable: true });
      ws();
      if (i >= n) fail();
      const c = text.charCodeAt(i);
      if (c === 0x2c) { i++; continue; }
      if (c === 0x7d) { i++; return o; }
      fail();
    }
  }

  function arr(): any[] {
    i++;
    const a: any[] = [];
    ws();
    if (i < n && text.charCodeAt(i) === 0x5d) { i++; return a; }
    while (true) {
      a.push(value());
      ws();
      if (i >= n) fail();
      const c = text.charCodeAt(i);
      if (c === 0x2c) { i++; continue; }
      if (c === 0x5d) { i++; return a; }
      fail();
    }
  }

  function str(): string {
    i++;
    let out = '';
    while (true) {
      if (i >= n) fail();
      const c = text.charCodeAt(i);
      if (c === 0x22) { i++; return out; }
      if (c === 0x5c) {
        i++;
        if (i >= n) fail();
        const e = text.charCodeAt(i);
        i++;
        if (e === 0x22) out += '"';
        else if (e === 0x5c) out += '\\';
        else if (e === 0x2f) out += '/';
        else if (e === 0x62) out += '\b';
        else if (e === 0x66) out += '\f';
        else if (e === 0x6e) out += '\n';
        else if (e === 0x72) out += '\r';
        else if (e === 0x74) out += '\t';
        else if (e === 0x75) {
          if (i + 4 > n) fail();
          const h = text.slice(i, i + 4);
          if (!/^[0-9a-fA-F]{4}$/.test(h)) fail();
          out += String.fromCharCode(parseInt(h, 16));
          i += 4;
        } else fail();
      } else if (c < 0x20) {
        fail();
      } else {
        out += text[i];
        i++;
      }
    }
  }

  function num(): number {
    const start = i;
    if (text.charCodeAt(i) === 0x2d) i++;
    if (i >= n) fail();
    let c = text.charCodeAt(i);
    if (c === 0x30) {
      i++;
      if (i < n) {
        c = text.charCodeAt(i);
        if (c >= 0x30 && c <= 0x39) fail();
      }
    } else if (c >= 0x31 && c <= 0x39) {
      i++;
      while (i < n) {
        c = text.charCodeAt(i);
        if (c >= 0x30 && c <= 0x39) i++;
        else break;
      }
    } else {
      fail();
    }
    if (i < n && text.charCodeAt(i) === 0x2e) {
      i++;
      if (i >= n) fail();
      c = text.charCodeAt(i);
      if (!(c >= 0x30 && c <= 0x39)) fail();
      while (i < n) {
        c = text.charCodeAt(i);
        if (c >= 0x30 && c <= 0x39) i++;
        else break;
      }
    }
    if (i < n) {
      c = text.charCodeAt(i);
      if (c === 0x65 || c === 0x45) {
        i++;
        if (i < n) {
          c = text.charCodeAt(i);
          if (c === 0x2b || c === 0x2d) i++;
        }
        if (i >= n) fail();
        c = text.charCodeAt(i);
        if (!(c >= 0x30 && c <= 0x39)) fail();
        while (i < n) {
          c = text.charCodeAt(i);
          if (c >= 0x30 && c <= 0x39) i++;
          else break;
        }
      }
    }
    return Number(text.slice(start, i));
  }

  const v = value();
  ws();
  if (i !== n) fail();
  return v;
}

function b64val(code: number): number {
  if (code >= 0x41 && code <= 0x5a) return code - 0x41;
  if (code >= 0x61 && code <= 0x7a) return code - 0x61 + 26;
  if (code >= 0x30 && code <= 0x39) return code - 0x30 + 52;
  if (code === 0x2d) return 62;
  if (code === 0x5f) return 63;
  throw new Error('b64');
}

// Canonical, unpadded base64url only: no other characters, no padding, and
// unused trailing bits must be zero.
function b64urlToBuf(s: string): Buffer {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new Error('b64');
  const len = s.length;
  if (len % 4 === 1) throw new Error('b64');
  if (len % 4 === 2) {
    if ((b64val(s.charCodeAt(len - 1)) & 0x0f) !== 0) throw new Error('b64');
  } else if (len % 4 === 3) {
    if ((b64val(s.charCodeAt(len - 1)) & 0x03) !== 0) throw new Error('b64');
  }
  return Buffer.from(s, 'base64url');
}

function jwkDecode(s: any): Buffer | null {
  if (typeof s !== 'string' || s.length === 0) return null;
  if (!/^[A-Za-z0-9_-]+$/.test(s)) return null;
  if (s.length % 4 === 1) return null;
  try {
    return Buffer.from(s, 'base64url');
  } catch {
    return null;
  }
}

function bitLength(buf: Buffer): number {
  let i = 0;
  while (i < buf.length && buf[i] === 0) i++;
  if (i === buf.length) return 0;
  return (buf.length - i - 1) * 8 + (32 - Math.clz32(buf[i]));
}

function parseEntry(raw: any): KeyEntry | null {
  if (!isObj(raw)) return null;
  const kid = raw.kid;
  if (typeof kid !== 'string' || kid.length === 0) return null;

  const kty = typeof raw.kty === 'string' ? raw.kty : '';
  let alg: string | null = null;
  let use: string | null = null;
  let metaOk = true;

  if (hasOwn(raw, 'alg')) {
    if (typeof raw.alg === 'string') alg = raw.alg;
    else metaOk = false;
  }
  if (hasOwn(raw, 'use')) {
    if (typeof raw.use === 'string') {
      use = raw.use;
      if (use !== 'sig') metaOk = false;
    } else {
      metaOk = false;
    }
  }

  let key: any = null;
  let keyOk = false;
  try {
    if (kty === 'RSA') {
      const nb = jwkDecode(raw.n);
      const eb = jwkDecode(raw.e);
      if (nb && eb && bitLength(nb) >= 2048) {
        key = crypto.createPublicKey({
          key: { kty: 'RSA', n: nb.toString('base64url'), e: eb.toString('base64url') },
          format: 'jwk',
        });
        keyOk = true;
      }
    } else if (kty === 'EC') {
      if (raw.crv === 'P-256') {
        const xb = jwkDecode(raw.x);
        const yb = jwkDecode(raw.y);
        if (xb && yb && xb.length === 32 && yb.length === 32) {
          key = crypto.createPublicKey({
            key: {
              kty: 'EC',
              crv: 'P-256',
              x: xb.toString('base64url'),
              y: yb.toString('base64url'),
            },
            format: 'jwk',
          });
          keyOk = true;
        }
      }
    } else if (kty === 'OKP') {
      if (raw.crv === 'Ed25519') {
        const xb = jwkDecode(raw.x);
        if (xb && xb.length === 32) {
          key = crypto.createPublicKey({
            key: { kty: 'OKP', crv: 'Ed25519', x: xb.toString('base64url') },
            format: 'jwk',
          });
          keyOk = true;
        }
      }
    }
  } catch {
    key = null;
    keyOk = false;
  }

  let algOk = true;
  if (alg !== null) {
    if (kty === 'RSA') algOk = alg === 'RS256';
    else if (kty === 'EC') algOk = alg === 'ES256';
    else if (kty === 'OKP') algOk = alg === 'EdDSA';
    else algOk = false;
  }

  return { kid, kty, alg, use, key, ok: keyOk && metaOk && algOk };
}

function parseJwks(buf: Buffer): Map<string, KeyEntry[]> {
  if (buf.length > MAX_JWKS) throw new Error('size');
  const text = decodeUtf8(buf);
  let obj: any;
  try {
    obj = JSON.parse(text);
  } catch {
    throw new Error('json');
  }
  if (!isObj(obj) || !Array.isArray(obj.keys)) throw new Error('set');

  const map = new Map<string, KeyEntry[]>();
  for (const raw of obj.keys) {
    const e = parseEntry(raw);
    if (e === null) continue;
    let arr = map.get(e.kid);
    if (arr === undefined) {
      arr = [];
      map.set(e.kid, arr);
    }
    arr.push(e);
  }
  return map;
}

function fetchJwks(): Promise<Map<string, KeyEntry[]>> {
  return new Promise((resolve, reject) => {
    let done = false;
    let timerId: any = null;

    const finish = (err: any, val?: Map<string, KeyEntry[]>) => {
      if (done) return;
      done = true;
      if (timerId !== null) clearTimeout(timerId);
      if (err) reject(err);
      else resolve(val as Map<string, KeyEntry[]>);
    };

    let req: any;
    try {
      const u = new URL(String(JWKS_URL));
      let lib: any;
      if (u.protocol === 'http:') lib = http;
      else if (u.protocol === 'https:') lib = https;
      else throw new Error('protocol');

      req = lib.request(
        u,
        {
          method: 'GET',
          agent: false,
          headers: { accept: 'application/json', connection: 'close' },
        },
        (res: any) => {
          if (res.statusCode !== 200) {
            finish(new Error('status'));
            try { req.destroy(); } catch { /* ignore */ }
            return;
          }
          const cl = res.headers['content-length'];
          if (cl !== undefined) {
            const num = Number(cl);
            if (!Number.isFinite(num) || num > MAX_JWKS) {
              finish(new Error('size'));
              try { req.destroy(); } catch { /* ignore */ }
              return;
            }
          }
          const chunks: Buffer[] = [];
          let size = 0;
          res.on('data', (chunk: Buffer) => {
            if (done) return;
            size += chunk.length;
            if (size > MAX_JWKS) {
              finish(new Error('size'));
              try { res.destroy(); } catch { /* ignore */ }
              return;
            }
            chunks.push(chunk);
          });
          res.on('end', () => {
            if (done) return;
            try {
              finish(null, parseJwks(Buffer.concat(chunks, size)));
            } catch (e) {
              finish(e);
            }
          });
          res.on('error', (e: any) => finish(e));
          res.on('aborted', () => finish(new Error('aborted')));
        },
      );
    } catch (e) {
      finish(e);
      return;
    }

    if (!done) {
      timerId = setTimeout(() => {
        try { req.destroy(); } catch { /* ignore */ }
        finish(new Error('timeout'));
      }, FETCH_TIMEOUT);
    }

    req.on('error', (e: any) => finish(e));
    req.end();
  });
}

function schedule(delay: number): void {
  if (timer !== null) {
    clearTimeout(timer);
    timer = null;
  }
  timer = setTimeout(() => {
    timer = null;
    void startFetch();
  }, Math.max(0, delay));
}

function startFetch(): Promise<boolean> {
  if (inFlight !== null) return inFlight;
  if (timer !== null) {
    clearTimeout(timer);
    timer = null;
  }

  const started = performance.now();
  const p = (async (): Promise<boolean> => {
    let ok = false;
    try {
      const m = await fetchJwks();
      keyMap = m;
      hasSuccess = true;
      lastSuccess = performance.now();
      ok = true;
    } catch {
      ok = false;
    }
    return ok;
  })();

  inFlight = p;
  p.then(
    (ok) => {
      if (inFlight === p) inFlight = null;
      const elapsed = performance.now() - started;
      schedule(ok ? Math.max(0, REFRESH_MS - elapsed) : RETRY_MS);
    },
    () => {
      if (inFlight === p) inFlight = null;
      schedule(RETRY_MS);
    },
  );
  return p;
}

// An unknown kid may trigger at most one fetch per second across all such
// kids. A fetch already in flight is awaited first; known kids never wait.
async function ensureKid(kid: string): Promise<void> {
  if (keyMap.has(kid)) return;
  if (inFlight !== null) {
    await inFlight;
    if (keyMap.has(kid)) return;
  }
  const now = performance.now();
  if (now - lastUnknownFetch < UNKNOWN_FETCH_MS) return;
  lastUnknownFetch = now;
  await startFetch();
}

function matchesAlg(e: KeyEntry, alg: string): boolean {
  if (e.alg !== null && e.alg !== alg) return false;
  if (alg === 'RS256') return e.kty === 'RSA';
  if (alg === 'ES256') return e.kty === 'EC';
  if (alg === 'EdDSA') return e.kty === 'OKP';
  return false;
}

function verifySignature(alg: string, data: string, key: any, sig: Buffer): boolean {
  try {
    const d = Buffer.from(data, 'utf8');
    if (alg === 'RS256') return crypto.verify('sha256', d, key, sig);
    if (alg === 'ES256') {
      return crypto.verify('sha256', d, { key, dsaEncoding: 'ieee-p1363' }, sig);
    }
    if (alg === 'EdDSA') return crypto.verify(null, d, key, sig);
    return false;
  } catch {
    return false;
  }
}

async function checkToken(
  token: string,
  action: string,
  camera: string,
  now: number,
): Promise<{ status: number; sub?: string }> {
  if (token.length > MAX_TOKEN) return { status: 401 };
  const parts = token.split('.');
  if (parts.length !== 3) return { status: 401 };

  let headerBuf: Buffer;
  let payloadBuf: Buffer;
  let sigBuf: Buffer;
  try {
    headerBuf = b64urlToBuf(parts[0]);
    payloadBuf = b64urlToBuf(parts[1]);
    sigBuf = b64urlToBuf(parts[2]);
  } catch {
    return { status: 401 };
  }

  let header: any;
  try {
    header = parseJsonStrict(decodeUtf8(headerBuf));
  } catch {
    return { status: 401 };
  }
  if (!isObj(header)) return { status: 401 };

  const alg = header.alg;
  if (alg !== 'RS256' && alg !== 'ES256' && alg !== 'EdDSA') return { status: 401 };
  const typ = header.typ;
  if (typeof typ !== 'string' || typ.toLowerCase() !== 'at+jwt') return { status: 401 };
  const kid = header.kid;
  if (typeof kid !== 'string' || kid.length === 0) return { status: 401 };
  if (hasOwn(header, 'crit')) return { status: 401 };

  let list = keyMap.get(kid);
  if (list === undefined) {
    await ensureKid(kid);
    if (!hasSuccess || performance.now() - lastSuccess >= STALE_MS) return { status: 503 };
    list = keyMap.get(kid);
    if (list === undefined) return { status: 401 };
  }

  const okEntries: KeyEntry[] = [];
  for (const e of list) {
    if (e.ok) okEntries.push(e);
  }
  if (okEntries.length !== 1) return { status: 401 };
  const entry = okEntries[0];
  if (!matchesAlg(entry, alg)) return { status: 401 };

  let payload: any;
  try {
    payload = parseJsonStrict(decodeUtf8(payloadBuf));
  } catch {
    return { status: 401 };
  }
  if (!isObj(payload)) return { status: 401 };

  if (typeof payload.iss !== 'string' || payload.iss !== ISSUER) return { status: 401 };

  const aud = payload.aud;
  let audOk = false;
  if (typeof aud === 'string') {
    audOk = aud === AUDIENCE;
  } else if (Array.isArray(aud)) {
    audOk = aud.length > 0 && aud.every((x: any) => typeof x === 'string') && aud.includes(AUDIENCE);
  }
  if (!audOk) return { status: 401 };

  const sub = payload.sub;
  if (typeof sub !== 'string' || sub.length === 0) return { status: 401 };

  if (!hasOwn(payload, 'exp') || !hasOwn(payload, 'iat')) return { status: 401 };
  const exp = payload.exp;
  const iat = payload.iat;
  if (!isTimeNum(exp) || !isTimeNum(iat)) return { status: 401 };
  let nbf: any = undefined;
  if (hasOwn(payload, 'nbf')) {
    nbf = payload.nbf;
    if (!isTimeNum(nbf)) return { status: 401 };
  }

  if (now >= exp + 30) return { status: 401 };
  if (nbf !== undefined && now < nbf - 30) return { status: 401 };
  if (iat > now + 30) return { status: 401 };
  if (exp - iat > 3600) return { status: 401 };

  const grants = payload.grants;
  if (!Array.isArray(grants)) return { status: 401 };
  for (const g of grants) {
    if (!isObj(g)) return { status: 401 };
    if (Object.keys(g).length !== 2 || !hasOwn(g, 'action') || !hasOwn(g, 'camera')) {
      return { status: 401 };
    }
    if (typeof g.action !== 'string' || typeof g.camera !== 'string') return { status: 401 };
  }

  if (!verifySignature(alg, parts[0] + '.' + parts[1], entry.key, sigBuf)) {
    return { status: 401 };
  }

  for (const g of grants) {
    if (g.action === action && (g.camera === camera || g.camera === '*')) {
      return { status: 200, sub };
    }
  }
  return { status: 403 };
}

async function readClock(): Promise<number> {
  const s = await readFile(CLOCK_FILE as string, 'utf8');
  const t = s.trim();
  if (!/^[0-9]+$/.test(t)) throw new Error('clock');
  const n = Number(t);
  if (!Number.isInteger(n)) throw new Error('clock');
  return n;
}

function sendJson(res: any, status: number, obj: any): void {
  if (res.writableEnded || res.destroyed) return;
  let body: string;
  try {
    body = JSON.stringify(obj);
  } catch {
    body = '{}';
  }
  const buf = Buffer.from(body, 'utf8');
  try {
    res.writeHead(status, {
      'Content-Type': 'application/json',
      'Content-Length': String(buf.length),
      'Cache-Control': 'no-store',
    });
    res.end(buf);
  } catch {
    /* ignore */
  }
}

function readBody(req: any): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    let stopped = false;
    req.on('data', (chunk: Buffer) => {
      if (stopped) return;
      size += chunk.length;
      if (size > MAX_BODY) {
        stopped = true;
        chunks.length = 0;
        reject(new Error('body'));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (stopped) return;
      stopped = true;
      resolve(Buffer.concat(chunks, size));
    });
    req.on('error', (e: any) => {
      if (stopped) return;
      stopped = true;
      reject(e);
    });
    req.on('aborted', () => {
      if (stopped) return;
      stopped = true;
      reject(new Error('aborted'));
    });
  });
}

async function handle(req: any, res: any): Promise<void> {
  const raw = String(req.url || '/');
  const q = raw.indexOf('?');
  const pathname = q === -1 ? raw : raw.slice(0, q);

  if (pathname !== '/check') {
    sendJson(res, 404, {});
    try { req.resume(); } catch { /* ignore */ }
    return;
  }
  if (req.method !== 'POST') {
    sendJson(res, 405, {});
    try { req.resume(); } catch { /* ignore */ }
    return;
  }

  let bodyBuf: Buffer;
  try {
    bodyBuf = await readBody(req);
  } catch {
    sendJson(res, 400, {});
    return;
  }

  let text: string;
  try {
    text = decodeUtf8(bodyBuf);
  } catch {
    sendJson(res, 400, {});
    return;
  }

  let body: any;
  try {
    body = JSON.parse(text);
  } catch {
    sendJson(res, 400, {});
    return;
  }
  if (!isObj(body)) {
    sendJson(res, 400, {});
    return;
  }
  const token = body.token;
  const action = body.action;
  const camera = body.camera;
  if (typeof token !== 'string' || typeof action !== 'string' || typeof camera !== 'string') {
    sendJson(res, 400, {});
    return;
  }

  let now: number;
  try {
    now = await readClock();
  } catch {
    sendJson(res, 503, {});
    return;
  }

  if (!hasSuccess || performance.now() - lastSuccess >= STALE_MS) {
    sendJson(res, 503, {});
    return;
  }

  let result: { status: number; sub?: string };
  try {
    result = await checkToken(token, action, camera, now);
  } catch {
    result = { status: 401 };
  }

  if (result.status === 200) sendJson(res, 200, { sub: result.sub });
  else sendJson(res, result.status, {});
}

const server = http.createServer((req, res) => {
  req.on('error', () => { /* client went away */ });
  res.on('error', () => { /* client went away */ });
  handle(req, res).catch(() => {
    sendJson(res, 400, {});
  });
});

server.on('clientError', (_err: any, socket: any) => {
  if (socket && !socket.destroyed) {
    try {
      socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
    } catch {
      /* ignore */
    }
  }
});

server.requestTimeout = 15000;
server.headersTimeout = 10000;

server.listen(PORT, '127.0.0.1');
void startFetch();
