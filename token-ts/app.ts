// Token check service. Node 24, run as `node app.ts` (types are stripped).
import * as http from 'node:http';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs/promises';

const PORT = Number(process.env.PORT);
const ISSUER = process.env.ISSUER;
const AUDIENCE = process.env.AUDIENCE;
const JWKS_URL = process.env.JWKS_URL ?? '';
const CLOCK_FILE = process.env.CLOCK_FILE ?? '';

const MAX_TOKEN = 8192;
const MAX_BODY = 1024 * 1024;
const MAX_JWKS = 256 * 1024;
const FETCH_TIMEOUT_MS = 2000;
const REFRESH_OK_MS = 5000;
const REFRESH_FAIL_MS = 1000;
const STALE_MS = 20000;
const KID_FETCH_GAP_MS = 1000;
const SKEW = 30;
const MAX_LIFETIME = 3600;

process.on('uncaughtException', (e) => { console.error('uncaught', e); });
process.on('unhandledRejection', (e) => { console.error('unhandled', e); });

function now(): number {
  return performance.now();
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

// ---------------------------------------------------------------------------
// Strict JSON parser (RFC 8259). Duplicate names are an error, or, when a
// WeakSet is given, the object holding them is recorded there.
// ---------------------------------------------------------------------------
const NUM_RE = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;
const HEX4_RE = /^[0-9a-fA-F]{4}$/;

function parseJson(s: string, dupMarks: WeakSet<object> | null): any {
  let i = 0;
  const n = s.length;
  const fail = (): never => {
    throw new SyntaxError('invalid json');
  };
  const ws = (): void => {
    while (i < n) {
      const c = s.charCodeAt(i);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) i++;
      else break;
    }
  };
  const str = (): string => {
    // s[i] is the opening quote
    i++;
    let out = '';
    let start = i;
    for (;;) {
      if (i >= n) fail();
      const c = s.charCodeAt(i);
      if (c === 0x22) {
        out += s.slice(start, i);
        i++;
        return out;
      }
      if (c < 0x20) fail();
      if (c === 0x5c) {
        out += s.slice(start, i);
        i++;
        if (i >= n) fail();
        const e = s[i];
        switch (e) {
          case '"': out += '"'; break;
          case '\\': out += '\\'; break;
          case '/': out += '/'; break;
          case 'b': out += '\b'; break;
          case 'f': out += '\f'; break;
          case 'n': out += '\n'; break;
          case 'r': out += '\r'; break;
          case 't': out += '\t'; break;
          case 'u': {
            const h = s.slice(i + 1, i + 5);
            if (!HEX4_RE.test(h)) fail();
            out += String.fromCharCode(parseInt(h, 16));
            i += 4;
            break;
          }
          default:
            fail();
        }
        i++;
        start = i;
        continue;
      }
      i++;
    }
  };
  const value = (depth: number): any => {
    if (depth > 64) fail();
    ws();
    if (i >= n) fail();
    const c = s[i];
    if (c === '{') {
      i++;
      const o: any = Object.create(null);
      const seen = new Set<string>();
      let dup = false;
      ws();
      if (s[i] === '}') {
        i++;
        return o;
      }
      for (;;) {
        ws();
        if (s[i] !== '"') fail();
        const k = str();
        ws();
        if (s[i] !== ':') fail();
        i++;
        const v = value(depth + 1);
        if (seen.has(k)) {
          if (!dupMarks) fail();
          dup = true;
        } else {
          seen.add(k);
          o[k] = v;
        }
        ws();
        if (s[i] === ',') { i++; continue; }
        if (s[i] === '}') { i++; break; }
        fail();
      }
      if (dup && dupMarks) dupMarks.add(o);
      return o;
    }
    if (c === '[') {
      i++;
      const a: any[] = [];
      ws();
      if (s[i] === ']') {
        i++;
        return a;
      }
      for (;;) {
        a.push(value(depth + 1));
        ws();
        if (s[i] === ',') { i++; continue; }
        if (s[i] === ']') { i++; break; }
        fail();
      }
      return a;
    }
    if (c === '"') return str();
    if (s.startsWith('true', i)) { i += 4; return true; }
    if (s.startsWith('false', i)) { i += 5; return false; }
    if (s.startsWith('null', i)) { i += 4; return null; }
    NUM_RE.lastIndex = i;
    const m = NUM_RE.exec(s);
    if (!m || m[0].length === 0) fail();
    i += m![0].length;
    return Number(m![0]);
  };
  const v = value(0);
  ws();
  if (i !== n) fail();
  return v;
}

function isObj(v: any): boolean {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

// Canonical base64url without padding: alphabet only, valid length, unused bits zero.
const B64URL_RE = /^[A-Za-z0-9_-]*$/;
function b64url(s: string): Buffer | null {
  if (!B64URL_RE.test(s) || s.length % 4 === 1) return null;
  const b = Buffer.from(s, 'base64url');
  if (b.toString('base64url') !== s) return null;
  return b;
}

// ---------------------------------------------------------------------------
// Key set
// ---------------------------------------------------------------------------
type KeyEntry = { alg: string; key: crypto.KeyObject; sigLen: number };
type KeySet = { usable: Map<string, KeyEntry>; known: Set<string> };

function b64Len(v: any, len: number): boolean {
  if (typeof v !== 'string') return false;
  const b = b64url(v);
  if (!b) return false;
  return len < 0 ? b.length > 0 : b.length === len;
}

function buildKey(j: any, dups: WeakSet<object>): KeyEntry | null {
  if (!isObj(j) || dups.has(j)) return null;
  if (j.use !== undefined && j.use !== 'sig') return null;
  let alg: string;
  let jwk: any;
  if (j.kty === 'RSA') {
    alg = 'RS256';
    if (!b64Len(j.n, -1) || !b64Len(j.e, -1)) return null;
    jwk = { kty: 'RSA', n: j.n, e: j.e };
  } else if (j.kty === 'EC') {
    if (j.crv !== 'P-256') return null;
    alg = 'ES256';
    if (!b64Len(j.x, 32) || !b64Len(j.y, 32)) return null;
    jwk = { kty: 'EC', crv: 'P-256', x: j.x, y: j.y };
  } else if (j.kty === 'OKP') {
    if (j.crv !== 'Ed25519') return null;
    alg = 'EdDSA';
    if (!b64Len(j.x, 32)) return null;
    jwk = { kty: 'OKP', crv: 'Ed25519', x: j.x };
  } else {
    return null;
  }
  if (j.alg !== undefined && j.alg !== alg) return null;
  let key: crypto.KeyObject;
  try {
    key = crypto.createPublicKey({ key: jwk, format: 'jwk' });
  } catch {
    return null;
  }
  if (key.type !== 'public') return null;
  const det: any = key.asymmetricKeyDetails ?? {};
  let sigLen = 64;
  if (alg === 'RS256') {
    if (key.asymmetricKeyType !== 'rsa') return null;
    const bits = det.modulusLength;
    if (typeof bits !== 'number' || bits < 2048) return null;
    sigLen = Math.ceil(bits / 8);
  } else if (alg === 'ES256') {
    if (key.asymmetricKeyType !== 'ec') return null;
    if (det.namedCurve !== 'prime256v1' && det.namedCurve !== 'P-256') return null;
  } else {
    if (key.asymmetricKeyType !== 'ed25519') return null;
  }
  return { alg, key, sigLen };
}

function parseKeySet(body: Buffer): KeySet | null {
  let doc: any;
  const dups = new WeakSet<object>();
  try {
    doc = parseJson(utf8.decode(body), dups);
  } catch {
    return null;
  }
  if (!isObj(doc) || dups.has(doc) || !Array.isArray(doc.keys)) return null;
  const count = new Map<string, number>();
  for (const k of doc.keys) {
    if (isObj(k) && typeof k.kid === 'string') {
      count.set(k.kid, (count.get(k.kid) ?? 0) + 1);
    }
  }
  const usable = new Map<string, KeyEntry>();
  for (const k of doc.keys) {
    if (!isObj(k) || typeof k.kid !== 'string' || k.kid === '') continue;
    if (count.get(k.kid) !== 1) continue;
    const e = buildKey(k, dups);
    if (e) usable.set(k.kid, e);
  }
  return { usable, known: new Set(count.keys()) };
}

function fetchJwks(): Promise<Buffer | null> {
  return new Promise((resolve) => {
    let done = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let req: http.ClientRequest | undefined;
    const finish = (v: Buffer | null): void => {
      if (done) return;
      done = true;
      if (timer) clearTimeout(timer);
      if (v === null && req) {
        try { req.destroy(); } catch { /* ignore */ }
      }
      resolve(v);
    };
    timer = setTimeout(() => finish(null), FETCH_TIMEOUT_MS);
    try {
      req = http.get(JWKS_URL, { agent: false, headers: { accept: 'application/json' } }, (res) => {
        if (res.statusCode !== 200) {
          res.resume();
          finish(null);
          return;
        }
        const cl = res.headers['content-length'];
        if (cl !== undefined && Number(cl) > MAX_JWKS) {
          finish(null);
          return;
        }
        const chunks: Buffer[] = [];
        let size = 0;
        res.on('data', (c: Buffer) => {
          if (done) return;
          size += c.length;
          if (size > MAX_JWKS) {
            finish(null);
            return;
          }
          chunks.push(c);
        });
        res.on('end', () => {
          if (!res.complete) finish(null);
          else finish(Buffer.concat(chunks));
        });
        res.on('error', () => finish(null));
        res.on('aborted', () => finish(null));
        res.on('close', () => { if (!res.complete) finish(null); });
      });
      req.on('error', () => finish(null));
    } catch {
      finish(null);
    }
  });
}

let keyset: KeySet | null = null;
let lastGood = -Infinity;
let fetchSeq = 0;
let appliedSeq = 0;

async function refresh(): Promise<boolean> {
  const seq = ++fetchSeq;
  let ks: KeySet | null = null;
  try {
    const body = await fetchJwks();
    ks = body ? parseKeySet(body) : null;
  } catch {
    ks = null;
  }
  if (!ks) return false;
  // Never let an older fetch overwrite a newer one.
  if (seq > appliedSeq) {
    appliedSeq = seq;
    keyset = ks;
  }
  lastGood = now();
  return true;
}

function fresh(): boolean {
  return keyset !== null && now() - lastGood <= STALE_MS;
}

async function refreshLoop(): Promise<void> {
  const start = now();
  let ok = false;
  try {
    ok = await refresh();
  } catch {
    ok = false;
  }
  const delay = Math.max(0, start + (ok ? REFRESH_OK_MS : REFRESH_FAIL_MS) - now());
  setTimeout(() => { void refreshLoop(); }, delay);
}

// Fetches caused by unknown kids: shared, at most one start per second.
let kidFetch: Promise<void> | null = null;
let lastKidFetchStart = -Infinity;

function requestKidFetch(): Promise<void> {
  if (kidFetch) return kidFetch;
  const p = (async () => {
    const wait = lastKidFetchStart + KID_FETCH_GAP_MS - now();
    if (wait > 0) await sleep(wait);
    lastKidFetchStart = now();
    try {
      await refresh();
    } catch { /* failure keeps last good set */ }
  })();
  kidFetch = p.finally(() => { kidFetch = null; });
  return kidFetch;
}

// ---------------------------------------------------------------------------
// Checking
// ---------------------------------------------------------------------------
async function readClock(): Promise<number | null> {
  try {
    const t = (await fs.readFile(CLOCK_FILE, 'utf8')).trim();
    if (!/^[0-9]+$/.test(t)) return null;
    const v = Number(t);
    return Number.isSafeInteger(v) ? v : null;
  } catch {
    return null;
  }
}

function asciiLower(s: string): string {
  return s.replace(/[A-Z]/g, (c) => c.toLowerCase());
}

function timeNum(v: any): boolean {
  return typeof v === 'number' && Number.isFinite(v) && v >= 0;
}

type Result = { code: number; body: any };
const DENY: Result = { code: 401, body: {} };
const UNAVAILABLE: Result = { code: 503, body: {} };

async function check(token: string, action: string, camera: string): Promise<Result> {
  const clock = await readClock();
  if (clock === null) return UNAVAILABLE;
  if (!fresh()) return UNAVAILABLE;

  // 1. Compact JWS form.
  if (token.length > MAX_TOKEN) return DENY;
  const parts = token.split('.');
  if (parts.length !== 3) return DENY;
  const hb = b64url(parts[0]);
  const pb = b64url(parts[1]);
  const sig = b64url(parts[2]);
  if (!hb || !pb || !sig) return DENY;
  let header: any;
  let payload: any;
  try {
    header = parseJson(utf8.decode(hb), null);
    payload = parseJson(utf8.decode(pb), null);
  } catch {
    return DENY;
  }
  if (!isObj(header) || !isObj(payload)) return DENY;

  // 2. Header.
  const alg = header.alg;
  if (alg !== 'RS256' && alg !== 'ES256' && alg !== 'EdDSA') return DENY;
  if (typeof header.typ !== 'string' || asciiLower(header.typ) !== 'at+jwt') return DENY;
  const kid = header.kid;
  if (typeof kid !== 'string' || kid === '') return DENY;
  if (header.crit !== undefined) return DENY;

  // 4. Identity claims.
  if (typeof ISSUER !== 'string' || typeof AUDIENCE !== 'string') return DENY;
  if (typeof payload.iss !== 'string' || payload.iss !== ISSUER) return DENY;
  const aud = payload.aud;
  if (typeof aud === 'string') {
    if (aud !== AUDIENCE) return DENY;
  } else if (Array.isArray(aud)) {
    if (!aud.every((a: any) => typeof a === 'string')) return DENY;
    if (!aud.includes(AUDIENCE)) return DENY;
  } else {
    return DENY;
  }
  const sub = payload.sub;
  if (typeof sub !== 'string' || sub === '') return DENY;

  // 5. Time.
  const { exp, iat, nbf } = payload;
  if (!timeNum(exp) || !timeNum(iat)) return DENY;
  if (nbf !== undefined && !timeNum(nbf)) return DENY;
  if (clock >= exp + SKEW) return DENY;
  if (nbf !== undefined && clock < nbf - SKEW) return DENY;
  if (iat > clock + SKEW) return DENY;
  if (exp - iat > MAX_LIFETIME) return DENY;

  // 6. Grants shape.
  const grants = payload.grants;
  if (!Array.isArray(grants)) return DENY;
  for (const g of grants) {
    if (!isObj(g)) return DENY;
    const names = Object.keys(g);
    if (names.length !== 2) return DENY;
    if (typeof g.action !== 'string' || typeof g.camera !== 'string') return DENY;
  }

  // 3. Key and signature.
  let ks = keyset!;
  if (!ks.known.has(kid)) {
    await requestKidFetch();
    if (!fresh()) return UNAVAILABLE;
    ks = keyset!;
  }
  const entry = ks.usable.get(kid);
  if (!entry || entry.alg !== alg) return DENY;
  if (sig.length !== entry.sigLen) return DENY;
  const input = Buffer.from(parts[0] + '.' + parts[1], 'ascii');
  let ok = false;
  try {
    if (alg === 'ES256') {
      ok = crypto.verify('sha256', input, { key: entry.key, dsaEncoding: 'ieee-p1363' }, sig);
    } else if (alg === 'RS256') {
      ok = crypto.verify('sha256', input, { key: entry.key, padding: crypto.constants.RSA_PKCS1_PADDING }, sig);
    } else {
      ok = crypto.verify(null, input, entry.key, sig);
    }
  } catch {
    ok = false;
  }
  if (ok !== true) return DENY;

  // Permission.
  for (const g of grants) {
    if (g.action === action && (g.camera === camera || g.camera === '*')) {
      return { code: 200, body: { sub } };
    }
  }
  return { code: 403, body: {} };
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------
function send(res: http.ServerResponse, code: number, obj: any, close = false): void {
  if (res.headersSent || res.destroyed) return;
  const b = JSON.stringify(obj);
  const headers: Record<string, string | number> = {
    'content-type': 'application/json',
    'content-length': Buffer.byteLength(b),
  };
  if (close) headers['connection'] = 'close';
  res.writeHead(code, headers);
  res.end(b);
}

function parseBody(buf: Buffer): { token: string; action: string; camera: string } | null {
  let v: any;
  try {
    v = parseJson(utf8.decode(buf), null);
  } catch {
    return null;
  }
  if (!isObj(v)) return null;
  const names = Object.keys(v);
  if (names.length !== 3) return null;
  if (typeof v.token !== 'string' || typeof v.action !== 'string' || typeof v.camera !== 'string') return null;
  return { token: v.token, action: v.action, camera: v.camera };
}

const server = http.createServer(
  { requestTimeout: 10000, headersTimeout: 5000, keepAliveTimeout: 5000 },
  (req, res) => {
    req.on('error', () => { /* ignore */ });
    res.on('error', () => { /* ignore */ });
    const url = req.url ?? '';
    const q = url.indexOf('?');
    const path = q >= 0 ? url.slice(0, q) : url;
    if (path !== '/check') {
      req.resume();
      send(res, 404, {});
      return;
    }
    if (req.method !== 'POST') {
      req.resume();
      send(res, 405, {});
      return;
    }
    const chunks: Buffer[] = [];
    let size = 0;
    let over = false;
    req.on('data', (c: Buffer) => {
      if (over) return;
      size += c.length;
      if (size > MAX_BODY) {
        over = true;
        chunks.length = 0;
        res.on('finish', () => { req.socket.destroy(); });
        send(res, 400, {}, true);
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      if (over) return;
      const body = parseBody(Buffer.concat(chunks));
      if (!body) {
        send(res, 400, {});
        return;
      }
      check(body.token, body.action, body.camera).then(
        (r) => send(res, r.code, r.body),
        () => send(res, 401, {}),
      );
    });
  },
);
server.on('clientError', (_err, socket) => {
  try { socket.destroy(); } catch { /* ignore */ }
});
server.listen(PORT, '127.0.0.1');

void refreshLoop();
