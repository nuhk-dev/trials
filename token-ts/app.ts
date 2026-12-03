// Token check service. Node 24, run as `node app.ts` (types are stripped).
// No external dependencies: node:http, node:crypto and node:fs only.

import * as http from 'node:http';
import * as https from 'node:https';
import * as crypto from 'node:crypto';
import { readFile } from 'node:fs/promises';

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

const PORT = Number(process.env.PORT);
const ISSUER: string | undefined = process.env.ISSUER;
const AUDIENCE: string | undefined = process.env.AUDIENCE;
const JWKS_URL: string = process.env.JWKS_URL ?? '';
const CLOCK_FILE: string | undefined = process.env.CLOCK_FILE;

const MAX_TOKEN_CHARS = 8192;
const MAX_REQUEST_BODY = 64 * 1024;
const MAX_JWKS_BYTES = 256 * 1024;
const JWKS_TIMEOUT_MS = 2000;
const REFRESH_OK_MS = 5000;
const REFRESH_FAIL_MS = 1000;
const UNKNOWN_KID_MIN_GAP_MS = 1000;
const STALE_AFTER_MS = 20000;
const SKEW = 30;
const MAX_LIFETIME = 3600;
const MAX_JSON_DEPTH = 1000;

type Alg = 'RS256' | 'ES256' | 'EdDSA';

interface KeyEntry {
  alg: Alg; // the only JWS alg this key can serve, given its type
  stated: string | undefined; // the key's own "alg" member, if any
  key: crypto.KeyObject;
}

// kid -> usable key, or null when the kid is present but unusable
// (duplicated, malformed, wrong kind, ...).
type KeyMap = Map<string, KeyEntry | null>;

// ---------------------------------------------------------------------------
// Strict JSON parser: RFC 8259 grammar, detects repeated member names.
// Objects are created with a null prototype so no name is special.
// ---------------------------------------------------------------------------

class JsonError extends Error {}

const DUP_OBJECTS = new WeakSet<object>();
const NUMBER_RE = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;
const HEX4_RE = /^[0-9a-fA-F]{4}$/;

// allowDup=false: a repeated name anywhere is an error.
// allowDup=true: objects with a repeated name are recorded in DUP_OBJECTS.
function parseJson(text: string, allowDup: boolean): unknown {
  let i = 0;
  const n = text.length;

  function fail(): never {
    throw new JsonError('invalid JSON');
  }

  function ws(): void {
    while (i < n) {
      const c = text.charCodeAt(i);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) i++;
      else break;
    }
  }

  function parseString(): string {
    // text[i] === '"'
    i++;
    let out = '';
    let start = i;
    for (;;) {
      if (i >= n) fail();
      const c = text.charCodeAt(i);
      if (c === 0x22) {
        out += text.slice(start, i);
        i++;
        return out;
      }
      if (c === 0x5c) {
        out += text.slice(start, i);
        i++;
        if (i >= n) fail();
        const e = text[i];
        switch (e) {
          case '"': out += '"'; i++; break;
          case '\\': out += '\\'; i++; break;
          case '/': out += '/'; i++; break;
          case 'b': out += '\b'; i++; break;
          case 'f': out += '\f'; i++; break;
          case 'n': out += '\n'; i++; break;
          case 'r': out += '\r'; i++; break;
          case 't': out += '\t'; i++; break;
          case 'u': {
            const hex = text.slice(i + 1, i + 5);
            if (!HEX4_RE.test(hex)) fail();
            out += String.fromCharCode(parseInt(hex, 16));
            i += 5;
            break;
          }
          default:
            fail();
        }
        start = i;
        continue;
      }
      if (c < 0x20) fail();
      i++;
    }
  }

  function parseNumber(): number {
    NUMBER_RE.lastIndex = i;
    const m = NUMBER_RE.exec(text);
    if (!m || m.index !== i || m[0].length === 0) fail();
    i += m[0].length;
    return Number(m[0]);
  }

  function parseLiteral(word: string, v: unknown): unknown {
    if (text.startsWith(word, i)) {
      i += word.length;
      return v;
    }
    fail();
  }

  function parseObject(depth: number): object {
    // text[i] === '{'
    i++;
    const o: Record<string, unknown> = Object.create(null);
    const seen = new Set<string>();
    ws();
    if (text[i] === '}') {
      i++;
      return o;
    }
    for (;;) {
      ws();
      if (text[i] !== '"') fail();
      const k = parseString();
      if (seen.has(k)) {
        if (!allowDup) fail();
        DUP_OBJECTS.add(o);
      }
      seen.add(k);
      ws();
      if (text[i] !== ':') fail();
      i++;
      o[k] = parseValue(depth + 1);
      ws();
      const c = text[i];
      if (c === ',') {
        i++;
        continue;
      }
      if (c === '}') {
        i++;
        return o;
      }
      fail();
    }
  }

  function parseArray(depth: number): unknown[] {
    // text[i] === '['
    i++;
    const a: unknown[] = [];
    ws();
    if (text[i] === ']') {
      i++;
      return a;
    }
    for (;;) {
      a.push(parseValue(depth + 1));
      ws();
      const c = text[i];
      if (c === ',') {
        i++;
        continue;
      }
      if (c === ']') {
        i++;
        return a;
      }
      fail();
    }
  }

  function parseValue(depth: number): unknown {
    if (depth > MAX_JSON_DEPTH) fail();
    ws();
    if (i >= n) fail();
    const c = text[i];
    if (c === '{') return parseObject(depth);
    if (c === '[') return parseArray(depth);
    if (c === '"') return parseString();
    if (c === 't') return parseLiteral('true', true);
    if (c === 'f') return parseLiteral('false', false);
    if (c === 'n') return parseLiteral('null', null);
    if (c === '-' || (c >= '0' && c <= '9')) return parseNumber();
    fail();
  }

  const v = parseValue(0);
  ws();
  if (i !== n) fail();
  return v;
}

function containsDup(v: unknown): boolean {
  if (typeof v !== 'object' || v === null) return false;
  if (DUP_OBJECTS.has(v)) return true;
  if (Array.isArray(v)) {
    for (const x of v) if (containsDup(x)) return true;
    return false;
  }
  const o = v as Record<string, unknown>;
  for (const k of Object.keys(o)) if (containsDup(o[k])) return true;
  return false;
}

function isObj(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

// Strict UTF-8 decode. ignoreBOM keeps a BOM in the text so the JSON parser
// rejects it rather than it being silently dropped.
function decodeUtf8(b: Uint8Array): string | null {
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(b);
  } catch {
    return null;
  }
}

function parseJsonBytes(b: Uint8Array, allowDup: boolean): unknown {
  const s = decodeUtf8(b);
  if (s === null) throw new JsonError('bad utf-8');
  return parseJson(s, allowDup);
}

// ---------------------------------------------------------------------------
// base64url, canonical form only
// ---------------------------------------------------------------------------

const B64URL_RE = /^[A-Za-z0-9_-]*$/;

function b64uDecode(s: string): Buffer | null {
  if (typeof s !== 'string') return null;
  if (!B64URL_RE.test(s)) return null;
  if (s.length % 4 === 1) return null;
  const b = Buffer.from(s, 'base64url');
  // Re-encoding must give back exactly the same text: this rejects non-zero
  // unused bits and any other alternative spelling.
  if (b.toString('base64url') !== s) return null;
  return b;
}

// ---------------------------------------------------------------------------
// Key set
// ---------------------------------------------------------------------------

function buildKey(k: unknown): KeyEntry | null {
  try {
    if (!isObj(k)) return null;
    if (containsDup(k)) return null;
    if (k.use !== undefined && k.use !== 'sig') return null;
    if (k.alg !== undefined && typeof k.alg !== 'string') return null;
    const stated = k.alg as string | undefined;
    const kty = k.kty;

    if (kty === 'RSA') {
      if (typeof k.n !== 'string' || typeof k.e !== 'string') return null;
      const nb = b64uDecode(k.n);
      const eb = b64uDecode(k.e);
      if (!nb || !eb || nb.length === 0 || eb.length === 0) return null;
      const key = crypto.createPublicKey({
        key: { kty: 'RSA', n: k.n, e: k.e },
        format: 'jwk',
      });
      if (key.asymmetricKeyType !== 'rsa') return null;
      const bits = key.asymmetricKeyDetails?.modulusLength;
      if (typeof bits !== 'number' || bits < 2048) return null;
      return { alg: 'RS256', stated, key };
    }

    if (kty === 'EC') {
      if (k.crv !== 'P-256') return null;
      if (typeof k.x !== 'string' || typeof k.y !== 'string') return null;
      const xb = b64uDecode(k.x);
      const yb = b64uDecode(k.y);
      if (!xb || !yb || xb.length !== 32 || yb.length !== 32) return null;
      const key = crypto.createPublicKey({
        key: { kty: 'EC', crv: 'P-256', x: k.x, y: k.y },
        format: 'jwk',
      });
      if (key.asymmetricKeyType !== 'ec') return null;
      if (key.asymmetricKeyDetails?.namedCurve !== 'prime256v1') return null;
      return { alg: 'ES256', stated, key };
    }

    if (kty === 'OKP') {
      if (k.crv !== 'Ed25519') return null;
      if (typeof k.x !== 'string') return null;
      const xb = b64uDecode(k.x);
      if (!xb || xb.length !== 32) return null;
      const key = crypto.createPublicKey({
        key: { kty: 'OKP', crv: 'Ed25519', x: k.x },
        format: 'jwk',
      });
      if (key.asymmetricKeyType !== 'ed25519') return null;
      return { alg: 'EdDSA', stated, key };
    }

    return null;
  } catch {
    return null;
  }
}

// Returns the new key map, or null if the document is not a valid key set.
function parseKeySet(body: Buffer): KeyMap | null {
  let doc: unknown;
  try {
    doc = parseJsonBytes(body, true);
  } catch {
    return null;
  }
  if (!isObj(doc)) return null;
  if (DUP_OBJECTS.has(doc)) return null;
  const keys = doc.keys;
  if (!Array.isArray(keys)) return null;

  const byKid = new Map<string, unknown[]>();
  for (const k of keys) {
    if (!isObj(k)) continue;
    const kid = k.kid;
    if (typeof kid !== 'string') continue;
    const list = byKid.get(kid);
    if (list) list.push(k);
    else byKid.set(kid, [k]);
  }

  const map: KeyMap = new Map();
  for (const [kid, list] of byKid) {
    if (list.length !== 1) {
      map.set(kid, null); // one kid, two keys: unusable
      continue;
    }
    map.set(kid, buildKey(list[0]));
  }
  return map;
}

function fetchJwks(): Promise<KeyMap | null> {
  return new Promise((resolve) => {
    let done = false;
    let req: http.ClientRequest | undefined;
    const finish = (v: KeyMap | null): void => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      if (v === null && req) {
        try {
          req.destroy();
        } catch {
          // ignore
        }
      }
      resolve(v);
    };
    const timer = setTimeout(() => finish(null), JWKS_TIMEOUT_MS);

    let url: URL;
    try {
      url = new URL(JWKS_URL);
    } catch {
      finish(null);
      return;
    }
    const mod = url.protocol === 'http:' ? http : url.protocol === 'https:' ? https : null;
    if (!mod) {
      finish(null);
      return;
    }

    try {
      req = mod.get(
        url,
        { agent: false, headers: { accept: 'application/json' } },
        (res: http.IncomingMessage) => {
          if (res.statusCode !== 200) {
            res.resume();
            finish(null);
            return;
          }
          const cl = res.headers['content-length'];
          if (cl !== undefined && !(Number(cl) <= MAX_JWKS_BYTES)) {
            finish(null);
            return;
          }
          const chunks: Buffer[] = [];
          let total = 0;
          res.on('data', (c: Buffer) => {
            if (done) return;
            total += c.length;
            if (total > MAX_JWKS_BYTES) {
              finish(null);
              return;
            }
            chunks.push(c);
          });
          res.on('end', () => {
            if (done) return;
            if (!res.complete) {
              finish(null);
              return;
            }
            let m: KeyMap | null = null;
            try {
              m = parseKeySet(Buffer.concat(chunks));
            } catch {
              m = null;
            }
            finish(m);
          });
          res.on('error', () => finish(null));
          res.on('aborted', () => finish(null));
          res.on('close', () => {
            if (!res.complete) finish(null);
          });
        },
      );
      req.on('error', () => finish(null));
    } catch {
      finish(null);
    }
  });
}

// ---------------------------------------------------------------------------
// Key refresh scheduling
// ---------------------------------------------------------------------------

let keyMap: KeyMap = new Map();
let lastGood: number | null = null; // performance.now() of last good fetch
let inFlight: Promise<boolean> | null = null;
let refreshTimer: NodeJS.Timeout | null = null;
let lastUnknownFetch = -Infinity;
let unknownPending: Promise<void> | null = null;

function scheduleRefresh(delay: number): void {
  if (refreshTimer) clearTimeout(refreshTimer);
  refreshTimer = setTimeout(() => {
    refreshTimer = null;
    void fetchKeys();
  }, Math.max(0, delay));
}

// Starts a fetch, or joins the one already running. Never rejects.
function fetchKeys(): Promise<boolean> {
  if (inFlight) return inFlight;
  const started = performance.now();
  const p = (async (): Promise<boolean> => {
    let ok = false;
    try {
      const m = await fetchJwks();
      if (m) {
        keyMap = m;
        lastGood = performance.now();
        ok = true;
      }
    } catch {
      ok = false;
    }
    inFlight = null;
    const elapsed = performance.now() - started;
    scheduleRefresh((ok ? REFRESH_OK_MS : REFRESH_FAIL_MS) - elapsed);
    return ok;
  })();
  inFlight = p;
  return p;
}

// Called when a token names a kid we do not have. Waits for a fetch, but all
// unknown kids together start at most one fetch per second.
function fetchForUnknownKid(): Promise<void> {
  if (inFlight) return inFlight.then(() => undefined);
  const now = performance.now();
  const since = now - lastUnknownFetch;
  if (since >= UNKNOWN_KID_MIN_GAP_MS) {
    lastUnknownFetch = now;
    return fetchKeys().then(() => undefined);
  }
  if (!unknownPending) {
    unknownPending = new Promise<void>((resolve) => {
      setTimeout(() => {
        unknownPending = null;
        fetchForUnknownKid().then(resolve, () => resolve());
      }, UNKNOWN_KID_MIN_GAP_MS - since);
    });
  }
  return unknownPending;
}

function isStale(): boolean {
  return lastGood === null || performance.now() - lastGood >= STALE_AFTER_MS;
}

// ---------------------------------------------------------------------------
// Clock
// ---------------------------------------------------------------------------

async function readClock(): Promise<number | null> {
  if (!CLOCK_FILE) return null;
  try {
    const s = (await readFile(CLOCK_FILE, 'utf8')).trim();
    if (!/^[0-9]+$/.test(s)) return null;
    const v = Number(s);
    if (!Number.isSafeInteger(v)) return null;
    return v;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Token checks
// ---------------------------------------------------------------------------

interface ParsedToken {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
  signingInput: Buffer;
  signature: Buffer;
}

function parseToken(token: string): ParsedToken | null {
  if (typeof token !== 'string') return null;
  if (token.length === 0 || token.length > MAX_TOKEN_CHARS) return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const hb = b64uDecode(parts[0]);
  const pb = b64uDecode(parts[1]);
  const sb = b64uDecode(parts[2]);
  if (!hb || !pb || !sb) return null;
  let header: unknown;
  let payload: unknown;
  try {
    header = parseJsonBytes(hb, false);
    payload = parseJsonBytes(pb, false);
  } catch {
    return null;
  }
  if (!isObj(header) || !isObj(payload)) return null;
  return {
    header,
    payload,
    signingInput: Buffer.from(parts[0] + '.' + parts[1], 'ascii'),
    signature: sb,
  };
}

const TYP_RE = /^at\+jwt$/i;

function headerOk(h: Record<string, unknown>): boolean {
  const alg = h.alg;
  if (alg !== 'RS256' && alg !== 'ES256' && alg !== 'EdDSA') return false;
  if (typeof h.typ !== 'string' || !TYP_RE.test(h.typ)) return false;
  if (typeof h.kid !== 'string' || h.kid.length === 0) return false;
  if (Object.prototype.hasOwnProperty.call(h, 'crit')) return false;
  // jku, jwk, x5u, x5c are never consulted.
  return true;
}

function isTime(v: unknown): v is number {
  return typeof v === 'number' && Number.isFinite(v) && v >= 0;
}

function claimsOk(p: Record<string, unknown>, now: number): boolean {
  if (typeof ISSUER !== 'string' || typeof p.iss !== 'string' || p.iss !== ISSUER) return false;

  if (typeof AUDIENCE !== 'string') return false;
  const aud = p.aud;
  if (typeof aud === 'string') {
    if (aud !== AUDIENCE) return false;
  } else if (Array.isArray(aud)) {
    let found = false;
    for (const a of aud) {
      if (typeof a !== 'string') return false;
      if (a === AUDIENCE) found = true;
    }
    if (!found) return false;
  } else {
    return false;
  }

  if (typeof p.sub !== 'string' || p.sub.length === 0) return false;

  const exp = p.exp;
  const iat = p.iat;
  if (!isTime(exp) || !isTime(iat)) return false;
  if (p.nbf !== undefined) {
    if (!isTime(p.nbf)) return false;
    if (now < p.nbf - SKEW) return false;
  }
  if (now >= exp + SKEW) return false;
  if (iat > now + SKEW) return false;
  if (exp - iat > MAX_LIFETIME) return false;

  const grants = p.grants;
  if (!Array.isArray(grants)) return false;
  for (const g of grants) {
    if (!isObj(g)) return false;
    const keys = Object.keys(g);
    if (keys.length !== 2) return false;
    if (typeof g.action !== 'string' || typeof g.camera !== 'string') return false;
  }
  return true;
}

function signatureOk(t: ParsedToken, entry: KeyEntry): boolean {
  const alg = t.header.alg;
  if (entry.alg !== alg) return false;
  if (entry.stated !== undefined && entry.stated !== alg) return false;
  try {
    if (alg === 'RS256') {
      const bits = entry.key.asymmetricKeyDetails?.modulusLength ?? 0;
      if (t.signature.length !== Math.ceil(bits / 8)) return false;
      return crypto.verify('sha256', t.signingInput, entry.key, t.signature);
    }
    if (alg === 'ES256') {
      if (t.signature.length !== 64) return false;
      return crypto.verify(
        'sha256',
        t.signingInput,
        { key: entry.key, dsaEncoding: 'ieee-p1363' },
        t.signature,
      );
    }
    if (alg === 'EdDSA') {
      if (t.signature.length !== 64) return false;
      return crypto.verify(null, t.signingInput, entry.key, t.signature);
    }
  } catch {
    return false;
  }
  return false;
}

function grantMatches(p: Record<string, unknown>, action: string, camera: string): boolean {
  const grants = p.grants as Record<string, unknown>[];
  for (const g of grants) {
    if (g.action === action && (g.camera === camera || g.camera === '*')) return true;
  }
  return false;
}

type Result = [number, Record<string, unknown>];

async function check(token: string, action: string, camera: string): Promise<Result> {
  const now = await readClock();
  if (now === null) return [503, {}];
  if (isStale()) return [503, {}];

  const t = parseToken(token);
  if (!t) return [401, {}];
  if (!headerOk(t.header)) return [401, {}];
  if (!claimsOk(t.payload, now)) return [401, {}];

  const kid = t.header.kid as string;
  if (!keyMap.has(kid)) {
    await fetchForUnknownKid();
    if (isStale()) return [503, {}];
  }
  const entry = keyMap.get(kid);
  if (!entry) return [401, {}];
  if (!signatureOk(t, entry)) return [401, {}];

  if (!grantMatches(t.payload, action, camera)) return [403, {}];
  return [200, { sub: t.payload.sub }];
}

// ---------------------------------------------------------------------------
// HTTP server
// ---------------------------------------------------------------------------

function send(res: http.ServerResponse, status: number, obj: Record<string, unknown>): void {
  if (res.headersSent || res.writableEnded || res.destroyed) return;
  const body = JSON.stringify(obj);
  res.statusCode = status;
  res.setHeader('content-type', 'application/json');
  res.setHeader('content-length', Buffer.byteLength(body));
  res.setHeader('cache-control', 'no-store');
  res.end(body);
}

function readBody(req: http.IncomingMessage): Promise<Buffer | null> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let done = false;
    const finish = (v: Buffer | null): void => {
      if (done) return;
      done = true;
      resolve(v);
    };
    req.on('data', (c: Buffer) => {
      if (done) return;
      total += c.length;
      if (total > MAX_REQUEST_BODY) {
        finish(null);
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => finish(Buffer.concat(chunks)));
    req.on('error', () => finish(null));
    req.on('close', () => finish(null));
  });
}

interface CheckRequest {
  token: string;
  action: string;
  camera: string;
}

function parseRequest(body: Buffer): CheckRequest | null {
  let v: unknown;
  try {
    v = parseJsonBytes(body, false);
  } catch {
    return null;
  }
  if (!isObj(v)) return null;
  const keys = Object.keys(v);
  if (keys.length !== 3) return null;
  if (typeof v.token !== 'string' || typeof v.action !== 'string' || typeof v.camera !== 'string') {
    return null;
  }
  return { token: v.token, action: v.action, camera: v.camera };
}

async function handle(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
  const rawUrl = req.url ?? '';
  const q = rawUrl.indexOf('?');
  const path = q >= 0 ? rawUrl.slice(0, q) : rawUrl;
  if (path !== '/check') {
    req.resume();
    send(res, 404, {});
    return;
  }
  if (req.method !== 'POST') {
    req.resume();
    res.setHeader('allow', 'POST');
    send(res, 405, {});
    return;
  }
  const body = await readBody(req);
  if (!body) {
    res.setHeader('connection', 'close');
    send(res, 400, {});
    return;
  }
  const r = parseRequest(body);
  if (!r) {
    send(res, 400, {});
    return;
  }
  const [status, obj] = await check(r.token, r.action, r.camera);
  send(res, status, obj);
}

const server = http.createServer((req, res) => {
  handle(req, res).catch(() => {
    // Anything unexpected is a refusal.
    send(res, 401, {});
  });
});

// Slow or silent clients cannot hold anything up: everything is async, and
// they are cut off after these limits.
server.headersTimeout = 5000;
server.requestTimeout = 10000;
server.keepAliveTimeout = 5000;
server.on('clientError', (_err: Error, socket: { destroy(): void }) => {
  try {
    socket.destroy();
  } catch {
    // ignore
  }
});

process.on('uncaughtException', (err: unknown) => {
  console.error('uncaught exception:', err);
});
process.on('unhandledRejection', (err: unknown) => {
  console.error('unhandled rejection:', err);
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`listening on 127.0.0.1:${PORT}`);
});

// First key fetch runs in the background; the server is already accepting.
void fetchKeys();
