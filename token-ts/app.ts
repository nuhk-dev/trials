// Token check service: decides whether a signed JWS token is genuine and
// whether it grants the requested action on the requested camera.
// Everything answers "no" (401) when anything is wrong or unclear.

import http from 'node:http';
import fs from 'node:fs/promises';
import { webcrypto } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { importJWK } from 'jose';
import { decode as base64urlDecode } from 'jose/base64url';

type CryptoKeyT = webcrypto.CryptoKey;

const MAX_TOKEN_CHARS = 8192;
const MAX_BODY_BYTES = 65536;
const MAX_JWKS_BYTES = 256 * 1024;
const MAX_JWKS_KEYS = 256;
const CLOCK_LEEWAY = 30;
const MAX_LIFETIME = 3600;
const STALE_MS = 20_000;
const FETCH_TIMEOUT_MS = 2000;
const REFRESH_MS = 5000;
const RETRY_MS = 1000;
const KID_FETCH_MIN_MS = 1000;
const JSON_MAX_DEPTH = 64;

type Alg = 'RS256' | 'ES256' | 'EdDSA';

// ---------------------------------------------------------------------------
// Strict JSON: full JSON grammar, and a name may not repeat at any depth.

class JsonError extends Error {}

function parseJsonStrict(src: string): unknown {
  let i = 0;
  const n = src.length;

  function fail(msg: string): never {
    throw new JsonError(msg);
  }
  function ws(): void {
    while (i < n) {
      const c = src[i];
      if (c === ' ' || c === '\t' || c === '\n' || c === '\r') i++;
      else break;
    }
  }
  function literal(lit: string): void {
    if (src.startsWith(lit, i)) i += lit.length;
    else fail('bad literal');
  }
  function number(): number {
    const m = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/.exec(src.slice(i, i + 64));
    if (m === null) fail('bad number');
    const v = Number(m[0]);
    if (!Number.isFinite(v)) fail('non-finite number');
    i += m![0].length;
    return v;
  }
  const escapes: Record<string, string> = {
    '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t',
  };
  function string(): string {
    i++; // opening quote
    const parts: string[] = [];
    for (;;) {
      if (i >= n) fail('unterminated string');
      const c = src[i];
      if (c === '"') { i++; return parts.join(''); }
      if (c === '\\') {
        i++;
        if (i >= n) fail('bad escape');
        const e = src[i];
        if (e in escapes) { parts.push(escapes[e]); i++; }
        else if (e === 'u') {
          const hex = src.slice(i + 1, i + 5);
          if (!/^[0-9a-fA-F]{4}$/.test(hex)) fail('bad \\u escape');
          parts.push(String.fromCharCode(parseInt(hex, 16)));
          i += 5;
        } else fail('bad escape');
      } else {
        if (c.charCodeAt(0) < 0x20) fail('control character in string');
        parts.push(c);
        i++;
      }
    }
  }
  function object(depth: number): Record<string, unknown> {
    i++; // {
    ws();
    const o: Record<string, unknown> = Object.create(null);
    if (src[i] === '}') { i++; return o; }
    for (;;) {
      ws();
      if (src[i] !== '"') fail('expected string key');
      const key = string();
      ws();
      if (src[i] !== ':') fail('expected colon');
      i++;
      ws();
      const value = anyValue(depth + 1);
      if (key in o) fail('repeated name: ' + key);
      Object.defineProperty(o, key, { value, enumerable: true, writable: true, configurable: true });
      ws();
      const c = src[i];
      if (c === ',') { i++; continue; }
      if (c === '}') { i++; return o; }
      fail('expected , or }');
    }
  }
  function array(depth: number): unknown[] {
    i++; // [
    ws();
    const a: unknown[] = [];
    if (src[i] === ']') { i++; return a; }
    for (;;) {
      ws();
      a.push(anyValue(depth + 1));
      ws();
      const c = src[i];
      if (c === ',') { i++; continue; }
      if (c === ']') { i++; return a; }
      fail('expected , or ]');
    }
  }
  function anyValue(depth: number): unknown {
    if (depth > JSON_MAX_DEPTH) fail('nested too deeply');
    const c = src[i];
    if (c === '{') return object(depth);
    if (c === '[') return array(depth);
    if (c === '"') return string();
    if (c === 't') { literal('true'); return true; }
    if (c === 'f') { literal('false'); return false; }
    if (c === 'n') { literal('null'); return null; }
    return number();
  }

  ws();
  const v = anyValue(0);
  ws();
  if (i !== n) fail('trailing characters');
  return v;
}

// ---------------------------------------------------------------------------
// Canonical base64url (RFC 4648 no-padding alphabet, unused bits zero).

const B64URL_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

function isCanonicalBase64url(s: string): boolean {
  for (let j = 0; j < s.length; j++) {
    if (B64URL_ALPHABET.indexOf(s[j]) === -1) return false;
  }
  const mod = s.length % 4;
  if (mod === 1) return false;
  if (mod === 2) return (B64URL_ALPHABET.indexOf(s[s.length - 1]) & 0x0f) === 0;
  if (mod === 3) return (B64URL_ALPHABET.indexOf(s[s.length - 1]) & 0x03) === 0;
  return true;
}

function decodeUtf8Strict(bytes: Uint8Array): string {
  // ignoreBOM keeps a leading U+FEFF in the string (the default strips it).
  // RFC 8259: a JSON text must not begin with a BOM, so leave it in place
  // for the strict parser to reject.
  return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
}

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

// ---------------------------------------------------------------------------
// Key set fetching and caching.

type KeyEntry = { alg: Alg; key: CryptoKeyT };

function modulusBits(nB64: string): number {
  let bytes: Uint8Array;
  try {
    bytes = base64urlDecode(nB64);
  } catch {
    return 0;
  }
  let lead = 0;
  while (lead < bytes.length && bytes[lead] === 0) lead++;
  const rest = bytes.length - lead;
  if (rest === 0) return 0;
  let hi = bytes[lead];
  let topBits = 0;
  while (hi > 0) { topBits++; hi >>= 1; }
  return rest * 8 - (8 - topBits);
}

// Build kid -> entry; null entry means "present but unusable".
async function buildKeySet(doc: Record<string, unknown>): Promise<Map<string, KeyEntry | null>> {
  const raw = doc['keys'];
  if (!Array.isArray(raw)) throw new Error('keys is not an array');
  if (raw.length > MAX_JWKS_KEYS) throw new Error('too many keys');

  const kidCount = new Map<string, number>();
  for (const jwk of raw) {
    if (isObject(jwk) && typeof jwk['kid'] === 'string' && (jwk['kid'] as string).length > 0) {
      const kid = jwk['kid'] as string;
      kidCount.set(kid, (kidCount.get(kid) ?? 0) + 1);
    }
  }

  const map = new Map<string, KeyEntry | null>();
  for (const jwk of raw) {
    if (!isObject(jwk)) continue;
    const kid = jwk['kid'];
    if (typeof kid !== 'string' || kid.length === 0) continue; // not usable for lookup
    if ((kidCount.get(kid) ?? 0) > 1) { map.set(kid, null); continue; } // duplicate kid: unusable
    const kty = jwk['kty'];
    let alg: Alg | null = null;
    if (kty === 'RSA') alg = 'RS256';
    else if (kty === 'EC' && jwk['crv'] === 'P-256') alg = 'ES256';
    else if (kty === 'OKP' && jwk['crv'] === 'Ed25519') alg = 'EdDSA';
    if (alg === null) { map.set(kid, null); continue; }
    if (jwk['alg'] !== undefined && jwk['alg'] !== alg) { map.set(kid, null); continue; }
    if (jwk['use'] !== undefined && jwk['use'] !== 'sig') { map.set(kid, null); continue; }
    if (alg === 'RS256') {
      const n = jwk['n'];
      if (typeof n !== 'string' || !isCanonicalBase64url(n) || modulusBits(n) < 2048) {
        map.set(kid, null);
        continue;
      }
    }
    try {
      const key = (await importJWK(jwk as Parameters<typeof importJWK>[0], alg)) as unknown as CryptoKeyT;
      map.set(kid, { alg, key });
    } catch {
      map.set(kid, null); // a broken key does not stop the others
    }
  }
  return map;
}

async function readCapped(res: Response): Promise<Uint8Array> {
  if (res.body === null) {
    const buf = await res.arrayBuffer();
    if (buf.byteLength > MAX_JWKS_BYTES) throw new Error('key set too large');
    return new Uint8Array(buf);
  }
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      total += value.length;
      if (total > MAX_JWKS_BYTES) {
        void reader.cancel().catch(() => {});
        throw new Error('key set too large');
      }
      chunks.push(value);
    }
  }
  return concatBytes(chunks);
}

function concatBytes(chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((acc, c) => acc + c.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { out.set(c, off); off += c.length; }
  return out;
}

async function fetchKeySet(url: string): Promise<Map<string, KeyEntry | null>> {
  const res = await fetch(url, {
    redirect: 'manual', // never follow redirects
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
  });
  if (res.status !== 200) throw new Error('status ' + res.status);
  const bytes = await readCapped(res);
  const text = decodeUtf8Strict(bytes);
  const doc = parseJsonStrict(text);
  if (!isObject(doc)) throw new Error('key set is not an object');
  return buildKeySet(doc);
}

export function createKeyStore(url: string) {
  let current: Map<string, KeyEntry | null> | null = null;
  let goodAt = -Infinity; // wall-clock ms of the last good fetch
  let inflight: Promise<void> | null = null;
  let lastKidFetchAt = -Infinity;
  let stopped = false;
  let wake: (() => void) | null = null;

  async function doFetch(): Promise<void> {
    const map = await fetchKeySet(url);
    current = map;
    goodAt = Date.now();
  }

  function sharedFetch(): Promise<void> {
    if (inflight === null) {
      inflight = doFetch().finally(() => { inflight = null; });
    }
    return inflight;
  }

  function sleep(ms: number): Promise<void> {
    return new Promise<void>((resolve) => {
      const t = setTimeout(resolve, ms);
      wake = () => { clearTimeout(t); resolve(); };
    });
  }

  async function loop(): Promise<void> {
    while (!stopped) {
      const ok = await sharedFetch().then(() => true, () => false);
      await sleep(ok ? REFRESH_MS : RETRY_MS);
    }
  }

  // Called when a check asks for a kid that is not in the set. At most one
  // such fetch per second, all kids sharing the one allowance.
  async function forUnknownKid(): Promise<void> {
    const t = Date.now();
    if (t - lastKidFetchAt < KID_FETCH_MIN_MS) return;
    lastKidFetchAt = t;
    await sharedFetch().catch(() => {});
  }

  void loop();

  return {
    lookup(kid: string): KeyEntry | null | undefined {
      return current === null ? undefined : current.get(kid);
    },
    isStale(): boolean {
      return Date.now() - goodAt > STALE_MS;
    },
    forUnknownKid,
    stop(): void {
      stopped = true;
      if (wake) wake();
    },
  };
}

// ---------------------------------------------------------------------------
// Token verification.

type Grant = { action: string; camera: string };

function timeClaim(v: unknown): number | null {
  if (typeof v !== 'number' || !Number.isFinite(v) || v < 0) return null;
  return v;
}

// Returns null when the payload claims are not genuine.
function checkClaims(
  p: Record<string, unknown>,
  now: number,
  issuer: string,
  audience: string,
): { sub: string; grants: Grant[] } | null {
  if (p['iss'] !== issuer) return null;

  const aud = p['aud'];
  if (typeof aud === 'string') {
    if (aud !== audience) return null;
  } else if (Array.isArray(aud)) {
    for (const a of aud) if (typeof a !== 'string') return null;
    if (!aud.includes(audience)) return null;
  } else return null;

  const sub = p['sub'];
  if (typeof sub !== 'string' || sub.length === 0) return null;

  const exp = timeClaim(p['exp']);
  const iat = timeClaim(p['iat']);
  if (exp === null || iat === null) return null;
  let nbf: number | null = null;
  if (p['nbf'] !== undefined) {
    nbf = timeClaim(p['nbf']);
    if (nbf === null) return null;
  }
  if (nbf !== null && now < nbf - CLOCK_LEEWAY) return null;
  if (iat > now + CLOCK_LEEWAY) return null;
  if (now >= exp + CLOCK_LEEWAY) return null;
  if (exp > iat + MAX_LIFETIME) return null;

  const g = p['grants'];
  if (!Array.isArray(g)) return null;
  const grants: Grant[] = [];
  for (const item of g) {
    if (!isObject(item)) return null;
    const keys = Object.keys(item);
    if (keys.length !== 2) return null;
    const a = item['action'];
    const c = item['camera'];
    if (typeof a !== 'string' || typeof c !== 'string') return null;
    grants.push({ action: a, camera: c });
  }
  return { sub, grants };
}

type Verification =
  | { status: 200; sub: string }
  | { status: 401 }
  | { status: 403 };

async function verifySignature(alg: Alg, key: CryptoKeyT, sig: Uint8Array, data: Uint8Array): Promise<boolean> {
  try {
    if (alg === 'RS256') return await webcrypto.subtle.verify('RSASSA-PKCS1-v1_5', key, sig, data);
    if (alg === 'ES256') return await webcrypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, sig, data);
    return await webcrypto.subtle.verify('Ed25519', key, sig, data);
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// HTTP service.

export interface AppOptions {
  port: number;
  issuer: string;
  audience: string;
  jwksUrl: string;
  clockFile: string;
}

export interface AppHandle {
  server: http.Server;
  port: number;
  store: ReturnType<typeof createKeyStore>;
  stop(): Promise<void>;
}

async function readClock(clockFile: string): Promise<number | null> {
  let text: string;
  try {
    text = await fs.readFile(clockFile, 'utf8');
  } catch {
    return null;
  }
  const t = text.trim();
  if (!/^-?\d+$/.test(t)) return null;
  const v = Number(t);
  if (!Number.isSafeInteger(v)) return null;
  return v;
}

async function readBody(req: IncomingMessage): Promise<string | null> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > MAX_BODY_BYTES) return null;
    chunks.push(chunk as Buffer);
  }
  return Buffer.concat(chunks).toString('utf8');
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  if (res.headersSent || res.writableEnded) return;
  res.writeHead(status, { 'content-type': 'application/json' });
  res.end(JSON.stringify(body));
}

async function handleCheck(app: Required<AppOptions>, store: ReturnType<typeof createKeyStore>, req: IncomingMessage, res: ServerResponse): Promise<void> {
  let verified: Verification;
  try {
    const bodyText = await readBody(req);
    if (bodyText === null) return sendJson(res, 400, {});
    let body: unknown;
    try {
      // Strict parse of the request body too: no BOM, no trailing junk,
      // no duplicate names, no over-nesting. Anything else is 400.
      body = parseJsonStrict(bodyText);
    } catch {
      return sendJson(res, 400, {});
    }
    if (!isObject(body)) return sendJson(res, 400, {});
    const token = body['token'];
    const action = body['action'];
    const camera = body['camera'];
    if (typeof token !== 'string' || typeof action !== 'string' || typeof camera !== 'string') {
      return sendJson(res, 400, {});
    }

    const now = await readClock(app.clockFile);
    if (now === null) return sendJson(res, 503, {});

    if (store.isStale()) return sendJson(res, 503, {});

    verified = await verifyToken(token, store, app.issuer, app.audience, now, action, camera);
  } catch {
    verified = { status: 401 };
  }
  if (verified.status === 200) sendJson(res, 200, { sub: verified.sub });
  else if (verified.status === 403) sendJson(res, 403, {});
  else sendJson(res, 401, {});
}

// The heart: is this token genuine, and does it grant this action on camera?
async function verifyToken(
  token: string,
  store: ReturnType<typeof createKeyStore>,
  issuer: string,
  audience: string,
  now: number,
  requestAction: string,
  requestCamera: string,
): Promise<Verification> {
  if (token.length > MAX_TOKEN_CHARS) return { status: 401 };
  const parts = token.split('.');
  if (parts.length !== 3) return { status: 401 };
  const [h, p, s] = parts;
  for (const part of [h, p, s]) {
    if (!isCanonicalBase64url(part)) return { status: 401 };
  }

  let header: Record<string, unknown>;
  let payload: Record<string, unknown>;
  try {
    header = parseJsonStrict(decodeUtf8Strict(base64urlDecode(h))) as Record<string, unknown>;
    payload = parseJsonStrict(decodeUtf8Strict(base64urlDecode(p))) as Record<string, unknown>;
  } catch {
    return { status: 401 };
  }
  const alg = header['alg'];
  if (alg !== 'RS256' && alg !== 'ES256' && alg !== 'EdDSA') return { status: 401 };
  const typ = header['typ'];
  if (typeof typ !== 'string' || typ.toLowerCase() !== 'at+jwt') return { status: 401 };
  const kid = header['kid'];
  if (typeof kid !== 'string' || kid.length === 0) return { status: 401 };
  if ('crit' in header) return { status: 401 };
  // jku, jwk, x5u and x5c are never used: no URL from a token is ever
  // fetched and key material in the header is never trusted. A token that
  // merely carries them is judged on its signature under the kid alone.

  const claims = checkClaims(payload, now, issuer, audience);
  if (claims === null) return { status: 401 };

  let entry = store.lookup(kid);
  if (entry === undefined) {
    await store.forUnknownKid();
    entry = store.lookup(kid);
  }
  if (entry === null || entry === undefined) return { status: 401 };
  if (entry.alg !== alg) return { status: 401 };

  let sig: Uint8Array;
  try {
    sig = base64urlDecode(s);
  } catch {
    return { status: 401 };
  }
  const data = new TextEncoder().encode(h + '.' + p);
  if (!(await verifySignature(alg, entry.key, sig, data))) return { status: 401 };

  const granted = claims.grants.some(
    (g) => g.action === requestAction && (g.camera === requestCamera || g.camera === '*'),
  );
  return granted ? { status: 200, sub: claims.sub } : { status: 403 };
}

export async function startApp(o: AppOptions): Promise<AppHandle> {
  const app: Required<AppOptions> = {
    port: o.port,
    issuer: o.issuer,
    audience: o.audience,
    jwksUrl: o.jwksUrl,
    clockFile: o.clockFile,
  };
  const store = createKeyStore(app.jwksUrl);
  const server = http.createServer((req, res) => {
    const method = req.method ?? 'GET';
    const path = (req.url ?? '/').split('?')[0];
    // Path first: every unknown path (including "/") is 404 whatever the
    // method; only /check on a method other than POST is 405.
    if (path !== '/check') {
      sendJson(res, 404, {});
      return;
    }
    if (method !== 'POST') {
      sendJson(res, 405, {});
      return;
    }
    void handleCheck(app, store, req, res).catch(() => sendJson(res, 401, {}));
  });
  await new Promise<void>((resolve) => server.listen(app.port, '127.0.0.1', resolve));
  const port = (server.address() as AddressInfo).port;
  return {
    server,
    port,
    store,
    stop: async () => {
      store.stop();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

// ---------------------------------------------------------------------------
// Entry point

const invokedAsMain =
  process.argv[1] !== undefined &&
  (process.argv[1].endsWith('/app.ts') || process.argv[1].endsWith('/app.js'));

if (invokedAsMain) {
  const port = Number(process.env.PORT ?? '0');
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    console.error('PORT must be a port number');
    process.exit(1);
  }
  startApp({
    port,
    issuer: process.env.ISSUER ?? '',
    audience: process.env.AUDIENCE ?? '',
    jwksUrl: process.env.JWKS_URL ?? '',
    clockFile: process.env.CLOCK_FILE ?? '',
  })
    .then((h) => {
      console.log('listening on 127.0.0.1:' + h.port);
    })
    .catch((err) => {
      console.error(err);
      process.exit(1);
    });
}
