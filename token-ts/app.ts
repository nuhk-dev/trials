// Signed-token check service. Node 24, TypeScript with erasable syntax only.
//
// JWS/JWK handling is built directly on the official node:crypto primitives:
// the strictness this service needs (canonical unpadded base64url with zero
// unused bits, strict RFC 8259 JSON with no repeated names at any depth and no
// BOM, `crit` refused, per-kid usability rules) is not expressible with
// existing community packages such as `jose`, so those layers are written here
// while all actual signature math stays in node:crypto.
// jku/jwk/x5u/x5c header members are never used and never fetched: they are
// simply ignored, and the signature is only ever checked against the key set.

import http from 'node:http';
import fs from 'node:fs';
import { createPublicKey, verify as cryptoVerify, constants as cc } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import { pathToFileURL } from 'node:url';

const MAX_TOKEN_CHARS = 8192;
const CLOCK_SKEW_SEC = 30;
const MAX_LIFE_SEC = 3600;
const MAX_JWKS_BYTES = 256 * 1024;
const MAX_BODY_BYTES = 16 * 1024;

type Entry =
  | { status: 'ok'; key: KeyObject; alg: string | undefined; kty: string; crv: string }
  | { status: 'bad' }
  | { status: 'conflict' };
type EntryOk = Extract<Entry, { status: 'ok' }>;

type Verdict = { status: number; sub?: string };
const NO: Verdict = { status: 401 };
const UNAVAILABLE: Verdict = { status: 503 };

export type Service = { port: number; close: () => Promise<void> };

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => {
    const t = setTimeout(resolve, ms);
    t.unref();
  });
}

function numEnv(v: string | undefined, def: number): number {
  if (v === undefined || v === '') return def;
  const n = Number(v);
  return Number.isFinite(n) && n > 0 ? n : def;
}

// ---------------------------------------------------------------- base64url

// Strict: unpadded, single canonical spelling (unused bits zero), safe alphabet only.
export function decodeB64urlStrict(s: string): Buffer | null {
  if (s.length === 0 || s.length % 4 === 1) return null;
  if (!/^[A-Za-z0-9_-]+$/.test(s)) return null;
  const buf = Buffer.from(s, 'base64url');
  if (buf.toString('base64url') !== s) return null;
  return buf;
}

// ------------------------------------------------------------- strict JSON
// A JSON parser that rejects repeated names in one object at any depth
// (no mainstream library does this), non-finite numbers (e.g. 1e999) and
// nesting beyond MAX_JSON_DEPTH. It follows RFC 8259 exactly: U+FEFF is not
// whitespace, so a BOM — which TextDecoder would otherwise strip — is refused.

const MAX_JSON_DEPTH = 200;

class JsonError extends Error {}

function parseStrictJsonNoDup(s: string): unknown {
  let i = 0;
  const len = s.length;
  let depth = 0;

  function fail(msg: string): never {
    throw new JsonError(msg);
  }
  function ws(): void {
    while (i < len) {
      const c = s.charCodeAt(i);
      if (c === 32 || c === 9 || c === 10 || c === 13) i++;
      else break;
    }
  }
  function isDigit(): boolean {
    const c = s.charCodeAt(i);
    return c >= 48 && c <= 57;
  }
  function value(): unknown {
    if (i >= len) fail('eof');
    const c = s[i]!;
    if (c === '{') return object();
    if (c === '[') return array();
    if (c === '"') return str();
    if (c === 't') return literal('true', true);
    if (c === 'f') return literal('false', false);
    if (c === 'n') return literal('null', null);
    if (c === '-' || (c >= '0' && c <= '9')) return num();
    fail('value');
  }
  function literal(t: string, v: unknown): unknown {
    if (s.startsWith(t, i)) {
      i += t.length;
      return v;
    }
    fail('literal');
  }
  function num(): number {
    const start = i;
    if (s[i] === '-') i++;
    if (s[i] === '0') i++;
    else if (s.charCodeAt(i) >= 49 && s.charCodeAt(i) <= 57) {
      while (isDigit()) i++;
    } else fail('number');
    if (s[i] === '.') {
      i++;
      if (!isDigit()) fail('number');
      while (isDigit()) i++;
    }
    if (s[i] === 'e' || s[i] === 'E') {
      i++;
      if (s[i] === '+' || s[i] === '-') i++;
      if (!isDigit()) fail('number');
      while (isDigit()) i++;
    }
    const n = Number(s.slice(start, i));
    if (!Number.isFinite(n)) fail('number overflow');
    return n;
  }
  function str(): string {
    i++; // opening quote
    let out = '';
    let chunkStart = i;
    while (i < len) {
      const c = s.charCodeAt(i);
      if (c === 34) {
        out += s.slice(chunkStart, i);
        i++;
        return out;
      }
      if (c === 92) {
        out += s.slice(chunkStart, i);
        i++;
        const e = s[i];
        if (e === '"' || e === '\\' || e === '/') {
          out += e;
          i++;
        } else if (e === 'b') { out += '\b'; i++; }
        else if (e === 'f') { out += '\f'; i++; }
        else if (e === 'n') { out += '\n'; i++; }
        else if (e === 'r') { out += '\r'; i++; }
        else if (e === 't') { out += '\t'; i++; }
        else if (e === 'u') {
          const hex = s.slice(i + 1, i + 5);
          if (!/^[0-9a-fA-F]{4}$/.test(hex)) fail('escape');
          out += String.fromCharCode(parseInt(hex, 16));
          i += 5;
        } else fail('escape');
        chunkStart = i;
      } else if (c < 32) {
        fail('control character');
      } else {
        i++;
      }
    }
    fail('unterminated string');
  }
  function object(): Record<string, unknown> {
    if (depth >= MAX_JSON_DEPTH) fail('depth');
    depth++;
    try {
      i++; // {
      const obj: Record<string, unknown> = Object.create(null);
      const seen = new Set<string>();
      ws();
      if (s[i] === '}') {
        i++;
        return obj;
      }
      for (;;) {
        ws();
        if (s[i] !== '"') fail('key');
        const k = str();
        if (seen.has(k)) fail('duplicate key');
        seen.add(k);
        ws();
        if (s[i] !== ':') fail('colon');
        i++;
        ws();
        obj[k] = value();
        ws();
        const c = s[i];
        if (c === ',') {
          i++;
          continue;
        }
        if (c === '}') {
          i++;
          return obj;
        }
        fail('object');
      }
    } finally {
      depth--;
    }
  }
  function array(): unknown[] {
    if (depth >= MAX_JSON_DEPTH) fail('depth');
    depth++;
    try {
      i++; // [
      const arr: unknown[] = [];
      ws();
      if (s[i] === ']') {
        i++;
        return arr;
      }
      for (;;) {
        ws();
        arr.push(value());
        ws();
        const c = s[i];
        if (c === ',') {
          i++;
          continue;
        }
        if (c === ']') {
          i++;
          return arr;
        }
        fail('array');
      }
    } finally {
      depth--;
    }
  }

  ws();
  const v = value();
  ws();
  if (i !== len) fail('trailing input');
  return v;
}

// Decodes UTF-8 strictly (fatal), parses strict JSON, requires a top-level object.
// ignoreBOM keeps a leading U+FEFF visible to the parser (TextDecoder strips it
// by default) so RFC-8259-strict input can refuse a BOM.
export function parseJsonObjectStrict(buf: Buffer): object | null {
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength));
  } catch {
    return null;
  }
  try {
    const v = parseStrictJsonNoDup(text);
    if (typeof v === 'object' && v !== null && !Array.isArray(v)) return v as object;
    return null;
  } catch {
    return null;
  }
}

function isClaimNumber(v: unknown): v is number {
  return typeof v === 'number' && Number.isFinite(v) && v >= 0;
}

// ------------------------------------------------------------------ service

export async function createService(env: Record<string, string | undefined>): Promise<Service> {
  const issuer = env['ISSUER'] ?? '';
  const audience = env['AUDIENCE'] ?? '';
  const jwksUrl = env['JWKS_URL'] ?? '';
  const clockFile = env['CLOCK_FILE'] ?? '';
  const port = numEnv(env['PORT'], 0);

  // Timing knobs; defaults per spec. Overridable so tests can run fast.
  const fetchIntervalMs = numEnv(env['TTS_FETCH_INTERVAL_MS'], 5000);
  const retryMs = numEnv(env['TTS_RETRY_MS'], 1000);
  const kidMinIntervalMs = numEnv(env['TTS_KID_MIN_INTERVAL_MS'], 1000);
  const staleMs = numEnv(env['TTS_STALE_MS'], 20000);
  const fetchTimeoutMs = numEnv(env['TTS_FETCH_TIMEOUT_MS'], 2000);

  let keysetMap: Map<string, Entry> = new Map();
  let lastSuccessAt = 0;
  let nextAllowedAt = 0;
  let kidFetchAt = Number.NEGATIVE_INFINITY;
  let inflight: Promise<void> | null = null;
  const shutdown = new AbortController();

  function isStale(): boolean {
    return lastSuccessAt === 0 || Date.now() - lastSuccessAt > staleMs;
  }

  // ---------------------------------------------------------------- keys

  function importKey(jwk: any): Entry {
    const alg = jwk['alg'];
    if (alg !== undefined && typeof alg !== 'string') return { status: 'bad' };
    const kty = jwk['kty'];
    const crv = typeof jwk['crv'] === 'string' ? (jwk['crv'] as string) : '';
    let key: KeyObject;
    try {
      key = createPublicKey({ format: 'jwk', key: jwk });
    } catch {
      return { status: 'bad' };
    }
    if (kty === 'RSA') {
      const d = key.asymmetricKeyDetails;
      if (!d || typeof d.modulusLength !== 'number' || d.modulusLength < 2048) return { status: 'bad' };
      return { status: 'ok', key, alg, kty, crv };
    }
    if (kty === 'EC') {
      if (crv !== 'P-256') return { status: 'bad' };
      const d = key.asymmetricKeyDetails;
      if (d && d.namedCurve !== undefined && d.namedCurve !== 'prime256v1') return { status: 'bad' };
      return { status: 'ok', key, alg, kty, crv };
    }
    if (kty === 'OKP') {
      if (crv !== 'Ed25519') return { status: 'bad' };
      return { status: 'ok', key, alg, kty, crv };
    }
    return { status: 'bad' };
  }

  function buildKeyset(jwks: any): Map<string, Entry> | null {
    if (typeof jwks !== 'object' || jwks === null || Array.isArray(jwks)) return null;
    const keys = jwks['keys'];
    if (!Array.isArray(keys)) return null;
    const counts = new Map<string, number>();
    const items: Array<{ kid: string; jwk: any }> = [];
    for (const jwk of keys) {
      if (typeof jwk !== 'object' || jwk === null || Array.isArray(jwk)) continue;
      const kid = jwk['kid'];
      if (typeof kid !== 'string' || kid.length === 0) continue;
      counts.set(kid, (counts.get(kid) ?? 0) + 1);
      items.push({ kid, jwk });
    }
    const map = new Map<string, Entry>();
    for (const [kid, n] of counts) {
      if (n > 1) map.set(kid, { status: 'conflict' }); // one kid, two keys: unusable
    }
    for (const item of items) {
      if (map.has(item.kid)) continue;
      const use = item.jwk['use'];
      if (use !== undefined && use !== 'sig') {
        map.set(item.kid, { status: 'bad' });
        continue;
      }
      map.set(item.kid, importKey(item.jwk));
    }
    return map;
  }

  async function tryFetch(): Promise<boolean> {
    if (jwksUrl === '') return false;
    const signal = AbortSignal.any([AbortSignal.timeout(fetchTimeoutMs), shutdown.signal]);
    let resp: Response;
    try {
      resp = await fetch(jwksUrl, { redirect: 'manual', signal });
    } catch {
      return false;
    }
    let consumed = false;
    try {
      if (resp.status !== 200) return false; // includes any 3xx: redirects are not followed
      const cl = resp.headers.get('content-length');
      if (cl !== null && Number(cl) > MAX_JWKS_BYTES) return false;
      const reader = resp.body?.getReader();
      if (!reader) return false;
      const chunks: Buffer[] = [];
      let total = 0;
      for (;;) {
        const r = await reader.read();
        if (r.done) break;
        if (r.value === undefined) continue;
        total += r.value.byteLength;
        if (total > MAX_JWKS_BYTES) return false;
        chunks.push(Buffer.from(r.value));
      }
      consumed = true;
      let text: string;
      try {
        text = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks));
      } catch {
        return false;
      }
      let parsed: any;
      try {
        parsed = JSON.parse(text);
      } catch {
        return false;
      }
      const built = buildKeyset(parsed);
      if (built === null) return false;
      keysetMap = built;
      return true;
    } catch {
      return false;
    } finally {
      if (!consumed) {
        resp.body?.cancel().catch(() => {});
      }
    }
  }

  async function runFetch(): Promise<void> {
    let ok = false;
    try {
      ok = await tryFetch();
    } catch {
      ok = false;
    }
    const now = Date.now();
    if (ok) {
      lastSuccessAt = now;
      nextAllowedAt = now + fetchIntervalMs;
    } else {
      nextAllowedAt = now + retryMs; // keep last good set, try again each second
    }
  }

  function doFetch(): Promise<void> {
    if (inflight) return inflight;
    const p = runFetch().finally(() => {
      inflight = null;
    });
    inflight = p;
    return p;
  }

  async function fetchForUnknownKid(): Promise<void> {
    if (inflight) {
      await inflight;
      return;
    }
    const wait = kidFetchAt + kidMinIntervalMs - Date.now();
    if (wait > 0) {
      await sleep(wait);
      if (inflight) {
        await inflight;
        return;
      }
    }
    kidFetchAt = Date.now(); // unknown kids cause at most one fetch a second between them all
    await doFetch();
  }

  // ---------------------------------------------------------------- verify

  function verifySig(e: EntryOk, alg: string, data: Buffer, sig: Buffer): boolean {
    if (e.alg !== undefined && e.alg !== alg) return false;
    try {
      if (alg === 'RS256') {
        return e.kty === 'RSA' && cryptoVerify('RSA-SHA256', data, { key: e.key, padding: cc.RSA_PKCS1_PADDING } as unknown as KeyObject, sig);
      }
      if (alg === 'ES256') {
        return e.kty === 'EC' && e.crv === 'P-256' && cryptoVerify('sha256', data, { key: e.key, dsaEncoding: 'ieee-p1363' } as unknown as KeyObject, sig);
      }
      if (alg === 'EdDSA') {
        return e.kty === 'OKP' && e.crv === 'Ed25519' && cryptoVerify(null, data, e.key, sig);
      }
    } catch {
      return false;
    }
    return false;
  }

  function readClockNow(): number | null {
    try {
      const raw = fs.readFileSync(clockFile, 'utf8');
      if (!/^\s*\d+\s*$/.test(raw)) return null;
      const n = Number(raw.trim());
      if (!Number.isSafeInteger(n)) return null;
      return n;
    } catch {
      return null;
    }
  }

  async function checkToken(token: string, action: string, camera: string, now: number, checkStart: number): Promise<Verdict> {
    if (token.length > MAX_TOKEN_CHARS) return NO;
    const parts = token.split('.');
    if (parts.length !== 3) return NO;
    const h = decodeB64urlStrict(parts[0]!);
    const p = decodeB64urlStrict(parts[1]!);
    const sig = decodeB64urlStrict(parts[2]!);
    if (h === null || p === null || sig === null) return NO;
    const header = parseJsonObjectStrict(h);
    const payload = parseJsonObjectStrict(p);
    if (header === null || payload === null) return NO;
    const anyH = header as any;
    const anyP = payload as any;

    const alg = anyH['alg'];
    if (alg !== 'RS256' && alg !== 'ES256' && alg !== 'EdDSA') return NO;
    const typ = anyH['typ'];
    if (typeof typ !== 'string' || typ.toLowerCase() !== 'at+jwt') return NO;
    const kid = anyH['kid'];
    if (typeof kid !== 'string' || kid.length === 0) return NO;
    if ('crit' in anyH) return NO;
    // jku/jwk/x5u/x5c are never used and never fetched: presence alone is not
    // a reason to refuse. Verification below uses only the kid from the key
    // set, so an attacker's own key material in these members cannot validate.

    let entry = keysetMap.get(kid);
    if (entry === undefined) {
      if (lastSuccessAt > checkStart) return NO; // a good fetch already landed after we started
      await fetchForUnknownKid();
      if (isStale()) return UNAVAILABLE;
      entry = keysetMap.get(kid);
      if (entry === undefined) return NO;
    }
    if (entry.status !== 'ok') return NO;

    const signingInput = Buffer.from(parts[0]! + '.' + parts[1]!, 'ascii');
    if (!verifySig(entry, alg, signingInput, sig)) return NO;

    if (anyP['iss'] !== issuer) return NO;
    const aud = anyP['aud'];
    if (typeof aud === 'string') {
      if (aud !== audience) return NO;
    } else if (Array.isArray(aud)) {
      if (!aud.every((x: unknown) => typeof x === 'string')) return NO;
      if (!aud.includes(audience)) return NO;
    } else {
      return NO;
    }
    const sub = anyP['sub'];
    if (typeof sub !== 'string' || sub.length === 0) return NO;

    const exp = anyP['exp'];
    const iat = anyP['iat'];
    if (!isClaimNumber(exp) || !isClaimNumber(iat)) return NO;
    const nbf = anyP['nbf'];
    if (nbf !== undefined) {
      if (!isClaimNumber(nbf)) return NO;
      if (nbf - CLOCK_SKEW_SEC > now) return NO;
    }
    if (now >= exp + CLOCK_SKEW_SEC) return NO;
    if (iat > now + CLOCK_SKEW_SEC) return NO;
    if (exp > iat + MAX_LIFE_SEC) return NO;

    const grants = anyP['grants'];
    if (!Array.isArray(grants)) return NO;
    let matched = false;
    for (const g of grants) {
      if (typeof g !== 'object' || g === null || Array.isArray(g)) return NO;
      if (!('action' in g) || !('camera' in g) || Object.keys(g).length !== 2) return NO;
      const ga = g['action'];
      const gc = g['camera'];
      if (typeof ga !== 'string' || typeof gc !== 'string') return NO;
      if (ga === action && (gc === camera || gc === '*')) matched = true;
    }
    if (!matched) return { status: 403 };
    return { status: 200, sub };
  }

  // ------------------------------------------------------------------- http

  function readBody(req: http.IncomingMessage, max: number): Promise<Buffer> {
    return new Promise<Buffer>((resolve, reject) => {
      const chunks: Buffer[] = [];
      let total = 0;
      let over = false;
      let ended = false;
      req.on('data', (c: Buffer) => {
        if (over) return;
        total += c.length;
        if (total > max) {
          over = true;
          chunks.length = 0;
          return;
        }
        chunks.push(c);
      });
      req.on('end', () => {
        ended = true;
        if (over) reject(new Error('body too large'));
        else resolve(Buffer.concat(chunks));
      });
      req.on('aborted', () => {
        if (!ended) reject(new Error('aborted'));
      });
      req.on('error', () => {
        if (!ended) reject(new Error('request error'));
      });
    });
  }

  function send(res: http.ServerResponse, code: number, obj?: unknown): void {
    if (res.headersSent) return;
    const body = obj === undefined ? '{}' : JSON.stringify(obj);
    res.writeHead(code, {
      'content-type': 'application/json',
      'content-length': String(Buffer.byteLength(body)),
    });
    res.end(body);
  }

  async function handle(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    try {
      let pathname = '';
      try {
        pathname = new URL(req.url ?? '', 'http://127.0.0.1').pathname;
      } catch {
        return send(res, 404);
      }
      if (pathname !== '/check') return send(res, 404);
      if (req.method !== 'POST') return send(res, 405);

      let raw: Buffer;
      try {
        raw = await readBody(req, MAX_BODY_BYTES);
      } catch {
        return send(res, 400);
      }
      let body: any;
      try {
        body = JSON.parse(raw.toString('utf8'));
      } catch {
        return send(res, 400);
      }
      if (typeof body !== 'object' || body === null || Array.isArray(body)) return send(res, 400);
      for (const k of Object.keys(body)) {
        if (k !== 'token' && k !== 'action' && k !== 'camera') return send(res, 400);
      }
      const token = body['token'];
      const action = body['action'];
      const camera = body['camera'];
      if (typeof token !== 'string' || typeof action !== 'string' || typeof camera !== 'string') {
        return send(res, 400);
      }

      const now = readClockNow();
      if (now === null) return send(res, 503);
      if (isStale()) return send(res, 503);

      const checkStart = Date.now();
      const verdict = await checkToken(token, action, camera, now, checkStart);
      send(res, verdict.status, verdict.sub !== undefined ? { sub: verdict.sub } : undefined);
    } catch {
      send(res, 503);
    }
  }

  const server = http.createServer((req, res) => {
    void handle(req, res);
  });
  server.on('clientError', (_err, socket) => {
    try {
      socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
    } catch {
      // nothing sensible left to do
    }
  });

  await new Promise<void>((resolve, reject) => {
    const onError = (err: Error): void => {
      server.removeListener('listening', onListening);
      reject(err);
    };
    const onListening = (): void => {
      server.removeListener('error', onError);
      resolve();
    };
    server.once('error', onError);
    server.once('listening', onListening);
    server.listen(port, '127.0.0.1');
  });
  const addr = server.address();
  const boundPort = typeof addr === 'object' && addr !== null ? addr.port : port;

  // Key-set scheduler: fetched at start, then every 5 s; a failed fetch retries every 1 s.
  const timer = setInterval(() => {
    if (Date.now() >= nextAllowedAt) void doFetch();
  }, 250);
  timer.unref();
  void doFetch();

  return {
    port: boundPort,
    close: async () => {
      clearInterval(timer);
      shutdown.abort();
      server.closeAllConnections();
      await new Promise<void>((r) => {
        server.close(() => {
          r();
        });
      });
    },
  };
}

const metaMain = (import.meta as unknown as { main?: boolean }).main === true;
const isMain = metaMain || (process.argv[1] !== undefined && pathToFileURL(process.argv[1]).href === import.meta.url);
if (isMain) {
  createService(process.env).then(
    (svc) => {
      process.stderr.write('listening on 127.0.0.1:' + svc.port + '\n');
    },
    (err: unknown) => {
      process.stderr.write('fatal: ' + (err instanceof Error ? err.message : String(err)) + '\n');
      process.exitCode = 1;
    },
  );
}
