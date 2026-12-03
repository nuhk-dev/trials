// Token check service. Node 24, run with `node app.ts` (types are stripped).
// No enums, namespaces or parameter properties are used.

import http from 'node:http';
import crypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { performance } from 'node:perf_hooks';

const PORT = Number(process.env.PORT);
const ISSUER: string | undefined = process.env.ISSUER;
const AUDIENCE: string | undefined = process.env.AUDIENCE;
const JWKS_URL: string = process.env.JWKS_URL ?? '';
const CLOCK_FILE: string = process.env.CLOCK_FILE ?? '';

const MAX_TOKEN = 8192;
const MAX_BODY = 64 * 1024;
const MAX_JWKS = 256 * 1024;
const FETCH_TIMEOUT_MS = 2000;
const REFRESH_OK_MS = 5000;
const REFRESH_FAIL_MS = 1000;
const STALE_MS = 20000;
const ON_DEMAND_GAP_MS = 1000;
const LEEWAY = 30;
const MAX_LIFETIME = 3600;

const UTF8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

function nowMs(): number {
  return performance.now();
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, Math.max(0, ms)));
}

function isObj(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function has(o: object, k: string): boolean {
  return Object.prototype.hasOwnProperty.call(o, k);
}

// ---------------------------------------------------------------------------
// Strict JSON (RFC 8259) parser that detects repeated member names.
// mark=false: any repeated name throws.
// mark=true: objects with repeated names (or containing such) are recorded.
// ---------------------------------------------------------------------------

const NUM_RE = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;
const HEX4_RE = /^[0-9a-fA-F]{4}$/;

class StrictJson {
  s: string;
  i: number;
  mark: boolean;
  directDup: WeakSet<object>;
  tainted: WeakSet<object>;

  constructor(s: string, mark: boolean) {
    this.s = s;
    this.i = 0;
    this.mark = mark;
    this.directDup = new WeakSet();
    this.tainted = new WeakSet();
  }

  fail(): never {
    throw new SyntaxError('invalid JSON');
  }

  ws(): void {
    const s = this.s;
    let i = this.i;
    while (i < s.length) {
      const c = s.charCodeAt(i);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) i++;
      else break;
    }
    this.i = i;
  }

  parseAll(): unknown {
    this.ws();
    const v = this.value();
    this.ws();
    if (this.i !== this.s.length) this.fail();
    return v;
  }

  value(): unknown {
    const s = this.s;
    const c = s.charCodeAt(this.i);
    if (c === 0x7b) return this.object();
    if (c === 0x5b) return this.array();
    if (c === 0x22) return this.string();
    if (c === 0x74) {
      if (s.startsWith('true', this.i)) {
        this.i += 4;
        return true;
      }
      this.fail();
    }
    if (c === 0x66) {
      if (s.startsWith('false', this.i)) {
        this.i += 5;
        return false;
      }
      this.fail();
    }
    if (c === 0x6e) {
      if (s.startsWith('null', this.i)) {
        this.i += 4;
        return null;
      }
      this.fail();
    }
    if (c === 0x2d || (c >= 0x30 && c <= 0x39)) return this.number();
    this.fail();
  }

  number(): number {
    NUM_RE.lastIndex = this.i;
    const m = NUM_RE.exec(this.s);
    if (m === null || m.index !== this.i) this.fail();
    this.i += m[0].length;
    return Number(m[0]);
  }

  hex4(p: number): number {
    if (p + 4 > this.s.length) this.fail();
    const h = this.s.slice(p, p + 4);
    if (!HEX4_RE.test(h)) this.fail();
    return parseInt(h, 16);
  }

  string(): string {
    const s = this.s;
    let i = this.i + 1;
    let start = i;
    let out = '';
    for (;;) {
      if (i >= s.length) this.fail();
      const c = s.charCodeAt(i);
      if (c === 0x22) {
        out += s.slice(start, i);
        this.i = i + 1;
        return out;
      }
      if (c < 0x20) this.fail();
      if (c === 0x5c) {
        out += s.slice(start, i);
        const e = s.charCodeAt(i + 1);
        switch (e) {
          case 0x22: out += '"'; i += 2; break;
          case 0x5c: out += '\\'; i += 2; break;
          case 0x2f: out += '/'; i += 2; break;
          case 0x62: out += '\b'; i += 2; break;
          case 0x66: out += '\f'; i += 2; break;
          case 0x6e: out += '\n'; i += 2; break;
          case 0x72: out += '\r'; i += 2; break;
          case 0x74: out += '\t'; i += 2; break;
          case 0x75: {
            const cu = this.hex4(i + 2);
            i += 6;
            if (cu >= 0xd800 && cu <= 0xdbff) {
              if (s.charCodeAt(i) !== 0x5c || s.charCodeAt(i + 1) !== 0x75) this.fail();
              const lo = this.hex4(i + 2);
              if (lo < 0xdc00 || lo > 0xdfff) this.fail();
              i += 6;
              out += String.fromCharCode(cu, lo);
            } else if (cu >= 0xdc00 && cu <= 0xdfff) {
              this.fail();
            } else {
              out += String.fromCharCode(cu);
            }
            break;
          }
          default:
            this.fail();
        }
        start = i;
        continue;
      }
      i++;
    }
  }

  array(): unknown[] {
    const arr: unknown[] = [];
    let taint = false;
    this.i++;
    this.ws();
    if (this.s.charCodeAt(this.i) === 0x5d) {
      this.i++;
      return arr;
    }
    for (;;) {
      this.ws();
      const v = this.value();
      if (v !== null && typeof v === 'object' && this.tainted.has(v)) taint = true;
      arr.push(v);
      this.ws();
      const c = this.s.charCodeAt(this.i);
      if (c === 0x2c) {
        this.i++;
        continue;
      }
      if (c === 0x5d) {
        this.i++;
        break;
      }
      this.fail();
    }
    if (taint) this.tainted.add(arr);
    return arr;
  }

  object(): Record<string, unknown> {
    const obj: Record<string, unknown> = Object.create(null);
    const seen = new Set<string>();
    let taint = false;
    this.i++;
    this.ws();
    if (this.s.charCodeAt(this.i) === 0x7d) {
      this.i++;
      return obj;
    }
    for (;;) {
      this.ws();
      if (this.s.charCodeAt(this.i) !== 0x22) this.fail();
      const k = this.string();
      this.ws();
      if (this.s.charCodeAt(this.i) !== 0x3a) this.fail();
      this.i++;
      this.ws();
      const v = this.value();
      if (v !== null && typeof v === 'object' && this.tainted.has(v)) taint = true;
      if (seen.has(k)) {
        if (!this.mark) this.fail();
        this.directDup.add(obj);
        taint = true;
      } else {
        seen.add(k);
        obj[k] = v;
      }
      this.ws();
      const c = this.s.charCodeAt(this.i);
      if (c === 0x2c) {
        this.i++;
        continue;
      }
      if (c === 0x7d) {
        this.i++;
        break;
      }
      this.fail();
    }
    if (taint) this.tainted.add(obj);
    return obj;
  }
}

// Parse JSON bytes strictly; any repeated name anywhere -> null.
function parseStrictObject(bytes: Buffer): Record<string, unknown> | null {
  try {
    const text = UTF8.decode(bytes);
    const v = new StrictJson(text, false).parseAll();
    return isObj(v) ? v : null;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// base64url, canonical and unpadded
// ---------------------------------------------------------------------------

const B64U_RE = /^[A-Za-z0-9_-]*$/;

function b64uDecode(s: unknown): Buffer | null {
  if (typeof s !== 'string') return null;
  if (!B64U_RE.test(s)) return null;
  if (s.length % 4 === 1) return null;
  const b = Buffer.from(s, 'base64url');
  if (b.toString('base64url') !== s) return null;
  return b;
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

type Alg = 'RS256' | 'ES256' | 'EdDSA';

interface KeyEntry {
  alg: Alg;
  key: crypto.KeyObject;
  sigLen: number;
}

interface KeySet {
  usable: Map<string, KeyEntry>;
  kids: Set<string>; // every kid named in the set, usable or not
}

function bytesToBigInt(b: Buffer): bigint {
  if (b.length === 0) return 0n;
  return BigInt('0x' + b.toString('hex'));
}

function buildKey(k: Record<string, unknown>): KeyEntry | null {
  if (has(k, 'use') && k.use !== 'sig') return null;
  let alg: Alg;
  let jwk: Record<string, string>;
  if (k.kty === 'RSA') {
    const n = b64uDecode(k.n);
    const e = b64uDecode(k.e);
    if (n === null || e === null || n.length === 0 || e.length === 0) return null;
    const ev = bytesToBigInt(e);
    if (ev < 3n || ev % 2n !== 1n) return null;
    alg = 'RS256';
    jwk = { kty: 'RSA', n: k.n as string, e: k.e as string };
  } else if (k.kty === 'EC') {
    if (k.crv !== 'P-256') return null;
    const x = b64uDecode(k.x);
    const y = b64uDecode(k.y);
    if (x === null || y === null || x.length !== 32 || y.length !== 32) return null;
    alg = 'ES256';
    jwk = { kty: 'EC', crv: 'P-256', x: k.x as string, y: k.y as string };
  } else if (k.kty === 'OKP') {
    if (k.crv !== 'Ed25519') return null;
    const x = b64uDecode(k.x);
    if (x === null || x.length !== 32) return null;
    alg = 'EdDSA';
    jwk = { kty: 'OKP', crv: 'Ed25519', x: k.x as string };
  } else {
    return null;
  }
  if (has(k, 'alg') && k.alg !== alg) return null;

  let key: crypto.KeyObject;
  try {
    key = crypto.createPublicKey({ key: jwk, format: 'jwk' } as crypto.JsonWebKeyInput);
  } catch {
    return null;
  }
  if (key.type !== 'public') return null;
  const det = key.asymmetricKeyDetails ?? {};
  if (alg === 'RS256') {
    if (key.asymmetricKeyType !== 'rsa') return null;
    const bits = det.modulusLength;
    if (typeof bits !== 'number' || bits < 2048) return null;
    return { alg, key, sigLen: Math.ceil(bits / 8) };
  }
  if (alg === 'ES256') {
    if (key.asymmetricKeyType !== 'ec') return null;
    if (det.namedCurve !== 'prime256v1' && det.namedCurve !== 'P-256') return null;
    return { alg, key, sigLen: 64 };
  }
  if (key.asymmetricKeyType !== 'ed25519') return null;
  return { alg, key, sigLen: 64 };
}

function parseKeySet(body: Buffer): KeySet | null {
  let top: unknown;
  let parser: StrictJson;
  try {
    const text = UTF8.decode(body);
    parser = new StrictJson(text, true);
    top = parser.parseAll();
  } catch {
    return null;
  }
  if (!isObj(top) || parser.directDup.has(top)) return null;
  const keys = top.keys;
  if (!Array.isArray(keys)) return null;

  const counts = new Map<string, number>();
  for (const k of keys) {
    if (isObj(k) && typeof k.kid === 'string') {
      counts.set(k.kid, (counts.get(k.kid) ?? 0) + 1);
    }
  }
  const usable = new Map<string, KeyEntry>();
  const kids = new Set<string>(counts.keys());
  for (const k of keys) {
    if (!isObj(k)) continue;
    if (parser.tainted.has(k)) continue;
    const kid = k.kid;
    if (typeof kid !== 'string' || kid === '') continue;
    if (counts.get(kid) !== 1) continue;
    let entry: KeyEntry | null = null;
    try {
      entry = buildKey(k);
    } catch {
      entry = null;
    }
    if (entry !== null) usable.set(kid, entry);
  }
  return { usable, kids };
}

function fetchOnce(): Promise<KeySet | null> {
  return new Promise((resolve) => {
    let done = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let req: http.ClientRequest | undefined;
    const finish = (v: KeySet | null): void => {
      if (done) return;
      done = true;
      if (timer !== undefined) clearTimeout(timer);
      if (v === null && req !== undefined) {
        try {
          req.destroy();
        } catch {
          // ignore
        }
      }
      resolve(v);
    };
    timer = setTimeout(() => finish(null), FETCH_TIMEOUT_MS);
    try {
      req = http.get(
        JWKS_URL,
        { agent: false, headers: { accept: 'application/json' } },
        (res) => {
          if (res.statusCode !== 200) {
            res.resume();
            finish(null);
            return;
          }
          const cl = Number(res.headers['content-length']);
          if (Number.isFinite(cl) && cl > MAX_JWKS) {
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
            if (done) return;
            if (!res.complete) {
              finish(null);
              return;
            }
            let ks: KeySet | null = null;
            try {
              ks = parseKeySet(Buffer.concat(chunks));
            } catch {
              ks = null;
            }
            finish(ks);
          });
          res.on('error', () => finish(null));
          res.on('aborted', () => finish(null));
          res.on('close', () => finish(null));
        },
      );
      req.on('error', () => finish(null));
    } catch {
      finish(null);
    }
  });
}

let current: KeySet | null = null;
let lastGood: number | null = null;
let seqStarted = 0;
let seqApplied = 0;

async function doFetch(): Promise<boolean> {
  const seq = ++seqStarted;
  let ks: KeySet | null = null;
  try {
    ks = await fetchOnce();
  } catch {
    ks = null;
  }
  if (ks === null) return false;
  if (seq > seqApplied) {
    seqApplied = seq;
    current = ks;
  }
  const t = nowMs();
  if (lastGood === null || t > lastGood) lastGood = t;
  return true;
}

async function refreshLoop(): Promise<void> {
  for (;;) {
    const start = nowMs();
    let ok = false;
    try {
      ok = await doFetch();
    } catch {
      ok = false;
    }
    await sleep(start + (ok ? REFRESH_OK_MS : REFRESH_FAIL_MS) - nowMs());
  }
}

// On-demand fetches for unknown kids: at most one start per second overall.
// Checks arriving while one is scheduled (not yet started) share it; checks
// arriving after it started schedule the next one, so every waiting check
// sees a fetch that began after it arrived.
let lastOnDemand = -Infinity;
let onDemandNext: Promise<void> | null = null;

function onDemandFetch(): Promise<void> {
  if (onDemandNext !== null) return onDemandNext;
  const p: Promise<void> = (async () => {
    await null;
    const wait = lastOnDemand + ON_DEMAND_GAP_MS - nowMs();
    if (wait > 0) await sleep(wait);
    if (onDemandNext === p) onDemandNext = null;
    lastOnDemand = nowMs();
    try {
      await doFetch();
    } catch {
      // ignore
    }
  })();
  onDemandNext = p;
  return p;
}

function isStale(): boolean {
  return lastGood === null || nowMs() - lastGood > STALE_MS;
}

// ---------------------------------------------------------------------------
// Clock
// ---------------------------------------------------------------------------

const CLOCK_RE = /^[ \t\r\n]*([0-9]+)[ \t\r\n]*$/;

async function readClock(): Promise<number | null> {
  try {
    if (CLOCK_FILE === '') return null;
    const text = await readFile(CLOCK_FILE, 'utf8');
    const m = CLOCK_RE.exec(text);
    if (m === null) return null;
    const n = Number(m[1]);
    if (!Number.isSafeInteger(n)) return null;
    return n;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Token check
// ---------------------------------------------------------------------------

type Verdict = { code: 200; sub: string } | { code: 401 } | { code: 403 };

const DENY: Verdict = { code: 401 };
const TYP_RE = /^[aA][tT]\+[jJ][wW][tT]$/;

function timeClaim(v: unknown): number | null {
  if (typeof v !== 'number' || !Number.isFinite(v) || v < 0) return null;
  return v;
}

function verifySig(entry: KeyEntry, data: Buffer, sig: Buffer): boolean {
  try {
    if (sig.length !== entry.sigLen) return false;
    if (entry.alg === 'RS256') {
      return crypto.verify(
        'sha256',
        data,
        { key: entry.key, padding: crypto.constants.RSA_PKCS1_PADDING },
        sig,
      );
    }
    if (entry.alg === 'ES256') {
      return crypto.verify('sha256', data, { key: entry.key, dsaEncoding: 'ieee-p1363' }, sig);
    }
    if (entry.alg === 'EdDSA') {
      return crypto.verify(null, data, entry.key, sig);
    }
  } catch {
    return false;
  }
  return false;
}

async function checkToken(
  token: string,
  action: string,
  camera: string,
  now: number,
): Promise<Verdict> {
  // 1. Compact JWS form
  if (token.length > MAX_TOKEN) return DENY;
  const parts = token.split('.');
  if (parts.length !== 3) return DENY;
  const hBytes = b64uDecode(parts[0]);
  const pBytes = b64uDecode(parts[1]);
  const sig = b64uDecode(parts[2]);
  if (hBytes === null || pBytes === null || sig === null) return DENY;
  const header = parseStrictObject(hBytes);
  if (header === null) return DENY;
  const payload = parseStrictObject(pBytes);
  if (payload === null) return DENY;

  // 2. Header
  const alg = header.alg;
  if (alg !== 'RS256' && alg !== 'ES256' && alg !== 'EdDSA') return DENY;
  if (typeof header.typ !== 'string' || !TYP_RE.test(header.typ)) return DENY;
  const kid = header.kid;
  if (typeof kid !== 'string' || kid === '') return DENY;
  if (has(header, 'crit')) return DENY;

  // 4. Identity claims
  if (typeof ISSUER !== 'string' || typeof AUDIENCE !== 'string') return DENY;
  if (typeof payload.iss !== 'string' || payload.iss !== ISSUER) return DENY;
  const aud = payload.aud;
  if (typeof aud === 'string') {
    if (aud !== AUDIENCE) return DENY;
  } else if (Array.isArray(aud)) {
    let found = false;
    for (const a of aud) {
      if (typeof a !== 'string') return DENY;
      if (a === AUDIENCE) found = true;
    }
    if (!found) return DENY;
  } else {
    return DENY;
  }
  const sub = payload.sub;
  if (typeof sub !== 'string' || sub === '') return DENY;

  // 5. Time claims
  const exp = timeClaim(payload.exp);
  const iat = timeClaim(payload.iat);
  if (exp === null || iat === null) return DENY;
  let nbf: number | null = null;
  if (has(payload, 'nbf')) {
    nbf = timeClaim(payload.nbf);
    if (nbf === null) return DENY;
  }
  if (now >= exp + LEEWAY) return DENY;
  if (nbf !== null && now < nbf - LEEWAY) return DENY;
  if (iat > now + LEEWAY) return DENY;
  if (exp - iat > MAX_LIFETIME) return DENY;

  // 6. Grants shape
  const grants = payload.grants;
  if (!Array.isArray(grants)) return DENY;
  for (const g of grants) {
    if (!isObj(g)) return DENY;
    const keys = Object.keys(g);
    if (keys.length !== 2) return DENY;
    if (!has(g, 'action') || !has(g, 'camera')) return DENY;
    if (typeof g.action !== 'string' || typeof g.camera !== 'string') return DENY;
  }

  // 3. Key and signature
  let ks = current;
  if (ks === null || !ks.kids.has(kid)) {
    await onDemandFetch();
    ks = current;
  }
  if (ks === null) return DENY;
  const entry = ks.usable.get(kid);
  if (entry === undefined) return DENY;
  if (entry.alg !== alg) return DENY;
  const data = Buffer.from(parts[0] + '.' + parts[1], 'ascii');
  if (!verifySig(entry, data, sig)) return DENY;

  // Authorisation
  for (const g of grants as Record<string, unknown>[]) {
    if (g.action === action && (g.camera === camera || g.camera === '*')) {
      return { code: 200, sub };
    }
  }
  return { code: 403 };
}

// ---------------------------------------------------------------------------
// HTTP server
// ---------------------------------------------------------------------------

function send(
  res: http.ServerResponse,
  code: number,
  body: Record<string, unknown>,
  extra?: Record<string, string>,
): void {
  if (res.headersSent || res.writableEnded || res.destroyed) return;
  const s = JSON.stringify(body);
  const headers: Record<string, string | number> = {
    'content-type': 'application/json',
    'content-length': Buffer.byteLength(s),
    'cache-control': 'no-store',
  };
  if (extra !== undefined) {
    for (const k of Object.keys(extra)) headers[k] = extra[k];
  }
  try {
    res.writeHead(code, headers);
    res.end(s);
  } catch {
    // client gone
  }
}

async function handleCheck(raw: Buffer, res: http.ServerResponse): Promise<void> {
  let body: unknown;
  try {
    body = JSON.parse(UTF8.decode(raw));
  } catch {
    send(res, 400, {});
    return;
  }
  if (!isObj(body)) {
    send(res, 400, {});
    return;
  }
  const token = body.token;
  const action = body.action;
  const camera = body.camera;
  if (typeof token !== 'string' || typeof action !== 'string' || typeof camera !== 'string') {
    send(res, 400, {});
    return;
  }

  const now = await readClock();
  if (now === null) {
    send(res, 503, {});
    return;
  }
  if (isStale()) {
    send(res, 503, {});
    return;
  }

  let v: Verdict;
  try {
    v = await checkToken(token, action, camera, now);
  } catch {
    v = DENY;
  }
  if (v.code === 200) send(res, 200, { sub: v.sub });
  else send(res, v.code, {});
}

const server = http.createServer((req, res) => {
  req.on('error', () => {
    // ignore
  });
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
    send(res, 405, {}, { allow: 'POST' });
    return;
  }
  const chunks: Buffer[] = [];
  let size = 0;
  let tooBig = false;
  req.on('data', (c: Buffer) => {
    if (tooBig) return;
    size += c.length;
    if (size > MAX_BODY) {
      tooBig = true;
      chunks.length = 0;
      send(res, 400, {}, { connection: 'close' });
      return;
    }
    chunks.push(c);
  });
  req.on('end', () => {
    if (tooBig) return;
    handleCheck(Buffer.concat(chunks), res).catch(() => send(res, 401, {}));
  });
});

server.headersTimeout = 10000;
server.requestTimeout = 15000;
server.keepAliveTimeout = 5000;
server.timeout = 30000;
server.on('error', (e) => {
  console.error('server error:', e);
  process.exit(1);
});

process.on('uncaughtException', (e) => {
  console.error('uncaught:', e);
});
process.on('unhandledRejection', (e) => {
  console.error('unhandled:', e);
});

server.listen(PORT, '127.0.0.1');
void refreshLoop();
