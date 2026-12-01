// Key set fetching and validation. Fetches are single-flight, bounded in time
// and size, never follow redirects, and replace the usable key map atomically.
import http from 'node:http';
import https from 'node:https';
import crypto from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { parseJson, decodeUtf8 } from './json.ts';

const MAX_JWKS_BYTES = 256 * 1024;
const FETCH_TIMEOUT_MS = 2000;
const FETCH_INTERVAL_MS = 5000;
const FETCH_RETRY_MS = 1000;
const FETCH_STALE_MS = 20000;
const UNKNOWN_FETCH_MIN_MS = 1000;
const B64URL_KEY_RE = /^[A-Za-z0-9_-]+$/;

let keyMap: Map<string, any> = new Map();
let lastGoodAt: number | null = null;
let fetchInFlight: Promise<boolean> | null = null;
let lastFetchStartAt = -Infinity;
let nextFetchAt = 0;

export function getKeyMap(): Map<string, any> {
  return keyMap;
}

export function keysFresh(): boolean {
  return lastGoodAt !== null && (performance.now() - lastGoodAt) < FETCH_STALE_MS;
}

function rsaBitsFromN(n: string): number {
  const buf = Buffer.from(n, 'base64url');
  let i = 0;
  while (i < buf.length && buf[i] === 0) i++;
  if (i >= buf.length) return 0;
  let bits = (buf.length - i - 1) * 8;
  let b = buf[i];
  while (b > 0) { bits++; b >>= 1; }
  return bits;
}

function validateKey(jwk: Map<string, any>): any {
  const kid = jwk.get('kid');
  if (typeof kid !== 'string' || kid.length === 0) return null;

  if (jwk.has('use') && jwk.get('use') !== 'sig') return null;

  let statedAlg: string | null = null;
  if (jwk.has('alg')) {
    const a = jwk.get('alg');
    if (typeof a !== 'string') return null;
    statedAlg = a;
  }

  const kty = jwk.get('kty');
  if (typeof kty !== 'string') return null;

  try {
    if (kty === 'RSA') {
      const n = jwk.get('n');
      const e = jwk.get('e');
      if (typeof n !== 'string' || typeof e !== 'string') return null;
      if (!B64URL_KEY_RE.test(n) || !B64URL_KEY_RE.test(e)) return null;
      const key = crypto.createPublicKey({ key: { kty: 'RSA', n, e }, format: 'jwk' });
      if (key.asymmetricKeyType !== 'rsa') return null;
      let bits = 0;
      const details = key.asymmetricKeyDetails;
      if (details && typeof details.modulusLength === 'number') bits = details.modulusLength;
      else bits = rsaBitsFromN(n);
      if (bits < 2048) return null;
      return { key, statedAlg, kty: 'RSA', kid };
    }
    if (kty === 'EC') {
      const crv = jwk.get('crv');
      const x = jwk.get('x');
      const y = jwk.get('y');
      if (crv !== 'P-256' || typeof x !== 'string' || typeof y !== 'string') return null;
      if (!B64URL_KEY_RE.test(x) || !B64URL_KEY_RE.test(y)) return null;
      const key = crypto.createPublicKey({ key: { kty: 'EC', crv: 'P-256', x, y }, format: 'jwk' });
      if (key.asymmetricKeyType !== 'ec') return null;
      return { key, statedAlg, kty: 'EC', kid };
    }
    if (kty === 'OKP') {
      const crv = jwk.get('crv');
      const x = jwk.get('x');
      if (crv !== 'Ed25519' || typeof x !== 'string') return null;
      if (!B64URL_KEY_RE.test(x)) return null;
      const key = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x }, format: 'jwk' });
      if (key.asymmetricKeyType !== 'ed25519') return null;
      return { key, statedAlg, kty: 'OKP', kid };
    }
  } catch {
    return null;
  }
  return null;
}

function buildKeyMap(entries: any[]): Map<string, any> {
  const counts = new Map<string, number>();
  const records = new Map<string, any>();
  for (const entry of entries) {
    if (!(entry instanceof Map)) continue;
    const kid = entry.get('kid');
    if (typeof kid === 'string' && kid.length > 0) {
      counts.set(kid, (counts.get(kid) || 0) + 1);
    }
    const rec = validateKey(entry);
    if (rec !== null) records.set(rec.kid, rec);
  }
  for (const [kid, count] of counts) {
    if (count > 1) records.set(kid, null);
  }
  return records;
}

function parseKeySet(buf: Buffer): Map<string, any> | null {
  let value: any;
  try {
    value = parseJson(decodeUtf8(buf));
  } catch {
    return null;
  }
  if (!(value instanceof Map)) return null;
  const keys = value.get('keys');
  if (!Array.isArray(keys)) return null;
  return buildKeyMap(keys);
}

function httpGet(urlStr: string | undefined, timeoutMs: number, maxBytes: number): Promise<Buffer | null> {
  return new Promise((resolve) => {
    let settled = false;
    let timer: any = null;
    let req: any = null;

    const done = (value: Buffer | null): void => {
      if (settled) return;
      settled = true;
      if (timer !== null) { clearTimeout(timer); timer = null; }
      resolve(value);
    };

    let url: URL;
    try {
      url = new URL(urlStr as string);
    } catch {
      done(null);
      return;
    }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') {
      done(null);
      return;
    }

    const mod = url.protocol === 'https:' ? https : http;
    try {
      req = mod.request(url, { method: 'GET' }, (res: any) => {
        if (res.statusCode !== 200) {
          done(null);
          try { req.destroy(); } catch { /* ignore */ }
          return;
        }
        const cl = res.headers['content-length'];
        if (cl !== undefined) {
          const n = Number(cl);
          if (Number.isFinite(n) && n > maxBytes) {
            try { res.destroy(); } catch { /* ignore */ }
            done(null);
            return;
          }
        }
        const chunks: Buffer[] = [];
        let total = 0;
        res.on('data', (chunk: Buffer) => {
          if (settled) return;
          total += chunk.length;
          if (total > maxBytes) {
            try { res.destroy(); } catch { /* ignore */ }
            done(null);
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => {
          if (!settled) done(Buffer.concat(chunks));
        });
        res.on('error', () => done(null));
        res.on('aborted', () => done(null));
      });
    } catch {
      done(null);
      return;
    }

    req.on('error', () => done(null));
    if (!settled) {
      timer = setTimeout(() => {
        done(null);
        try { req.destroy(); } catch { /* ignore */ }
      }, timeoutMs);
    }
    try {
      req.end();
    } catch {
      done(null);
    }
  });
}

async function doFetch(): Promise<boolean> {
  try {
    const buf = await httpGet(process.env.JWKS_URL, FETCH_TIMEOUT_MS, MAX_JWKS_BYTES);
    if (buf === null) return false;
    const map = parseKeySet(buf);
    if (map === null) return false;
    keyMap = map;
    lastGoodAt = performance.now();
    return true;
  } catch {
    return false;
  }
}

function startFetch(): Promise<boolean> {
  if (fetchInFlight !== null) return fetchInFlight;
  lastFetchStartAt = performance.now();
  const p = doFetch();
  fetchInFlight = p;
  p.then(
    (ok) => {
      if (fetchInFlight === p) fetchInFlight = null;
      nextFetchAt = ok ? lastFetchStartAt + FETCH_INTERVAL_MS : performance.now() + FETCH_RETRY_MS;
    },
    () => {
      if (fetchInFlight === p) fetchInFlight = null;
      nextFetchAt = performance.now() + FETCH_RETRY_MS;
    }
  );
  return p;
}

export async function lookupUnknownKid(_kid: string): Promise<void> {
  if (fetchInFlight !== null) {
    await fetchInFlight;
    return;
  }
  if (performance.now() - lastFetchStartAt >= UNKNOWN_FETCH_MIN_MS) {
    await startFetch();
  }
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function scheduler(): Promise<void> {
  for (;;) {
    const now = performance.now();
    if (fetchInFlight === null && now >= nextFetchAt) {
      await startFetch();
      continue;
    }
    let wait = 250;
    if (fetchInFlight === null) {
      const remaining = nextFetchAt - performance.now();
      if (remaining < wait) wait = remaining;
      if (wait < 50) wait = 50;
    }
    await delay(wait);
  }
}

export function startScheduler(): void {
  scheduler().catch(() => { /* the loop is defensive; never expected */ });
}
