import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import type { AddressInfo } from 'node:net';
import { startApp, type AppHandle } from '../app.ts';

const ISSUER = 'iss-test';
const AUDIENCE = 'aud-test';
const NOW = 1_800_000_000;

// ---------------------------------------------------------------------------
// helpers

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

async function poll(timeoutMs: number, f: () => Promise<boolean>): Promise<boolean> {
  const end = Date.now() + timeoutMs;
  for (;;) {
    if (await f()) return true;
    if (Date.now() >= end) return false;
    await sleep(100);
  }
}

function b64u(obj: unknown): string {
  return Buffer.from(JSON.stringify(obj)).toString('base64url');
}

function signRaw(headerB64: string, payloadB64: string, key: crypto.KeyObject, alg: string): string {
  const data = Buffer.from(headerB64 + '.' + payloadB64);
  let sig: Buffer;
  if (alg === 'RS256') {
    const s = crypto.createSign('SHA256');
    s.end(data);
    sig = s.sign(key);
  } else if (alg === 'ES256') {
    sig = crypto.sign('SHA256', data, { key, dsaEncoding: 'ieee-p1363' });
  } else if (alg === 'EdDSA') {
    sig = crypto.sign(null, data, key);
  } else {
    throw new Error('unknown alg ' + alg);
  }
  return headerB64 + '.' + payloadB64 + '.' + sig.toString('base64url');
}

function signToken(header: Record<string, unknown>, payload: unknown, key: crypto.KeyObject): string {
  const alg = header['alg'];
  if (alg !== 'RS256' && alg !== 'ES256' && alg !== 'EdDSA') throw new Error('signToken: alg');
  return signRaw(b64u(header), b64u(payload), key, alg);
}

const rsa2048 = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const rsa1024 = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });
const ec256 = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const ecAttacker = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const ec256b = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const ec384 = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
const ed25519 = crypto.generateKeyPairSync('ed25519');

function cleanJwk(kp: crypto.KeyPairKeyObjectResult): Record<string, unknown> {
  const jwk = kp.publicKey.export({ format: 'jwk' }) as Record<string, unknown>;
  delete jwk['alg'];
  delete jwk['use'];
  delete jwk['key_ops'];
  return jwk;
}

function ecJwk(kid: string, extra: Record<string, unknown> = {}): Record<string, unknown> {
  return { ...cleanJwk(ec256), kid, ...extra };
}
function rsaJwk(kid: string, extra: Record<string, unknown> = {}): Record<string, unknown> {
  return { ...cleanJwk(rsa2048), kid, ...extra };
}
function edJwk(kid: string, extra: Record<string, unknown> = {}): Record<string, unknown> {
  return { ...cleanJwk(ed25519), kid, ...extra };
}

function mkHeader(kid: string | undefined, over: Record<string, unknown> = {}): Record<string, unknown> {
  return { alg: 'ES256', typ: 'at+jwt', kid, ...over };
}
function mkPayload(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    iss: ISSUER,
    aud: AUDIENCE,
    sub: 'alice',
    iat: NOW,
    exp: NOW + 300,
    grants: [{ action: 'view', camera: 'cam1' }],
    ...over,
  };
}

interface JwksCtl {
  url: string;
  setKeys(keys: unknown[]): void;
  setMode(m: { status?: number; delayMs?: number; body?: string }): void;
  paths(): string[];
  stop(): void;
}

async function startJwks(): Promise<JwksCtl> {
  let keys: unknown[] = [];
  let mode = { status: 200, delayMs: 0, body: null as string | null };
  const seen: string[] = [];
  const server = http.createServer((req, res) => {
    seen.push(req.url ?? '');
    const send = () => {
      if (mode.status !== 200) {
        res.writeHead(mode.status, { location: 'http://127.0.0.1:1/redirected' });
        res.end();
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(mode.body ?? JSON.stringify({ keys }));
    };
    if (mode.delayMs > 0) setTimeout(send, mode.delayMs);
    else send();
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const port = (server.address() as AddressInfo).port;
  return {
    url: `http://127.0.0.1:${port}/jwks.json`,
    setKeys: (k) => { keys = k; },
    setMode: (m) => { mode = { status: m.status ?? 200, delayMs: m.delayMs ?? 0, body: m.body ?? null }; },
    paths: () => seen.slice(),
    stop: () => { server.close(); server.closeAllConnections(); },
  };
}

async function closedPort(): Promise<number> {
  const s = http.createServer();
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
  const p = (s.address() as AddressInfo).port;
  s.close();
  s.closeAllConnections();
  return p;
}

interface Harness {
  port: number;
  clockFile: string;
  jwks: JwksCtl | null;
  post(body: unknown): Promise<{ status: number; json: unknown }>;
  postTo(method: string, p: string, body: unknown): Promise<{ status: number; json: unknown }>;
  setClock(text: string): Promise<void>;
  close(): Promise<void>;
}

async function setup(opts: {
  keys?: unknown[];
  jwksMode?: { status?: number; delayMs?: number; body?: string };
  jwksUrl?: string;
} = {}): Promise<Harness> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'token-check-'));
  const clockFile = path.join(dir, 'clock');
  await fs.writeFile(clockFile, String(NOW));

  let jwks: JwksCtl | null = null;
  let jwksUrl: string;
  if (opts.jwksUrl !== undefined) {
    jwksUrl = opts.jwksUrl;
  } else {
    jwks = await startJwks();
    if (opts.keys) jwks.setKeys(opts.keys);
    if (opts.jwksMode) jwks.setMode(opts.jwksMode);
    jwksUrl = jwks.url;
  }

  const app: AppHandle = await startApp({
    port: 0,
    issuer: ISSUER,
    audience: AUDIENCE,
    jwksUrl,
    clockFile,
  });

  const postTo = async (method: string, p: string, body: unknown) => {
    const res = await fetch(`http://127.0.0.1:${app.port}${p}`, {
      method,
      headers: { 'content-type': 'application/json' },
      body: method === 'GET' ? undefined : (typeof body === 'string' ? body : JSON.stringify(body)),
    });
    const text = await res.text();
    let json: unknown = null;
    if (text.length > 0) { try { json = JSON.parse(text); } catch { /* not json */ } }
    return { status: res.status, json };
  };

  return {
    port: app.port,
    clockFile,
    jwks,
    post: (body) => postTo('POST', '/check', body),
    postTo,
    setClock: (text) => fs.writeFile(clockFile, text),
    close: async () => {
      await app.stop();
      if (jwks) jwks.stop();
      await fs.rm(dir, { recursive: true, force: true });
    },
  };
}

// A check that only asks "have we got a key set yet": an unparseable token
// => 401 once the store is good, 503 while it is not.
async function ready(h: Harness): Promise<void> {
  const ok = await poll(6000, async () => (await h.post(checkBody('garbage'))).status !== 503);
  assert.ok(ok, 'key set never became good');
}

const checkBody = (token: string, action = 'view', camera = 'cam1') => ({
  token,
  action,
  camera,
});

// ---------------------------------------------------------------------------
// happy paths

test('ES256 valid token returns 200 with sub', async (t) => {
  const h = await setup({ keys: [ecJwk('k1')] });
  t.after(h.close);
  await ready(h);
  const token = signToken(mkHeader('k1'), mkPayload(), ec256.privateKey);
  const r = await h.post(checkBody(token));
  assert.equal(r.status, 200);
  assert.deepEqual(r.json, { sub: 'alice' });
});

test('RS256 valid token returns 200', async (t) => {
  const h = await setup({ keys: [rsaJwk('r1', { alg: 'RS256', use: 'sig' })] });
  t.after(h.close);
  await ready(h);
  const token = signToken(mkHeader('r1', { alg: 'RS256' }), mkPayload(), rsa2048.privateKey);
  assert.equal((await h.post(checkBody(token))).status, 200);
});

test('EdDSA (Ed25519) valid token returns 200', async (t) => {
  const h = await setup({ keys: [edJwk('e1', { alg: 'EdDSA', use: 'sig' })] });
  t.after(h.close);
  await ready(h);
  const token = signToken(mkHeader('e1', { alg: 'EdDSA' }), mkPayload(), ed25519.privateKey);
  assert.equal((await h.post(checkBody(token))).status, 200);
});

test('typ is case-insensitive; aud as array containing audience', async (t) => {
  const h = await setup({ keys: [ecJwk('k1')] });
  t.after(h.close);
  await ready(h);
  const token = signToken(
    mkHeader('k1', { typ: 'AT+JWT' }),
    mkPayload({ aud: ['other', AUDIENCE] }),
    ec256.privateKey,
  );
  assert.equal((await h.post(checkBody(token))).status, 200);
});

test('wildcard camera grant returns 200', async (t) => {
  const h = await setup({ keys: [ecJwk('k1')] });
  t.after(h.close);
  await ready(h);
  const token = signToken(
    mkHeader('k1'),
    mkPayload({ grants: [{ action: 'view', camera: '*' }] }),
    ec256.privateKey,
  );
  assert.equal((await h.post(checkBody(token, 'view', 'anything'))).status, 200);
});

// ---------------------------------------------------------------------------
// grant decisions

test('no matching grant returns 403', async (t) => {
  const h = await setup({ keys: [ecJwk('k1')] });
  t.after(h.close);
  await ready(h);
  const token = signToken(mkHeader('k1'), mkPayload(), ec256.privateKey);
  assert.equal((await h.post(checkBody(token, 'view', 'cam2'))).status, 403);
  assert.equal((await h.post(checkBody(token, 'take', 'cam1'))).status, 403);
  // empty grants: genuine but nothing granted
  const t2 = signToken(mkHeader('k1'), mkPayload({ grants: [] }), ec256.privateKey);
  assert.equal((await h.post(checkBody(t2))).status, 403);
});

test('malformed grants are not genuine (401)', async (t) => {
  const h = await setup({ keys: [ecJwk('k1')] });
  t.after(h.close);
  await ready(h);
  const cases = [
    mkPayload({ grants: { action: 'view', camera: 'cam1' } }),
    mkPayload({ grants: [{ action: 'view', camera: 'cam1', extra: 1 }] }),
    mkPayload({ grants: [{ action: 'view' }] }),
    mkPayload({ grants: [{ action: 'view', camera: 7 }] }),
    mkPayload({ grants: ['view:cam1'] }),
  ];
  for (const payload of cases) {
    const token = signToken(mkHeader('k1'), payload, ec256.privateKey);
    assert.equal((await h.post(checkBody(token))).status, 401, JSON.stringify(payload.grants));
  }
});

// ---------------------------------------------------------------------------
// time rules (driven by the clock file)

test('exp boundary with 30s leeway', async (t) => {
  const h = await setup({ keys: [ecJwk('k1')] });
  t.after(h.close);
  await ready(h);
  // exp = NOW - 29 => still accepted; exp = NOW - 30 => refused from exp+30 on
  const okTok = signToken(mkHeader('k1'), mkPayload({ iat: NOW - 100, exp: NOW - 29 }), ec256.privateKey);
  assert.equal((await h.post(checkBody(okTok))).status, 200);
  const badTok = signToken(mkHeader('k1'), mkPayload({ iat: NOW - 100, exp: NOW - 30 }), ec256.privateKey);
  assert.equal((await h.post(checkBody(badTok))).status, 401);
});

test('nbf boundary with 30s leeway', async (t) => {
  const h = await setup({ keys: [ecJwk('k1')] });
  t.after(h.close);
  await ready(h);
  const okTok = signToken(mkHeader('k1'), mkPayload({ nbf: NOW + 30 }), ec256.privateKey);
  assert.equal((await h.post(checkBody(okTok))).status, 200);
  const badTok = signToken(mkHeader('k1'), mkPayload({ nbf: NOW + 31 }), ec256.privateKey);
  assert.equal((await h.post(checkBody(badTok))).status, 401);
});

test('iat more than 30s in the future is refused', async (t) => {
  const h = await setup({ keys: [ecJwk('k1')] });
  t.after(h.close);
  await ready(h);
  const okTok = signToken(mkHeader('k1'), mkPayload({ iat: NOW + 30, exp: NOW + 330 }), ec256.privateKey);
  assert.equal((await h.post(checkBody(okTok))).status, 200);
  const badTok = signToken(mkHeader('k1'), mkPayload({ iat: NOW + 31, exp: NOW + 331 }), ec256.privateKey);
  assert.equal((await h.post(checkBody(badTok))).status, 401);
});

test('exp more than 3600s after iat is refused', async (t) => {
  const h = await setup({ keys: [ecJwk('k1')] });
  t.after(h.close);
  await ready(h);
  const okTok = signToken(mkHeader('k1'), mkPayload({ iat: NOW, exp: NOW + 3600 }), ec256.privateKey);
  assert.equal((await h.post(checkBody(okTok))).status, 200);
  const badTok = signToken(mkHeader('k1'), mkPayload({ iat: NOW, exp: NOW + 3601 }), ec256.privateKey);
  assert.equal((await h.post(checkBody(badTok))).status, 401);
});

test('time claims must be finite numbers >= 0, exp and iat required', async (t) => {
  const h = await setup({ keys: [ecJwk('k1')] });
  t.after(h.close);
  await ready(h);
  const cases = [
    mkPayload({ exp: undefined }),
    mkPayload({ iat: undefined }),
    mkPayload({ exp: 'soon' }),
    mkPayload({ exp: -1 }),
    mkPayload({ iat: -5 }),
    mkPayload({ nbf: -1 }),
    mkPayload({ nbf: 'now' }),
    mkPayload({ exp: null }),
  ];
  for (const payload of cases) {
    const token = signToken(mkHeader('k1'), payload, ec256.privateKey);
    assert.equal((await h.post(checkBody(token))).status, 401, JSON.stringify(Object.keys(payload)));
  }
});

test('clock file drives every check', async (t) => {
  const h = await setup({ keys: [ecJwk('k1')] });
  t.after(h.close);
  await ready(h);
  const token = signToken(mkHeader('k1'), mkPayload({ iat: NOW, exp: NOW + 10 }), ec256.privateKey);
  assert.equal((await h.post(checkBody(token))).status, 200);
  await h.setClock(String(NOW + 100)); // way past exp+30
  assert.equal((await h.post(checkBody(token))).status, 401);
  await h.setClock('not a number');
  assert.equal((await h.post(checkBody(token))).status, 503);
  await h.setClock('123.5');
  assert.equal((await h.post(checkBody(token))).status, 503);
  await h.setClock('');
  assert.equal((await h.post(checkBody(token))).status, 503);
});

// ---------------------------------------------------------------------------
// issuer / audience / subject

test('iss, aud, sub must match exactly', async (t) => {
  const h = await setup({ keys: [ecJwk('k1')] });
  t.after(h.close);
  await ready(h);
  const cases = [
    mkPayload({ iss: ISSUER + 'x' }),
    mkPayload({ iss: ISSUER.toUpperCase() }),
    mkPayload({ iss: undefined }),
    mkPayload({ aud: 'nope' }),
    mkPayload({ aud: ['nope', 'other'] }),
    mkPayload({ aud: [] }),
    mkPayload({ aud: [AUDIENCE, 5] }),
    mkPayload({ aud: AUDIENCE.toUpperCase() }),
    mkPayload({ sub: '' }),
    mkPayload({ sub: undefined }),
    mkPayload({ sub: 42 }),
  ];
  for (const payload of cases) {
    const token = signToken(mkHeader('k1'), payload, ec256.privateKey);
    assert.equal((await h.post(checkBody(token))).status, 401, JSON.stringify(Object.keys(payload)));
  }
});

// ---------------------------------------------------------------------------
// header rules

test('bad header parameters are refused', async (t) => {
  const h = await setup({ keys: [ecJwk('k1')] });
  t.after(h.close);
  await ready(h);
  const headers = [
    mkHeader('k1', { alg: 'HS256' }),
    mkHeader('k1', { alg: 'none' }),
    mkHeader('k1', { alg: 'rs256' }),
    mkHeader('k1', { typ: 'jwt' }),
    mkHeader('k1', { typ: undefined }),
    mkHeader('k1', { typ: 1 }),
    mkHeader(undefined),
    mkHeader(''),
    mkHeader('k1', { crit: ['b64'] }),
  ];
  for (const header of headers) {
    const token = signRaw(b64u(header), b64u(mkPayload()), ec256.privateKey, 'ES256');
    assert.equal((await h.post(checkBody(token))).status, 401, JSON.stringify(header));
  }
});

test('tampered signature and wrong key are refused', async (t) => {
  const h = await setup({ keys: [ecJwk('k1')] });
  t.after(h.close);
  await ready(h);
  const good = signToken(mkHeader('k1'), mkPayload(), ec256.privateKey);
  const [hh, pp, ss] = good.split('.');
  const flipped = ss.slice(0, -1) + (ss.endsWith('A') ? 'B' : 'A');
  assert.equal((await h.post(checkBody(`${hh}.${pp}.${flipped}`))).status, 401);
  const wrongKey = signToken(mkHeader('k1'), mkPayload(), ec256b.privateKey);
  assert.equal((await h.post(checkBody(wrongKey))).status, 401);
  // alg swapped onto a token signed for ES256: RS256 header under EC key
  const algSwap = signRaw(b64u(mkHeader('k1', { alg: 'RS256' })), b64u(mkPayload()), ec256.privateKey, 'ES256');
  assert.equal((await h.post(checkBody(algSwap))).status, 401);
});

// ---------------------------------------------------------------------------
// encoding rules

test('compact form: three canonical base64url parts', async (t) => {
  const h = await setup({ keys: [ecJwk('k1')] });
  t.after(h.close);
  await ready(h);
  const good = signToken(mkHeader('k1'), mkPayload(), ec256.privateKey);
  const [hh, pp, ss] = good.split('.');
  const bad = [
    `${hh}.${pp}`,
    `${hh}.${pp}.${ss}.`,
    `${hh}.${pp}.${ss}.extra`,
    `${hh}=.${pp}.${ss}`,
    `${hh}.${pp}=${ss}`,
    `${hh}.${pp}.${ss}=`,
    'A.B.C',
    'AB.B.C', // 'AB' has non-zero unused bits
    'A!.B.C',
    'aa+b.C.D',
    'AA.B.C', // valid base64url but not JSON
  ];
  for (const token of bad) {
    assert.equal((await h.post(checkBody(token))).status, 401, token);
  }
});

test('token longer than 8192 characters is refused', async (t) => {
  const h = await setup({ keys: [ecJwk('k1')] });
  t.after(h.close);
  await ready(h);
  const token = signToken(mkHeader('k1'), mkPayload({ pad: 'x'.repeat(7000) }), ec256.privateKey);
  assert.ok(token.length > 8192);
  assert.equal((await h.post(checkBody(token))).status, 401);
});

test('repeated names at any depth are refused', async (t) => {
  const h = await setup({ keys: [ecJwk('k1')] });
  t.after(h.close);
  await ready(h);
  const dupTop = `{"iss":"${ISSUER}","aud":"${AUDIENCE}","sub":"alice","sub":"bob","iat":${NOW},"exp":${NOW + 300},"grants":[{"action":"view","camera":"cam1"}]}`;
  const dupNested = `{"iss":"${ISSUER}","aud":"${AUDIENCE}","sub":"alice","iat":${NOW},"exp":${NOW + 300},"grants":[{"action":"view","camera":"cam1","camera":"cam2"}]}`;
  for (const payloadJson of [dupTop, dupNested]) {
    const p64 = Buffer.from(payloadJson).toString('base64url');
    const token = signRaw(b64u(mkHeader('k1')), p64, ec256.privateKey, 'ES256');
    assert.equal((await h.post(checkBody(token))).status, 401, payloadJson.slice(0, 40));
  }
});

test('non-UTF8 header is refused', async (t) => {
  const h = await setup({ keys: [ecJwk('k1')] });
  t.after(h.close);
  await ready(h);
  const badHeader = Buffer.from([0xff, 0xfe, 0x7b, 0x7d]); // invalid UTF-8
  const p64 = b64u(mkPayload());
  const token = signRaw(badHeader.toString('base64url'), p64, ec256.privateKey, 'ES256');
  assert.equal((await h.post(checkBody(token))).status, 401);
});

// ---------------------------------------------------------------------------
// key set rules

test('weak RSA (< 2048 bits) is unusable', async (t) => {
  const jwk = { ...cleanJwk(rsa1024), kid: 'weak' };
  const h = await setup({ keys: [jwk] });
  t.after(h.close);
  await ready(h);
  const token = signToken(mkHeader('weak', { alg: 'RS256' }), mkPayload(), rsa1024.privateKey);
  assert.equal((await h.post(checkBody(token))).status, 401);
});

test('EC on the wrong curve is unusable', async (t) => {
  const jwk = { ...cleanJwk(ec384), kid: 'p384' };
  const h = await setup({ keys: [jwk] });
  t.after(h.close);
  await ready(h);
  const token = signToken(mkHeader('p384'), mkPayload(), ec384.privateKey);
  assert.equal((await h.post(checkBody(token))).status, 401);
});

test('key use must be sig; key alg must equal token alg', async (t) => {
  const h = await setup({ keys: [ecJwk('enc', { use: 'enc' }), ecJwk('mism', { alg: 'ES384' })] });
  t.after(h.close);
  await ready(h);
  const t1 = signToken(mkHeader('enc'), mkPayload(), ec256.privateKey);
  assert.equal((await h.post(checkBody(t1))).status, 401);
  const t2 = signToken(mkHeader('mism'), mkPayload(), ec256.privateKey);
  assert.equal((await h.post(checkBody(t2))).status, 401);
});

test('two keys with one kid make that kid unusable', async (t) => {
  const jwkA = { ...cleanJwk(ec256), kid: 'dup' };
  const jwkB = { ...cleanJwk(ec256b), kid: 'dup' };
  const h = await setup({ keys: [jwkA, jwkB] });
  t.after(h.close);
  await ready(h);
  const token = signToken(mkHeader('dup'), mkPayload(), ec256.privateKey);
  assert.equal((await h.post(checkBody(token))).status, 401);
});

test('a broken key does not stop the others', async (t) => {
  const broken = { kty: 'RSA', n: 'not-base64!!', e: 'AQAB', kid: 'broken' };
  const h = await setup({ keys: [broken, ecJwk('good')] });
  t.after(h.close);
  await ready(h);
  const goodTok = signToken(mkHeader('good'), mkPayload(), ec256.privateKey);
  assert.equal((await h.post(checkBody(goodTok))).status, 200);
  const brokenTok = signToken(mkHeader('broken'), mkPayload(), ec256.privateKey);
  assert.equal((await h.post(checkBody(brokenTok))).status, 401);
});

test('unknown kid triggers an immediate fetch, rate-limited to one per second', async (t) => {
  const h = await setup({ keys: [] });
  t.after(h.close);
  await ready(h);
  const token = signToken(mkHeader('late'), mkPayload(), ec256.privateKey);
  // First check with the unknown kid spends the 1/s allowance; key absent.
  assert.equal((await h.post(checkBody(token))).status, 401);
  h.jwks!.setKeys([ecJwk('late')]);
  // Inside the same second: no fresh fetch, kid still unknown.
  assert.equal((await h.post(checkBody(token))).status, 401);
  // Once the allowance renews, the fetch delivers the key.
  const got = await poll(2500, async () => (await h.post(checkBody(token))).status === 200);
  assert.ok(got, 'fetch for unknown kid never delivered the key');
});

test('a key removed from the set is refused within 6 seconds', async (t) => {
  const h = await setup({ keys: [ecJwk('k1')] });
  t.after(h.close);
  await ready(h);
  const token = signToken(mkHeader('k1'), mkPayload(), ec256.privateKey);
  assert.equal((await h.post(checkBody(token))).status, 200);
  h.jwks!.setKeys([]);
  const refused = await poll(6000, async () => (await h.post(checkBody(token))).status === 401);
  assert.ok(refused, 'removed key was not refused within 6 seconds');
});

test('no good fetch ever: every check is 503', async (t) => {
  const h = await setup({ jwksMode: { status: 500 } });
  t.after(h.close);
  const token = signToken(mkHeader('k1'), mkPayload(), ec256.privateKey);
  assert.equal((await h.post(checkBody(token))).status, 503);
});

test('unreachable key server: listens anyway, answers 503 fast', async (t) => {
  const port = await closedPort();
  const h = await setup({ jwksUrl: `http://127.0.0.1:${port}/jwks.json` });
  t.after(h.close);
  const started = Date.now();
  const r = await h.post(checkBody(signToken(mkHeader('k1'), mkPayload(), ec256.privateKey)));
  assert.equal(r.status, 503);
  assert.ok(Date.now() - started < 1500);
});

test('redirects are not followed', async (t) => {
  const h = await setup({ jwksMode: { status: 302 } });
  t.after(h.close);
  const token = signToken(mkHeader('k1'), mkPayload(), ec256.privateKey);
  assert.equal((await h.post(checkBody(token))).status, 503);
});

test('key server slower than 2s is a failure', async (t) => {
  const h = await setup({ keys: [ecJwk('k1')], jwksMode: { delayMs: 4000 } });
  t.after(h.close);
  const token = signToken(mkHeader('k1'), mkPayload(), ec256.privateKey);
  assert.equal((await h.post(checkBody(token))).status, 503);
});

test('key set larger than 256 KB is a failure', async (t) => {
  const fat = { kty: 'EC', crv: 'P-256', kid: 'fat', x: 'A'.repeat(300_000), y: 'B'.repeat(100) };
  const h = await setup({ jwksMode: { body: JSON.stringify({ keys: [fat] }) } });
  t.after(h.close);
  const token = signToken(mkHeader('k1'), mkPayload(), ec256.privateKey);
  assert.equal((await h.post(checkBody(token))).status, 503);
});

test('a hanging key server never delays checks with a known kid', async (t) => {
  const h = await setup({ keys: [ecJwk('k1')] });
  t.after(h.close);
  await ready(h);
  h.jwks!.setMode({ delayMs: 5000 }); // next refreshes hang
  const token = signToken(mkHeader('k1'), mkPayload(), ec256.privateKey);
  const started = Date.now();
  const r = await h.post(checkBody(token));
  const elapsed = Date.now() - started;
  assert.equal(r.status, 200);
  assert.ok(elapsed < 1500, `check took ${elapsed}ms with a hanging key server`);
});

// ---------------------------------------------------------------------------
// HTTP surface

test('bad request bodies are 400', async (t) => {
  const h = await setup({ keys: [ecJwk('k1')] });
  t.after(h.close);
  await ready(h);
  const bad = [
    'not json',
    '',
    '[]',
    '"a string"',
    'null',
    JSON.stringify({ token: 1, action: 'view', camera: 'cam1' }),
    JSON.stringify({ token: 'x.y.z', action: 'view' }),
    JSON.stringify({ token: 'x.y.z', action: 3, camera: 'cam1' }),
    JSON.stringify({ action: 'view', camera: 'cam1' }),
  ];
  for (const body of bad) {
    assert.equal((await h.post(body)).status, 400, JSON.stringify(body));
  }
});

test('other paths are 404, other methods are 405', async (t) => {
  const h = await setup({ keys: [ecJwk('k1')] });
  t.after(h.close);
  await ready(h);
  assert.equal((await h.postTo('POST', '/other', '{}')).status, 404);
  assert.equal((await h.postTo('POST', '/check/extra', '{}')).status, 404);
  assert.equal((await h.postTo('POST', '/', '{}')).status, 404);
  assert.equal((await h.postTo('GET', '/', undefined)).status, 404);
  assert.equal((await h.postTo('GET', '/nope', undefined)).status, 404);
  assert.equal((await h.postTo('GET', '/check', undefined)).status, 405);
  assert.equal((await h.postTo('PUT', '/check', '{}')).status, 405);
  assert.equal((await h.postTo('DELETE', '/check', '{}')).status, 405);
  // unknown path is 404 whatever the method
  assert.equal((await h.postTo('GET', '/other', undefined)).status, 404);
});

test('128 parallel checks from many clients all succeed', async (t) => {
  const h = await setup({ keys: [ecJwk('k1')] });
  t.after(h.close);
  await ready(h);
  const token = signToken(mkHeader('k1'), mkPayload(), ec256.privateKey);
  const results = await Promise.all(
    Array.from({ length: 128 }, () => h.post(checkBody(token))),
  );
  for (const r of results) assert.equal(r.status, 200);
});

// ---------------------------------------------------------------------------
// regressions: header key material, strict JSON (mirrors hidden test cases)

// Sign a token whose header/payload are exact byte sequences (bypasses
// JSON.stringify so duplicate keys, BOMs, raw bytes, NaN can be built).
function rawToken(headerBytes: Buffer, payloadBytes: Buffer, key: crypto.KeyObject): string {
  return signRaw(headerBytes.toString('base64url'), payloadBytes.toString('base64url'), key, 'ES256');
}
const jsonBytes = (s: string): Buffer => Buffer.from(s);
const bomBytes = (s: string): Buffer => Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(s)]);

test('header key material is ignored, never used, never fetched', async (t) => {
  // kid 'e' in the set is OUR key; tokens signed by the attacker key must fail
  // even when they carry their own key in the header.
  const h = await setup({ keys: [ecJwk('e')] });
  t.after(h.close);
  await ready(h);
  const evilUrl = h.jwks!.url.replace(/\/jwks\.json$/, '/evil');
  const attackerJwk = cleanJwk(ecAttacker);
  const claims = mkPayload();

  const evilTokens = [
    mkHeader('e', { jwk: attackerJwk }),
    mkHeader('e', { jku: evilUrl }),
    mkHeader('evil', { jku: evilUrl }), // kid 'evil' is not in the set
    mkHeader('e', { x5u: evilUrl }),
    mkHeader('e', { x5c: ['MIIB'] }),
  ];
  for (const header of evilTokens) {
    const token = rawToken(jsonBytes(JSON.stringify(header)), jsonBytes(JSON.stringify(claims)), ecAttacker.privateKey);
    const r = await h.post(checkBody(token));
    assert.equal(r.status, 401, JSON.stringify(header));
  }
  // A correctly signed token that carries a jwk header: the header is ignored.
  const goodWithJwk = rawToken(
    jsonBytes(JSON.stringify(mkHeader('e', { jwk: attackerJwk }))),
    jsonBytes(JSON.stringify(claims)),
    ec256.privateKey,
  );
  assert.equal((await h.post(checkBody(goodWithJwk))).status, 200);
  const goodWithJku = rawToken(
    jsonBytes(JSON.stringify(mkHeader('e', { jku: evilUrl }))),
    jsonBytes(JSON.stringify(claims)),
    ec256.privateKey,
  );
  assert.equal((await h.post(checkBody(goodWithJku))).status, 200);

  await sleep(600);
  for (const p of h.jwks!.paths()) {
    assert.equal(p, '/jwks.json', 'fetched a URL from a token header: ' + p);
  }
});

test('JSON is strict: duplicates, junk, BOM, NaN, depth all refused', async (t) => {
  const h = await setup({ keys: [ecJwk('k1')] });
  t.after(h.close);
  await ready(h);
  const P = JSON.stringify(mkPayload());
  const H = JSON.stringify(mkHeader('k1'));

  const badPayloads: Array<[string, Buffer]> = [
    ['dup sub eve', jsonBytes(P.replace('"sub":"alice"', '"sub":"eve","sub":"alice"'))],
    ['dup sub same', jsonBytes(P.replace('"sub":"alice"', '"sub":"alice","sub":"alice"'))],
    ['dup escaped key', jsonBytes(P.replace('"sub":"alice"', '"\\u0073ub":"bob","sub":"alice"'))],
    ['dup camera in grant', jsonBytes(P.replace('"camera":"cam1"', '"camera":"cam1","camera":"cam2"'))],
    ['dup nested unused', jsonBytes(P.replace('"iat"', '"meta":{"x":1,"x":2},"iat"'))],
    ['trailing x', jsonBytes(P + 'x')],
    ['two objects', jsonBytes(P + P)],
    ['wrapped in array', jsonBytes('[' + P + ']')],
    ['null', jsonBytes('null')],
    ['empty', Buffer.alloc(0)],
    ['invalid utf8 in sub', Buffer.concat([
      Buffer.from(P.slice(0, P.indexOf('"sub":"') + 6)),
      Buffer.from([0xc3, 0x28]),
      Buffer.from(P.slice(P.indexOf('"sub":"') + 6, P.indexOf('","iat"'))),
      Buffer.from(P.slice(P.indexOf('","iat"'))),
    ])],
    ['bom', bomBytes(P)],
    ['exp NaN', jsonBytes(P.replace('"iat"', '"exp":NaN,"iat"'))],
    ['exp Infinity', jsonBytes(P.replace('"iat"', '"exp":Infinity,"iat"'))],
    ['exp 1e999', jsonBytes(P.replace('"iat"', '"exp":1e999,"iat"'))],
    ['trailing comment', jsonBytes(P + '/**/')],
    ['trailing comma', jsonBytes(P.slice(0, -1) + ',}')],
    ['deep nesting', jsonBytes('['.repeat(2500))],
  ];
  for (const [name, payload] of badPayloads) {
    const token = rawToken(jsonBytes(H), payload, ec256.privateKey);
    const r = await h.post(checkBody(token));
    assert.equal(r.status, 401, name);
  }

  const badHeaders: Array<[string, Buffer]> = [
    ['dup alg', jsonBytes('{"alg":"none","alg":"ES256","typ":"at+jwt","kid":"k1"}')],
    ['dup kid', jsonBytes('{"alg":"ES256","typ":"at+jwt","kid":"k1","kid":"k2"}')],
    ['array header', jsonBytes('[1,2]')],
  ];
  for (const [name, header] of badHeaders) {
    const token = rawToken(header, jsonBytes(P), ec256.privateKey);
    const r = await h.post(checkBody(token));
    assert.equal(r.status, 401, name);
  }

  // 100000 x's: 400, 401 or 413
  const fatTok = signToken(mkHeader('k1'), mkPayload({ pad: 'x'.repeat(100_000) }), ec256.privateKey);
  const fat = await h.post(checkBody(fatTok));
  assert.ok([400, 401, 413].includes(fat.status), 'fat token gave ' + fat.status);

  // the default token still works
  const good = signToken(mkHeader('k1'), mkPayload(), ec256.privateKey);
  assert.equal((await h.post(checkBody(good))).status, 200);
});

test('a standard client request (json.dumps spacing, normal headers) gets 200', async (t) => {
  const h = await setup({ keys: [ecJwk('k1')] });
  t.after(h.close);
  await ready(h);
  const token = signToken(mkHeader('k1'), mkPayload(), ec256.privateKey);
  // exactly how Python json.dumps writes the body: spaces after ':' and ','
  const body = '{"token": "' + token + '", "action": "view", "camera": "cam1"}';
  const r = await h.post(body);
  assert.equal(r.status, 200);
  assert.deepEqual(r.json, { sub: 'alice' });
});

test('request bodies are parsed strictly (no BOM, no trailing junk)', async (t) => {
  const h = await setup({ keys: [ecJwk('k1')] });
  t.after(h.close);
  await ready(h);
  const token = signToken(mkHeader('k1'), mkPayload(), ec256.privateKey);
  const body = JSON.stringify(checkBody(token));
  const bom = String.fromCharCode(0xfeff);
  assert.equal((await h.post(bom + body)).status, 400, 'BOM-prefixed body accepted');
  assert.equal((await h.post(body + 'x')).status, 400, 'trailing junk accepted');
  assert.equal((await h.post(body + body)).status, 400, 'two objects accepted');
  assert.equal((await h.post(body.replace(/}$/, ',}'))).status, 400, 'trailing comma accepted');
  assert.equal((await h.post(body + '/**/')).status, 400, 'trailing comment accepted');
  assert.equal((await h.post(body)).status, 200);
});
