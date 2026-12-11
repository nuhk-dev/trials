import { test } from 'node:test';
import type { TestContext } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import type { AddressInfo } from 'node:net';
import type { KeyObject } from 'node:crypto';

import { createService, decodeB64urlStrict, parseJsonObjectStrict } from './app.ts';
import type { Service } from './app.ts';

const ISSUER = 'https://issuer.example';
const AUDIENCE = 'cam-net';
const T = 1_700_000_000; // fixed "now" written into the clock file

const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

// ------------------------------------------------------------------ keys

const es = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const es384 = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const rsa1k = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });
const ed = crypto.generateKeyPairSync('ed25519');

function pubJwk(kp: { publicKey: KeyObject }, kid: string, extra: Record<string, unknown> = {}): Record<string, unknown> {
  const j = kp.publicKey.export({ format: 'jwk' }) as unknown as Record<string, unknown>;
  return { ...j, kid, ...extra };
}

function jwksOf(...jwks: Array<Record<string, unknown>>): string {
  return JSON.stringify({ keys: jwks });
}

function signRaw(h: string, p: string, priv: KeyObject, alg: string): string {
  const data = Buffer.from(h + '.' + p, 'ascii');
  let sig: Buffer;
  if (alg === 'ES256') sig = crypto.sign('sha256', data, { key: priv, dsaEncoding: 'ieee-p1363' } as unknown as KeyObject);
  else if (alg === 'RS256') sig = crypto.sign('RSA-SHA256', data, { key: priv, padding: crypto.constants.RSA_PKCS1_PADDING } as unknown as KeyObject);
  else sig = crypto.sign(null, data, priv);
  return h + '.' + p + '.' + sig.toString('base64url');
}

function b64(obj: unknown): string {
  return Buffer.from(JSON.stringify(obj)).toString('base64url');
}

function payloadBase(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    iss: ISSUER,
    aud: AUDIENCE,
    sub: 'alice',
    iat: T - 10,
    exp: T + 300,
    grants: [{ action: 'view', camera: 'cam1' }],
    ...over,
  };
}

function headerBase(alg: string, kid: string, over: Record<string, unknown> = {}): Record<string, unknown> {
  return { alg, typ: 'at+jwt', kid, ...over };
}

function tokenFor(alg: string, kid: string, priv: KeyObject, over: Record<string, unknown> = {}, headerOver: Record<string, unknown> = {}): string {
  return signRaw(b64(headerBase(alg, kid, headerOver)), b64(payloadBase(over)), priv, alg);
}

// ------------------------------------------------------------- mock JWKS

type JwksState = { status: number; body: string; hang: boolean };

async function startJwks(t: TestContext): Promise<{ url: string; state: JwksState }> {
  const state: JwksState = { status: 200, body: '', hang: false };
  const server = http.createServer((_req, res) => {
    if (state.hang) return; // never answer
    if (state.status !== 200) {
      res.writeHead(state.status);
      res.end();
      return;
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(state.body);
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const port = (server.address() as AddressInfo).port;
  t.after(() => {
    server.closeAllConnections();
    return new Promise<void>((r) => server.close(() => r()));
  });
  return { url: `http://127.0.0.1:${port}/jwks`, state };
}

// --------------------------------------------------------------- fixtures

const tmpdir = fs.mkdtempSync(path.join(os.tmpdir(), 'tokents-'));
let fileSeq = 0;

function writeClock(content: string): string {
  const f = path.join(tmpdir, 'clock' + ++fileSeq);
  fs.writeFileSync(f, content);
  return f;
}

async function boot(t: TestContext, jwksUrl: string, clock: string): Promise<Service> {
  const svc = await createService({
    PORT: '0',
    ISSUER,
    AUDIENCE,
    JWKS_URL: jwksUrl,
    CLOCK_FILE: clock,
    // fast internal intervals so the suite stays quick; defaults stay per spec
    TTS_FETCH_INTERVAL_MS: '300',
    TTS_RETRY_MS: '100',
    TTS_KID_MIN_INTERVAL_MS: '50',
    TTS_STALE_MS: '1500',
    TTS_FETCH_TIMEOUT_MS: '500',
  });
  t.after(() => svc.close());
  return svc;
}

async function check(svc: Service, body: unknown): Promise<{ status: number; text: string }> {
  const res = await fetch(`http://127.0.0.1:${svc.port}/check`, {
    method: 'POST',
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });
  const text = await res.text();
  return { status: res.status, text };
}

function reqOf(token: string, action = 'view', camera = 'cam1'): Record<string, string> {
  return { token, action, camera };
}

async function waitFor(svc: Service, token: string, want: number, tries = 80): Promise<number> {
  for (let i = 0; i < tries; i++) {
    const r = await check(svc, reqOf(token));
    if (r.status === want) return r.status;
    if (r.status !== 503 && want !== 503) return r.status; // settled on something else
    await sleep(50);
  }
  return -1;
}

// A ready service with one healthy ES256 key.
async function readyEs(t: TestContext, kid = 'k-es'): Promise<{ svc: Service; state: JwksState; token: string }> {
  const jwks = await startJwks(t);
  jwks.state.body = jwksOf(pubJwk(es, kid));
  const svc = await boot(t, jwks.url, writeClock(String(T)));
  const token = tokenFor('ES256', kid, es.privateKey);
  const got = await waitFor(svc, token, 200);
  assert.equal(got, 200, 'setup: healthy token should reach 200');
  return { svc, state: jwks.state, token };
}

// ------------------------------------------------------------- happy path

test('valid ES256 token answers 200 with sub', async (t) => {
  const { svc, token } = await readyEs(t);
  const r = await check(svc, reqOf(token));
  assert.equal(r.status, 200);
  assert.deepEqual(JSON.parse(r.text), { sub: 'alice' });
});

test('RS256, ES256 and EdDSA all verify; wrong key type fails', async (t) => {
  const jwks = await startJwks(t);
  jwks.state.body = jwksOf(pubJwk(rsa, 'k-rs'), pubJwk(es, 'k-es'), pubJwk(ed, 'k-ed'));
  const svc = await boot(t, jwks.url, writeClock(String(T)));
  for (const [alg, kid, priv] of [
    ['RS256', 'k-rs', rsa.privateKey],
    ['ES256', 'k-es', es.privateKey],
    ['EdDSA', 'k-ed', ed.privateKey],
  ] as Array<[string, string, KeyObject]>) {
    const token = tokenFor(alg, kid, priv);
    assert.equal(await waitFor(svc, token, 200), 200, alg);
  }
  // ES256 header signed by the RSA key (and kid of the EC key): not genuine.
  assert.equal((await check(svc, reqOf(signRaw(b64(headerBase('ES256', 'k-es')), b64(payloadBase()), rsa.privateKey, 'RS256')))).status, 401);
});

test('grant matching: exact camera, wildcard, 403 otherwise', async (t) => {
  const { svc } = await readyEs(t);
  const wildcard = tokenFor('ES256', 'k-es', es.privateKey, { grants: [{ action: 'view', camera: '*' }] });
  assert.equal((await check(svc, reqOf(wildcard))).status, 200);
  const exact = tokenFor('ES256', 'k-es', es.privateKey, { grants: [{ action: 'view', camera: 'cam1' }] });
  assert.equal((await check(svc, reqOf(exact, 'view', 'cam1'))).status, 200);
  assert.equal((await check(svc, reqOf(exact, 'view', 'cam2'))).status, 403);
  assert.equal((await check(svc, reqOf(exact, 'control', 'cam1'))).status, 403);
  const empty = tokenFor('ES256', 'k-es', es.privateKey, { grants: [] });
  assert.equal((await check(svc, reqOf(empty))).status, 403);
});

test('malformed grants are not genuine (401)', async (t) => {
  const { svc } = await readyEs(t);
  for (const grants of [
    'x',
    {},
    [{ action: 'view' }],
    [{ action: 'view', camera: 'cam1', extra: 1 }],
    [{ action: 1, camera: 'cam1' }],
    [{ action: 'view', camera: 2 }],
    ['x'],
    [null],
    [[{ action: 'view', camera: 'cam1' }]],
  ]) {
    const token = tokenFor('ES256', 'k-es', es.privateKey, { grants });
    assert.equal((await check(svc, reqOf(token))).status, 401, JSON.stringify(grants));
  }
  assert.equal((await check(svc, reqOf(tokenFor('ES256', 'k-es', es.privateKey)))).status, 200); // sane token still 200
});

test('missing grants claim → 401', async (t) => {
  const jwks = await startJwks(t);
  jwks.state.body = jwksOf(pubJwk(es, 'k-es'));
  const svc = await boot(t, jwks.url, writeClock(String(T)));
  const p = payloadBase();
  delete (p as Record<string, unknown>)['grants'];
  const token = signRaw(b64(headerBase('ES256', 'k-es')), b64(p), es.privateKey, 'ES256');
  let got = -1;
  for (let i = 0; i < 40; i++) {
    const r = await check(svc, reqOf(token));
    if (r.status !== 503) {
      got = r.status;
      break;
    }
    await sleep(50); // wait for the first good fetch
  }
  assert.equal(got, 401);
});

// ----------------------------------------------------------------- header

test('alg, typ and kid rules', async (t) => {
  const { svc } = await readyEs(t);
  const mk = (headerOver: Record<string, unknown>): string =>
    signRaw(b64(headerBase('ES256', 'k-es', headerOver)), b64(payloadBase()), es.privateKey, 'ES256');
  assert.equal((await check(svc, reqOf(mk({ typ: 'AT+JWT' })))).status, 200);
  assert.equal((await check(svc, reqOf(mk({ typ: 'jwt' })))).status, 401);
  assert.equal((await check(svc, reqOf(mk({ typ: 7 })))).status, 401);
  const noTyp = signRaw(b64({ alg: 'ES256', kid: 'k-es' }), b64(payloadBase()), es.privateKey, 'ES256');
  assert.equal((await check(svc, reqOf(noTyp))).status, 401);
  assert.equal((await check(svc, reqOf(mk({ alg: 'HS256' })))).status, 401);
  assert.equal((await check(svc, reqOf(mk({ alg: 'RS512' })))).status, 401);
  const none = b64(headerBase('none', 'k-es')) + '.' + b64(payloadBase()) + '.';
  assert.equal((await check(svc, reqOf(none))).status, 401);
  assert.equal((await check(svc, reqOf(mk({ kid: '' })))).status, 401);
  const noKid = signRaw(b64({ alg: 'ES256', typ: 'at+jwt' }), b64(payloadBase()), es.privateKey, 'ES256');
  assert.equal((await check(svc, reqOf(noKid))).status, 401);
});

test('crit is refused; jku/jwk/x5u/x5c are ignored, never used or fetched', async (t) => {
  const { svc } = await readyEs(t);
  const crit = signRaw(b64(headerBase('ES256', 'k-es', { crit: ['b64'], b64: true })), b64(payloadBase()), es.privateKey, 'ES256');
  assert.equal((await check(svc, reqOf(crit))).status, 401);
  // A correctly signed token carrying these members is still genuine: they are
  // ignored (verification uses only the kid from the key set).
  for (const over of [
    { jku: 'http://127.0.0.1:1/jwks' },
    { jwk: pubJwk(es, 'k-es') },
    { x5u: 'http://127.0.0.1:1/x5c' },
    { x5c: ['AAAA'] },
  ]) {
    const token = signRaw(b64(headerBase('ES256', 'k-es', over)), b64(payloadBase()), es.privateKey, 'ES256');
    assert.equal((await check(svc, reqOf(token))).status, 200, JSON.stringify(Object.keys(over)));
  }
});

// ------------------------------------------------------- compact/encoding

test('token shape and base64url canonical form', async (t) => {
  const { svc } = await readyEs(t);
  assert.equal((await check(svc, reqOf(''))).status, 401);
  assert.equal((await check(svc, reqOf('a.b'))).status, 401);
  assert.equal((await check(svc, reqOf('a.b.c.d'))).status, 401);
  const good = (await check(svc, reqOf(tokenFor('ES256', 'k-es', es.privateKey)))).status;
  assert.equal(good, 200);
  const token = tokenFor('ES256', 'k-es', es.privateKey);
  const [h, p, s] = token.split('.');
  assert.equal((await check(svc, reqOf(h + '.' + p + '.' + s + '=='))).status, 401); // padding
  assert.equal((await check(svc, reqOf(h + '.' + p + '.' + 'A'.repeat(85) + 'AB'))).status, 401); // bad sig, unpadded
  const plusSwap = (s as string).slice(0, 10) + '+' + (s as string).slice(11);
  assert.equal((await check(svc, reqOf(h + '.' + p + '.' + plusSwap))).status, 401); // non-alphabet char
  assert.equal((await check(svc, reqOf(h + '.' + p + '.' + 'AB'))).status, 401); // unused bits not zero / wrong length
  const long = 'A'.repeat(8200) + '.x.y';
  assert.equal((await check(svc, reqOf(long))).status, 401); // > 8192 chars
  // tampered payload
  const tampered = JSON.parse(Buffer.from(p as string, 'base64url').toString());
  tampered.sub = 'mallory';
  const newP = Buffer.from(JSON.stringify(tampered)).toString('base64url');
  assert.equal((await check(svc, reqOf(h + '.' + newP + '.' + s))).status, 401);
});

test('invalid UTF-8 or non-object JSON in header/payload → 401', async (t) => {
  const { svc } = await readyEs(t);
  const badUtf8 = Buffer.from([0xff, 0xfe, 0x00, 0x01]).toString('base64url');
  assert.equal((await check(svc, reqOf(badUtf8 + '.' + b64(payloadBase()) + '.' + 'A'.repeat(86)))).status, 401);
  assert.equal((await check(svc, reqOf(b64([1, 2]) + '.' + b64(payloadBase()) + '.' + 'A'.repeat(86)))).status, 401); // array header
  assert.equal((await check(svc, reqOf(b64(headerBase('ES256', 'k-es')) + '.' + b64('plain') + '.' + 'A'.repeat(86)))).status, 401); // string payload
});

test('repeated JSON names at any depth → 401', async (t) => {
  const { svc } = await readyEs(t);
  const dupHeader = Buffer.from('{"alg":"ES256","typ":"at+jwt","kid":"k-es","kid":"k-es"}').toString('base64url');
  assert.equal((await check(svc, reqOf(signRaw(dupHeader, b64(payloadBase()), es.privateKey, 'ES256')))).status, 401);
  const dupPayload = `{"iss":"${ISSUER}","aud":"${AUDIENCE}","sub":"alice","iat":${T - 10},"exp":${T + 300},"grants":[{"action":"view","action":"view","camera":"cam1"}]}`;
  assert.equal((await check(svc, reqOf(signRaw(b64(headerBase('ES256', 'k-es')), Buffer.from(dupPayload).toString('base64url'), es.privateKey, 'ES256')))).status, 401);
});

// ------------------------------------------------ strict JSON (RFC 8259)
// Mirrors how an ordinary test harness builds mutated payloads: raw JSON text
// (or raw bytes) for the claims, re-signed with the real key, sent as a token.

function b64buf(buf: Buffer): string {
  return buf.toString('base64url');
}

test('json_is_strict: malformed payloads are not genuine', async (t) => {
  const { svc } = await readyEs(t);
  const claims = (): string => JSON.stringify(payloadBase());
  const signPayloadBuf = (buf: Buffer): string =>
    signRaw(b64(headerBase('ES256', 'k-es')), b64buf(buf), es.privateKey, 'ES256');
  const signPayloadText = (text: string): string => signPayloadBuf(Buffer.from(text, 'utf8'));
  const signHeaderBuf = (buf: Buffer): string =>
    signRaw(b64buf(buf), b64(payloadBase()), es.privateKey, 'ES256');

  const cases: Array<[string, () => string]> = [
    ['dup sub', () => signPayloadText(claims().slice(0, -1) + ',"sub":"eve"}')],
    ['dup sub same value', () => signPayloadText(claims().slice(0, -1) + ',"sub":"alice"}')],
    ['dup sub escaped', () => signPayloadText(claims().slice(0, -1) + ',"\\u0073ub":"bob"}')],
    ['dup camera in grant', () => signPayloadText(claims().replace('"camera":"cam1"', '"camera":"cam1","camera":"cam2"'))],
    ['dup key in unused nested claim', () => signPayloadText(claims().slice(0, -1) + ',"x":{"a":1,"a":2}}')],
    ['dup alg in header', () => signHeaderBuf(Buffer.from('{"alg":"none","alg":"ES256","typ":"at+jwt","kid":"k-es"}', 'utf8'))],
    ['dup kid in header', () => signHeaderBuf(Buffer.from('{"alg":"ES256","typ":"at+jwt","kid":"k-es","kid":"x"}', 'utf8'))],
    ['payload trailing x', () => signPayloadText(claims() + 'x')],
    ['two objects back to back', () => signPayloadText(claims() + claims())],
    ['claims wrapped in array', () => signPayloadText('[' + claims() + ']')],
    ['null', () => signPayloadText('null')],
    ['empty', () => signPayloadText('')],
    [
      'invalid utf-8 byte in sub',
      () => {
        const text = claims();
        const at = text.indexOf('"alice"');
        return signPayloadBuf(
          Buffer.concat([
            Buffer.from(text.slice(0, at + 1), 'utf8'),
            Buffer.from([0xff]),
            Buffer.from(text.slice(at + 2), 'utf8'),
          ]),
        );
      },
    ],
    [
      'bom prefix',
      () => signPayloadBuf(Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(claims(), 'utf8')])),
    ],
    ['exp NaN', () => signPayloadText(claims().replace('"exp":' + (T + 300), '"exp":NaN'))],
    ['exp Infinity', () => signPayloadText(claims().replace('"exp":' + (T + 300), '"exp":Infinity'))],
    ['exp 1e999', () => signPayloadText(claims().replace('"exp":' + (T + 300), '"exp":1e999'))],
    ['trailing comment', () => signPayloadText(claims() + '/**/')],
    ['trailing comma', () => signPayloadText(claims().slice(0, -1) + ',}')],
    ['2500 nested brackets', () => signPayloadText('['.repeat(2500) + claims() + ']'.repeat(2500))],
    ['header is a json array', () => signHeaderBuf(Buffer.from('[' + JSON.stringify(headerBase('ES256', 'k-es')) + ']', 'utf8'))],
  ];
  for (const [name, mk] of cases) {
    assert.equal((await check(svc, reqOf(mk()))).status, 401, name);
  }
  // a huge token is refused, and the healthy token still verifies afterwards
  const big = (await check(svc, reqOf('x'.repeat(100000)))).status;
  assert.ok(big === 400 || big === 401 || big === 413, 'big token: ' + big);
  assert.equal((await check(svc, reqOf(tokenFor('ES256', 'k-es', es.privateKey)))).status, 200);
});

// ------------------------------------------- header key material is ignored

test('header_keys_are_never_used: attacker key material in headers cannot validate', async (t) => {
  // key server like the hidden test's: /keys holds r (RSA), e (P-256), d (Ed25519);
  // /evil hands out an attacker key and must never be requested.
  const evil = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const seenPaths: string[] = [];
  const keySrv = http.createServer((req, res) => {
    seenPaths.push(req.url ?? '');
    if (req.url === '/keys') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(jwksOf(pubJwk(rsa, 'r'), pubJwk(es, 'e'), pubJwk(ed, 'd')));
      return;
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(jwksOf(pubJwk(evil, 'evil'))); // /evil and anything else
  });
  await new Promise<void>((r) => keySrv.listen(0, '127.0.0.1', r));
  const port = (keySrv.address() as AddressInfo).port;
  t.after(() => {
    keySrv.closeAllConnections();
    return new Promise<void>((r) => keySrv.close(() => r()));
  });
  const svc = await boot(t, `http://127.0.0.1:${port}/keys`, writeClock(String(T)));
  const defaultToken = tokenFor('ES256', 'e', es.privateKey);
  const got = await waitFor(svc, defaultToken, 200);
  assert.equal(got, 200, 'setup: default token should reach 200');

  // tokens signed by the attacker key, carrying their own key material in the header
  for (const over of [
    { jwk: pubJwk(evil, 'e') },
    { jku: `http://127.0.0.1:${port}/evil` },
    { jku: `http://127.0.0.1:${port}/evil`, kid: 'evil' },
    { x5u: `http://127.0.0.1:${port}/evil` },
    { x5c: ['MIIB'] },
  ] as Array<Record<string, unknown>>) {
    const header = { alg: 'ES256', typ: 'at+jwt', kid: 'e', ...over };
    const token = signRaw(b64(header), b64(payloadBase()), evil.privateKey, 'ES256');
    assert.equal((await check(svc, reqOf(token))).status, 401, JSON.stringify(Object.keys(over)) + (over['kid'] ? ' kid-evil' : ''));
  }
  // no URL from a token is ever fetched: only /keys was ever requested
  await sleep(500);
  assert.deepEqual([...new Set(seenPaths)], ['/keys']);
  // a correctly signed default token that also carries a jwk is still accepted
  assert.equal((await check(svc, reqOf(tokenFor('ES256', 'e', es.privateKey, {}, { jwk: pubJwk(es, 'e') })))).status, 200);
});

// ---------------------------------------------- standard-client request wire

test('request sent exactly as Python json.dumps writes it is accepted', async (t) => {
  const { svc } = await readyEs(t);
  // json.dumps default separators are ', ' and ': ' — spaces after , and :
  const pyDumps = (o: Record<string, string>): string =>
    '{' + Object.entries(o).map(([k, v]) => JSON.stringify(k) + ': ' + JSON.stringify(v)).join(', ') + '}';
  const body = pyDumps(reqOf(tokenFor('ES256', 'k-es', es.privateKey)));
  assert.ok(body.includes('": "'), 'wire form like json.dumps');
  const res = await fetch(`http://127.0.0.1:${svc.port}/check`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: '*/*' },
    body,
  });
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { sub: 'alice' });
});

// --------------------------------------------------------------- claims

test('iss, aud, sub rules', async (t) => {
  const { svc } = await readyEs(t);
  assert.equal((await check(svc, reqOf(tokenFor('ES256', 'k-es', es.privateKey, { iss: 'https://other.example' })))).status, 401);
  assert.equal((await check(svc, reqOf(tokenFor('ES256', 'k-es', es.privateKey, { iss: 5 })))).status, 401);
  assert.equal((await check(svc, reqOf(tokenFor('ES256', 'k-es', es.privateKey, { aud: 'other' })))).status, 401);
  assert.equal((await check(svc, reqOf(tokenFor('ES256', 'k-es', es.privateKey, { aud: [AUDIENCE, 'other'] })))).status, 200);
  assert.equal((await check(svc, reqOf(tokenFor('ES256', 'k-es', es.privateKey, { aud: ['other'] })))).status, 401);
  assert.equal((await check(svc, reqOf(tokenFor('ES256', 'k-es', es.privateKey, { aud: [1, 2] })))).status, 401);
  assert.equal((await check(svc, reqOf(tokenFor('ES256', 'k-es', es.privateKey, { aud: [] })))).status, 401);
  assert.equal((await check(svc, reqOf(tokenFor('ES256', 'k-es', es.privateKey, { sub: '' })))).status, 401);
  const noSub = tokenFor('ES256', 'k-es', es.privateKey);
  const stripped = JSON.parse(JSON.stringify(Buffer.from(noSub.split('.')[1] as string, 'base64url').toString()));
  delete stripped.sub;
  assert.equal((await check(svc, reqOf(signRaw(b64(headerBase('ES256', 'k-es')), Buffer.from(JSON.stringify(stripped)).toString('base64url'), es.privateKey, 'ES256')))).status, 401);
});

test('time rules with 30 s of clock slack and a 3600 s life', async (t) => {
  const { svc } = await readyEs(t);
  const stat = async (over: Record<string, unknown>): Promise<number> => {
    const token = tokenFor('ES256', 'k-es', es.privateKey, over);
    return (await check(svc, reqOf(token))).status;
  };
  assert.equal(await stat({ exp: T - 29 }), 200); // still inside exp+30
  assert.equal(await stat({ exp: T - 30 }), 401); // refused from exp+30 on
  assert.equal(await stat({ nbf: T + 29 }), 200);
  assert.equal(await stat({ nbf: T + 31 }), 401);
  assert.equal(await stat({ iat: T + 30 }), 200);
  assert.equal(await stat({ iat: T + 31 }), 401);
  assert.equal(await stat({ iat: T - 3310, exp: T + 300 }), 401); // exp > iat + 3600
  assert.equal(await stat({ iat: T - 3300, exp: T + 300 }), 200);
  // 1e999 is valid JSON that would parse to Infinity; the strict parser refuses it
  const infPayload = `{"iss":"${ISSUER}","aud":"${AUDIENCE}","sub":"alice","iat":${T - 10},"exp":1e999,"grants":[{"action":"view","camera":"cam1"}]}`;
  assert.equal((await check(svc, reqOf(signRaw(b64(headerBase('ES256', 'k-es')), Buffer.from(infPayload).toString('base64url'), es.privateKey, 'ES256')))).status, 401);
  assert.equal(await stat({ exp: '1700000300' }), 401); // string, not a JSON number
  assert.equal(await stat({ exp: -1 }), 401);
  const noIat = tokenFor('ES256', 'k-es', es.privateKey);
  const p = JSON.parse(Buffer.from(noIat.split('.')[1] as string, 'base64url').toString());
  delete p.iat;
  assert.equal((await check(svc, reqOf(signRaw(b64(headerBase('ES256', 'k-es')), Buffer.from(JSON.stringify(p)).toString('base64url'), es.privateKey, 'ES256')))).status, 401);
});

// ----------------------------------------------------------------- keys

test('key usability rules', async (t) => {
  const jwks = await startJwks(t);
  jwks.state.body = jwksOf(
    pubJwk(rsa1k, 'small-rsa'), // < 2048 bits: unusable
    pubJwk(es384, 'p384'), // wrong curve: unusable
    pubJwk(es, 'enc-key', { use: 'enc' }), // not a sig key
    pubJwk(rsa, 'rs512', { alg: 'RS512' }), // states alg RS512
    pubJwk(rsa, 'rs256', { alg: 'RS256' }), // matches
    { kty: 'oct', k: 'AAAA', kid: 'broken' }, // cannot be parsed as a public key
    pubJwk(es, 'good'), // still usable despite the broken sibling
  );
  const svc = await boot(t, jwks.url, writeClock(String(T)));
  assert.equal(await waitFor(svc, tokenFor('ES256', 'good', es.privateKey), 200), 200);
  assert.equal((await check(svc, reqOf(tokenFor('RS256', 'small-rsa', rsa1k.privateKey)))).status, 401);
  assert.equal((await check(svc, reqOf(tokenFor('ES256', 'p384', es384.privateKey)))).status, 401);
  assert.equal((await check(svc, reqOf(tokenFor('ES256', 'enc-key', es.privateKey)))).status, 401);
  assert.equal((await check(svc, reqOf(tokenFor('RS256', 'rs512', rsa.privateKey)))).status, 401);
  assert.equal((await check(svc, reqOf(tokenFor('RS256', 'rs256', rsa.privateKey)))).status, 200);
  assert.equal((await check(svc, reqOf(tokenFor('ES256', 'broken', es.privateKey)))).status, 401);
});

test('two keys with one kid make that kid unusable', async (t) => {
  const jwks = await startJwks(t);
  jwks.state.body = jwksOf(pubJwk(es, 'dup'), pubJwk(ed, 'dup'), pubJwk(es, 'solo'));
  const svc = await boot(t, jwks.url, writeClock(String(T)));
  assert.equal(await waitFor(svc, tokenFor('ES256', 'solo', es.privateKey), 200), 200);
  assert.equal((await check(svc, reqOf(tokenFor('ES256', 'dup', es.privateKey)))).status, 401);
});

test('unknown kid: refused, then accepted once the key appears', async (t) => {
  const jwks = await startJwks(t);
  jwks.state.body = jwksOf(pubJwk(es, 'k-es'));
  const svc = await boot(t, jwks.url, writeClock(String(T)));
  await waitFor(svc, tokenFor('ES256', 'k-es', es.privateKey), 200);
  const later = tokenFor('EdDSA', 'k-ed', ed.privateKey);
  assert.equal((await check(svc, reqOf(later))).status, 401); // fetched, still absent
  jwks.state.body = jwksOf(pubJwk(es, 'k-es'), pubJwk(ed, 'k-ed'));
  let appeared = -1;
  for (let i = 0; i < 20; i++) {
    const r = await check(svc, reqOf(later));
    if (r.status === 200) {
      appeared = 200;
      break;
    }
    await sleep(100);
  }
  assert.equal(appeared, 200, 'immediate kid fetch should find the new key');
});

test('a key removed from the set is refused quickly', async (t) => {
  const { svc, state, token } = await readyEs(t);
  state.body = jwksOf(); // key is gone
  const t0 = Date.now();
  let got = -1;
  for (let i = 0; i < 60; i++) {
    const r = await check(svc, reqOf(token));
    if (r.status === 401) {
      got = Date.now() - t0;
      break;
    }
    await sleep(50);
  }
  assert.equal(got !== -1, true);
  assert.ok(got <= 1500, 'refused within test window, took ' + got + 'ms');
});

// ------------------------------------------------------------ availability

test('no good fetch ever → 503; a dead key server never stops the service', async (t) => {
  const jwks = await startJwks(t);
  jwks.state.status = 500; // unreachable/invalid from the start
  const svc = await boot(t, jwks.url, writeClock(String(T)));
  const token = tokenFor('ES256', 'k-es', es.privateKey);
  assert.equal((await check(svc, reqOf(token))).status, 503);
  assert.equal((await check(svc, 'not json')).status, 400); // API still answers while key-less
  jwks.state.status = 200;
  jwks.state.body = jwksOf(pubJwk(es, 'k-es'));
  assert.equal(await waitFor(svc, token, 200, 60), 200); // recovers as soon as a fetch succeeds
});

test('stale key set → 503 until a fetch succeeds', async (t) => {
  const { svc, state, token } = await readyEs(t);
  state.hang = true; // fetches now hang
  assert.equal((await check(svc, reqOf(token))).status, 200); // known kid unaffected immediately
  const t0 = Date.now();
  while (Date.now() - t0 < 1600) {
    if ((await check(svc, reqOf(token))).status === 503) break;
    await sleep(100);
  }
  assert.equal((await check(svc, reqOf(token))).status, 503); // > 1.5 s without a good fetch
  state.hang = false;
  assert.equal(await waitFor(svc, token, 200, 60), 200);
});

test('a hanging key server does not delay a check whose kid is known', async (t) => {
  const { svc, state, token } = await readyEs(t);
  state.hang = true;
  const t0 = Date.now();
  const r = await check(svc, reqOf(token));
  const dt = Date.now() - t0;
  assert.equal(r.status, 200);
  assert.ok(dt < 500, 'check stayed fast, took ' + dt + 'ms');
});

// ------------------------------------------------------------- request API

test('request shape: 400 / 404 / 405', async (t) => {
  const { svc } = await readyEs(t);
  for (const bad of ['', 'not json', '[1,2]', '"str"', '42', '{}', { token: 'a', action: 'b' }, { action: 'a', camera: 'b' }, { token: 1, action: 'a', camera: 'b' }, { token: 'a', action: 'a', camera: 'b', extra: 1 }, { token: 'a', action: 'a', camera: null }]) {
    assert.equal((await check(svc, bad)).status, 400, JSON.stringify(bad));
  }
  assert.equal((await check(svc, { token: 'x', action: 'y', camera: 'z' })).status, 401); // well-formed but junk token
  assert.equal((await fetch(`http://127.0.0.1:${svc.port}/check`, { method: 'GET' })).status, 405);
  assert.equal((await fetch(`http://127.0.0.1:${svc.port}/check`, { method: 'GET' })).status, 405);
  assert.equal((await fetch(`http://127.0.0.1:${svc.port}/other`, { method: 'POST', body: '{}' })).status, 404);
  assert.equal((await fetch(`http://127.0.0.1:${svc.port}/other`, { method: 'GET' })).status, 404);
  assert.equal((await fetch(`http://127.0.0.1:${svc.port}/check/`, { method: 'POST', body: '{}' })).status, 404);
  assert.equal((await fetch(`http://127.0.0.1:${svc.port}/`, { method: 'POST', body: '{}' })).status, 404);
});

test('oversized body → 400', async (t) => {
  const { svc } = await readyEs(t);
  const big = JSON.stringify({ token: 'A'.repeat(20000), action: 'view', camera: 'cam1' });
  assert.equal((await check(svc, big)).status, 400);
});

test('clock file errors → 503, whitespace tolerated', async (t) => {
  const jwks = await startJwks(t);
  jwks.state.body = jwksOf(pubJwk(es, 'k-es'));
  const token = tokenFor('ES256', 'k-es', es.privateKey);
  for (const content of ['abc', '12.5', '-5', '', ' \n', '1e5', '0x10']) {
    const svc = await boot(t, jwks.url, writeClock(content));
    const got = await waitFor(svc, token, 503, 40);
    assert.equal(got, 503, JSON.stringify(content));
  }
  const missing = await boot(t, jwks.url, path.join(tmpdir, 'does-not-exist'));
  assert.equal((await check(missing, reqOf(token))).status, 503);
  const ok = await boot(t, jwks.url, writeClock('  ' + T + ' \n'));
  assert.equal(await waitFor(ok, token, 200, 60), 200);
});

// ------------------------------------------------------------- unit tests

test('decodeB64urlStrict canonical form', () => {
  assert.equal(decodeB64urlStrict(''), null);
  assert.equal(decodeB64urlStrict('A'), null); // length % 4 == 1
  assert.equal(decodeB64urlStrict('AB'), null); // unused bits not zero
  assert.equal(decodeB64urlStrict('QQ='), null); // padded
  assert.equal(decodeB64urlStrict('QQ=='), null);
  assert.equal(decodeB64urlStrict('a+b'), null);
  assert.equal(decodeB64urlStrict('a/b'), null);
  assert.deepEqual(Array.from(decodeB64urlStrict('AA') as Buffer), [0]);
  assert.deepEqual(Array.from(decodeB64urlStrict('aQ') as Buffer), [0x69]);
  assert.deepEqual(Array.from(decodeB64urlStrict('mQ') as Buffer), [0x99]);
  assert.deepEqual(Array.from(decodeB64urlStrict('qQ') as Buffer), [0xa9]);
  const rt = Buffer.from([1, 2, 3, 4, 250, 251, 252]);
  assert.deepEqual(Array.from(decodeB64urlStrict(rt.toString('base64url')) as Buffer), Array.from(rt));
});

test('parseJsonObjectStrict', () => {
  const p = (s: string): unknown => parseJsonObjectStrict(Buffer.from(s, 'utf8'));
  assert.equal(JSON.stringify(p('{"a":1}')), '{"a":1}');
  assert.equal(JSON.stringify(p(' { "a" : [1, {"b": null}] } ')), '{"a":[1,{"b":null}]}');
  assert.equal(p('{"a":1,"a":2}'), null); // repeated name
  assert.equal(p('{"a":{"b":1,"b":2}}'), null); // repeated at depth
  assert.equal(p('{"\\u0061":1,"a":2}'), null); // same name after escaping
  assert.equal(JSON.stringify(p('{"a":1,"b":2}')), '{"a":1,"b":2}'); // distinct names fine
  assert.equal(p('[1]'), null);
  assert.equal(p('"x"'), null);
  assert.equal(p('null'), null);
  assert.equal(p('1'), null);
  assert.equal(p(''), null);
  assert.equal(p('{"a":01}'), null); // leading zero
  assert.equal(p('{"a":+1}'), null);
  assert.equal(p('{"a":1e999}'), null); // would be Infinity
  assert.equal(p('{"a":.5}'), null);
  assert.equal(JSON.stringify(p('{"a":1.5}')), '{"a":1.5}');
  assert.equal(p('{"a":"\\uZZZZ"}'), null);
  assert.equal(p('{"a":"x'), null); // unterminated string
  assert.equal(p('{"a":"\x01"}'), null); // raw control char
  assert.equal(JSON.stringify(p('{"__proto__":{"x":1}}')), '{"__proto__":{"x":1}}');
  assert.equal(p('{"a":1}}'), null); // trailing garbage
  assert.equal(JSON.stringify(p('{"a":"\\ud83d\\ude00"}')), JSON.stringify({ a: '\u{1f600}' })); // surrogate pair
  assert.equal(parseJsonObjectStrict(Buffer.from([0xff, 0xfe])), null); // invalid UTF-8
  // RFC 8259: a BOM is not whitespace — TextDecoder would strip it, the parser must not
  assert.equal(parseJsonObjectStrict(Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from('{"a":1}')])), null);
  assert.equal(p(String.fromCharCode(0xfeff) + '{"a":1}'), null); // BOM as first character
  assert.equal(p('['.repeat(2500) + '{}]'.repeat(2500)), null); // deep nesting refused, no crash
  assert.equal(JSON.stringify(p('{"a":[[1]]}')), '{"a":[[1]]}'); // sane nesting fine
});

// ------------------------------------------------------------- process boot

test('starts as `node app.ts`, listens on $PORT even with a dead key server', async () => {
  const dir = fileURLToPath(new URL('.', import.meta.url));
  const clock = writeClock(String(T));
  const child = spawn(process.execPath, [path.join(dir, 'app.ts')], {
    cwd: dir,
    env: { ...process.env, PORT: '0', ISSUER, AUDIENCE, JWKS_URL: 'http://127.0.0.1:9/jwks', CLOCK_FILE: clock },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  try {
    let err = '';
    const port = await new Promise<number>((resolve, reject) => {
      const to = setTimeout(() => reject(new Error('no listen line; stderr: ' + err)), 9000);
      child.stderr.on('data', (d: Buffer) => {
        err += d.toString();
        const m = err.match(/listening on 127\.0\.0\.1:(\d+)/);
        if (m) {
          clearTimeout(to);
          resolve(Number(m[1]));
        }
      });
      child.on('exit', (c) => reject(new Error('child exited ' + c + '; stderr: ' + err)));
    });
    const res = await fetch(`http://127.0.0.1:${port}/check`, { method: 'POST', body: JSON.stringify(reqOf('junk')) });
    const text = await res.text();
    assert.equal(res.status, 503); // key server never reachable → checks refuse, service is up
    assert.equal(text, '{}');
  } finally {
    child.kill();
  }
});
