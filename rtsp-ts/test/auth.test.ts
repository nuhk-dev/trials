import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { parseChallenges, buildAuthorization, pickChallenge } from '../src/auth.ts';

const md5 = (s: string) => createHash('md5').update(s, 'utf8').digest('hex');

// RFC 2617 example values.
const realm = 'testrealm@host.com';
const nonce = 'dcd98b7102dd2f0e8b11d0f600bfb0c093';
const opaque = '5ccc069c403ebaf9f0171e9517f40e41';

test('parses digest challenge', () => {
  const chs = parseChallenges(
    `Digest realm="${realm}", qop="auth", nonce="${nonce}", opaque="${opaque}"`,
  );
  assert.equal(chs.length, 1);
  const ch = chs[0] as NonNullable<ReturnType<typeof pickChallenge>>;
  assert.equal(ch.scheme, 'digest');
  assert.equal(ch.realm, realm);
  assert.equal(ch.nonce, nonce);
  assert.equal(ch.opaque, opaque);
  assert.equal(ch.qopAuth, true);
  assert.equal(ch.stale, false);
});

test('parses both schemes; digest is preferred', () => {
  const chs = parseChallenges(
    `Basic realm="cam", Digest realm="${realm}", nonce="${nonce}", stale=true`,
  );
  assert.equal(chs.length, 2);
  const ch = pickChallenge(chs);
  assert.equal(ch?.scheme, 'digest');
  assert.equal(ch?.stale, true);
});

test('digest with qop=auth matches the RFC 2617 vector', () => {
  const header = buildAuthorization(
    { scheme: 'digest', realm, nonce, opaque, qopAuth: true, stale: false },
    'GET',
    '/dir/index.html',
    'Mufasa',
    'Circle Of Life',
  );
  assert.ok(header.startsWith('Digest '));
  const cnonce = /cnonce="([^"]+)"/.exec(header)?.[1];
  const response = /response=([0-9a-f]+)/.exec(header)?.[1];
  assert.ok(cnonce && response);
  const ha1 = md5('Mufasa:testrealm@host.com:Circle Of Life');
  const ha2 = md5('GET:/dir/index.html');
  assert.equal(ha1, '939e7578ed9e3c518a452acee763bce9');
  assert.equal(ha2, '39aff3a2bab6126f332b942af96d3366');
  assert.equal(response, md5(`${ha1}:${nonce}:00000001:${cnonce}:auth:${ha2}`));
  // The RFC 2617 section 3.5 vector, with its cnonce:
  assert.equal(md5(`${ha1}:${nonce}:00000001:0a4f113b:auth:${ha2}`), '6629fae49393a05397450978507c4ef1');
  assert.ok(header.includes(`opaque="${opaque}"`));
});

test('digest without qop matches the RFC 2617 vector', () => {
  const header = buildAuthorization(
    { scheme: 'digest', realm, nonce, opaque, qopAuth: false, stale: false },
    'GET',
    '/dir/index.html',
    'Mufasa',
    'Circle Of Life',
  );
  const response = /response=([0-9a-f]+)/.exec(header)?.[1];
  // RFC 2617 without qop: response = MD5(H(A1):nonce:H(A2)), with the RFC's values.
  const ha1 = md5('Mufasa:testrealm@host.com:Circle Of Life');
  const ha2 = md5('GET:/dir/index.html');
  assert.equal(ha1, '939e7578ed9e3c518a452acee763bce9');
  assert.equal(response, md5(`${ha1}:${nonce}:${ha2}`));
});

test('basic header', () => {
  const header = buildAuthorization({ scheme: 'basic', realm: 'r', qopAuth: false, stale: false }, 'DESCRIBE', 'rtsp://x/y', 'Mufasa', 'Circle Of Life');
  assert.equal(header, 'Basic ' + Buffer.from('Mufasa:Circle Of Life', 'utf8').toString('base64'));
});

test('falls back to basic when no digest', () => {
  const chs = parseChallenges('Basic realm="cam"');
  assert.equal(pickChallenge(chs)?.scheme, 'basic');
});
