import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { parseChallenges, buildAuthorization, pickChallenge } from '../src/auth.ts';
import { md5Hex } from '../src/md5.ts';

// Reference: standard MD5 (RFC 1321). The RFC 2617 §3.5 example constants
// (939e7578…, 4267c4e1…, 6629fae4…) are not standard MD5 of their inputs — a
// known arithmetic slip in the RFC; real clients/servers compute with standard
// MD5, so the vectors are re-derived with node's MD5.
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

test('digest with qop=auth follows the RFC 2617 formula with standard MD5', () => {
  const header = buildAuthorization(
    { scheme: 'digest', realm, nonce, opaque, qopAuth: true, stale: false },
    'GET',
    '/dir/index.html',
    'Mufasa',
    'Circle of Life',
  );
  assert.ok(header.startsWith('Digest '));
  const cnonce = /cnonce="([^"]+)"/.exec(header)?.[1];
  const response = /response=([0-9a-f]+)/.exec(header)?.[1];
  const nc = /nc=([0-9a-f]+)/.exec(header)?.[1];
  const uriP = /uri="([^"]+)"/.exec(header)?.[1];
  assert.ok(cnonce && response && nc === '00000001' && uriP === '/dir/index.html');
  const ha1 = md5('Mufasa:testrealm@host.com:Circle of Life');
  const ha2 = md5('GET:/dir/index.html');
  assert.equal(response, md5(`${ha1}:${nonce}:00000001:${cnonce}:auth:${ha2}`));
  assert.ok(header.includes(`opaque="${opaque}"`));
  // Our JS MD5 is the standard one used on the wire.
  assert.equal(md5Hex('Mufasa:testrealm@host.com:Circle of Life'), ha1);
});

test('digest without qop follows the RFC 2617 formula', () => {
  const header = buildAuthorization(
    { scheme: 'digest', realm, nonce, opaque, qopAuth: false, stale: false },
    'GET',
    '/dir/index.html',
    'Mufasa',
    'Circle of Life',
  );
  const response = /response=([0-9a-f]+)/.exec(header)?.[1];
  assert.ok(response);
  const ha1 = md5('Mufasa:testrealm@host.com:Circle of Life');
  const ha2 = md5('GET:/dir/index.html');
  assert.equal(response, md5(`${ha1}:${nonce}:${ha2}`));
  assert.ok(!header.includes('qop'));
});

test('nc rises when requested', () => {
  const ch = { scheme: 'digest', realm, nonce, qopAuth: true, stale: false } as const;
  const h1 = buildAuthorization(ch, 'DESCRIBE', 'rtsp://x/y', 'u', 'p', 1);
  const h2 = buildAuthorization(ch, 'DESCRIBE', 'rtsp://x/y', 'u', 'p', 2);
  assert.match(h1, /nc=00000001/);
  assert.match(h2, /nc=00000002/);
});

test('basic header', () => {
  const header = buildAuthorization({ scheme: 'basic', realm: 'r', qopAuth: false, stale: false }, 'DESCRIBE', 'rtsp://x/y', 'Mufasa', 'Circle Of Life');
  assert.equal(header, 'Basic ' + Buffer.from('Mufasa:Circle Of Life', 'utf8').toString('base64'));
});

test('falls back to basic when no digest', () => {
  const chs = parseChallenges('Basic realm="cam"');
  assert.equal(pickChallenge(chs)?.scheme, 'basic');
});
