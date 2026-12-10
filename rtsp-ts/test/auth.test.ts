import test from 'node:test';
import assert from 'node:assert/strict';
import { AuthClient, parseChallenge } from '../src/auth.ts';

// RFC 2617 example values.
const REALM = 'testrealm@host.com';
const NONCE = 'dcd98b7102dd2f0e8b11d0f600bfb0c093';
const OPAQUE = '5ccc069c403ebaf9f0171e9517f40e41';

test('digest with qop=auth matches the RFC 2617 vector', () => {
  const a = new AuthClient('Mufasa', 'Circle Of Life');
  const ch = `Digest realm="${REALM}", qop="auth,auth-int", nonce="${NONCE}", opaque="${OPAQUE}"`;
  const c = parseChallenge(ch);
  assert.ok(c);
  assert.equal(c.scheme, 'digest');
  assert.equal(c.qopAuth, true);
  assert.ok(a.onUnauthorized([ch]));
  const header = a.header('GET', '/dir/index.html', '0a4f113b')!;
  assert.match(header, /response="6629fae49393a05397450978507c4ef1"/);
  assert.match(header, /qop=auth/);
  assert.match(header, /nc=00000001/);
  assert.match(header, new RegExp(`opaque="${OPAQUE}"`));
});

test('digest without qop matches the RFC 2617 vector', () => {
  const a = new AuthClient('Mufasa', 'Circle Of Life');
  const ch = `Digest realm="${REALM}", nonce="${NONCE}", opaque="${OPAQUE}"`;
  assert.ok(a.onUnauthorized([ch]));
  const header = a.header('GET', '/dir/index.html')!;
  // MD5(HA1:nonce:MD5(method:uri)) with HA1=939e7578..., HA2=39aff3a2...
  assert.match(header, /response="670fd8c2df070c60b045671b8b24ff02"/);
  assert.doesNotMatch(header, /qop=/);
});

test('basic', () => {
  const a = new AuthClient('admin', 'se cret');
  assert.ok(a.onUnauthorized(['Basic realm="cam"']));
  const header = a.header('DESCRIBE', 'rtsp://h/x')!;
  assert.equal(header, 'Basic ' + Buffer.from('admin:se cret', 'utf8').toString('base64'));
});

test('digest is preferred when both are offered', () => {
  const a = new AuthClient('u', 'p');
  a.onUnauthorized(['Basic realm="cam"', `Digest realm="cam", nonce="n"`]);
  assert.match(a.header('DESCRIBE', 'rtsp://h/x')!, /^Digest /);
});

test('stale nonce is answerable once, a fresh repeat is not', () => {
  const a = new AuthClient('u', 'p');
  assert.ok(a.onUnauthorized([`Digest realm="r", nonce="n1"`]));
  assert.equal(a.onUnauthorized([`Digest realm="r", nonce="n2"`]), false);
  assert.ok(a.onUnauthorized([`Digest realm="r", nonce="n3", stale=true`]));
  assert.match(a.header('GET', 'x')!, /nonce="n3"/);
});

test('empty credentials are sent when challenged', () => {
  const a = new AuthClient('', '');
  assert.ok(a.onUnauthorized(['Basic realm="cam"']));
  assert.match(a.header('GET', 'x')!, /^Basic /);
});
