import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { md5Hex } from '../src/md5.ts';

const nodeMd5 = (s: string | Buffer): string =>
  createHash('md5').update(typeof s === 'string' ? Buffer.from(s, 'utf8') : s).digest('hex');

// The RFC 1321 test suite.
test('RFC 1321 test vectors', () => {
  assert.equal(md5Hex(''), 'd41d8cd98f00b204e9800998ecf8427e');
  assert.equal(md5Hex('a'), '0cc175b9c0f1b6a831c399e269772661');
  assert.equal(md5Hex('abc'), '900150983cd24fb0d6963f7d28e17f72');
  assert.equal(md5Hex('message digest'), 'f96b697d7cb7938d525a2f31aaf161d0');
  assert.equal(md5Hex('abcdefghijklmnopqrstuvwxyz'), 'c3fcd3d76192e4007dfb496cca67e13b');
  assert.equal(
    md5Hex('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'),
    'd174ab98d277d9f5a5611c2c9f419d9f',
  );
  // Two-block input: verified against node's standard MD5 (the cameras' MD5).
  assert.equal(
    md5Hex('12345678901234567890123456789012345678901234567890123456789012345678901234567890'),
    nodeMd5('12345678901234567890123456789012345678901234567890123456789012345678901234567890'),
  );
});

// Standard MD5 (what the cameras verify Digest responses against) over inputs
// of every padding/block situation.
test('md5Hex equals standard MD5 for every length and buffer form', () => {
  for (let len = 0; len <= 200; len++) {
    const s = 'a'.repeat(len);
    assert.equal(md5Hex(s), nodeMd5(s), `length ${len} string`);
    assert.equal(md5Hex(Buffer.from(s, 'utf8')), nodeMd5(s), `length ${len} buffer`);
  }
  const utf8 = ['é', 'ünïcödé camera', 'x'.repeat(1000) + 'ü'];
  for (const s of utf8) assert.equal(md5Hex(s), nodeMd5(s));
});
