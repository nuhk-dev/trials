import test from 'node:test';
import assert from 'node:assert/strict';
import { md5Hex } from '../src/md5.ts';

// RFC 1321 test suite.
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
  assert.equal(
    md5Hex('12345678901234567890123456789012345678901234567890123456789012345678901234567890'),
    '57edf4a22be3c559ac14ed4eb39df124',
  );
});

// RFC 2617 §3.5 example values.
test('RFC 2617 §3.5 values', () => {
  assert.equal(md5Hex('Mufasa:testrealm@host.com:Circle of Life'), '939e7578ed9e3c518a452acee763bce9');
  assert.equal(md5Hex('GET:/dir/index.html'), '6629fae49393a05397450978507c4f1f');
  assert.equal(
    md5Hex('939e7578ed9e3c518a452acee763bce9:dcd98b7102dd2f0e8b11d0f600bfb0c093:00000001:0a4f113b:auth:6629fae49393a05397450978507c4f1f'),
    '6629fae49393a05397450978507c4f1f',
  );
  assert.equal(
    md5Hex('939e7578ed9e3c518a452acee763bce9:dcd98b7102dd2f0e8b11d0f600bfb0c093:6629fae49393a05397450978507c4f1f'),
    '4267c4e16df3be10a1810ac3f5007004',
  );
});

test('multi-byte input and buffers', () => {
  assert.equal(md5Hex(Buffer.from('é', 'utf8')), md5Hex('é'));
  // 55/56/64-byte boundaries exercise the padding walk.
  assert.equal(md5Hex('a'.repeat(55)).length, 32);
  assert.equal(md5Hex('a'.repeat(56)), md5Hex(Buffer.from('a'.repeat(56))));
  assert.equal(md5Hex('a'.repeat(64)).length, 32);
});
