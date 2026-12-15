import test from 'node:test';
import assert from 'node:assert/strict';
import { parseRtp } from '../src/rtp.ts';
import { mkRtp } from './helpers/rtp.ts';

test('plain header', () => {
  const p = parseRtp(mkRtp(7, 90000, true, Buffer.from([1, 2, 3])));
  assert.ok(p);
  assert.equal(p.seq, 7);
  assert.equal(p.timestamp, 90000);
  assert.equal(p.marker, true);
  assert.equal(p.pt, 96);
  assert.equal(p.ssrc, 0x1234);
  assert.deepEqual(p.payload, Buffer.from([1, 2, 3]));
});

test('csrcs, extension and padding', () => {
  const parts: Buffer[] = [];
  const head = Buffer.alloc(12 + 8 + 12);
  head[0] = 0x80 | 0x20 | 0x10 | 0x02; // P=1, X=1, CC=2
  head[1] = 96;
  head.writeUInt16BE(1, 2);
  head.writeUInt32BE(5, 4);
  head.writeUInt32BE(9, 8);
  head.writeUInt32BE(0xaaaa, 12);
  head.writeUInt32BE(0xbbbb, 16);
  head.writeUInt16BE(0xbede, 20); // extension profile
  head.writeUInt16BE(2, 22); // extension length in words
  head.fill(0, 24, 32);
  parts.push(head);
  parts.push(Buffer.from([7, 7, 7, 0, 0, 3])); // payload + 3 pad bytes (count includes itself, RFC 3550)
  const p = parseRtp(Buffer.concat(parts));
  assert.ok(p);
  assert.equal(p.seq, 1);
  assert.deepEqual(p.payload, Buffer.from([7, 7, 7]));
});

test('rejects non-v2 and truncated packets', () => {
  const bad = mkRtp(1, 1, false, Buffer.from([1]));
  bad[0] = 0x00; // version 0
  assert.equal(parseRtp(bad), null);
  assert.equal(parseRtp(Buffer.from([0x80, 96])), null);
});

test('padding length larger than payload is rejected', () => {
  const b = Buffer.concat([mkRtp(1, 1, false, Buffer.from([0x05])).subarray(0, 12), Buffer.from([1, 1, 5])]);
  b[0] = 0xa0; // padding flag
  assert.equal(parseRtp(b), null);
});
