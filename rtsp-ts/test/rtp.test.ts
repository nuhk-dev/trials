import test from 'node:test';
import assert from 'node:assert/strict';
import { parseRtp } from '../src/rtp.ts';
import { firstSenderReport } from '../src/rtcp.ts';
import { senderReport } from './helpers.ts';

test('header with CSRCs, extension and padding', () => {
  const h = Buffer.alloc(12);
  h[0] = 0x80 | 0x20 | 0x10 | 0x02; // V=2, P, X, CC=2
  h[1] = 0x80 | 96; // marker + PT
  h.writeUInt16BE(1234, 2);
  h.writeUInt32BE(0xdeadbeef, 4);
  h.writeUInt32BE(0x12345678, 8);
  const csrcs = Buffer.alloc(8);
  const ext = Buffer.from([0xbe, 0xde, 0x00, 0x02, 1, 2, 3, 4, 5, 6, 7, 8]); // 2 words
  const payload = Buffer.from('ABCD');
  const padding = Buffer.from([0, 0, 3]);
  const pkt = Buffer.concat([h, csrcs, ext, payload, padding]);
  const r = parseRtp(pkt);
  assert.ok(r);
  assert.equal(r.marker, true);
  assert.equal(r.pt, 96);
  assert.equal(r.seq, 1234);
  assert.equal(r.timestamp, 0xdeadbeef);
  assert.equal(r.ssrc, 0x12345678);
  assert.equal(r.payload.toString(), 'ABCD');
});

test('version must be 2', () => {
  const b = Buffer.alloc(12);
  b[0] = 0x40;
  assert.equal(parseRtp(b), null);
});

test('truncated header and bad padding are rejected', () => {
  assert.equal(parseRtp(Buffer.alloc(11)), null);
  const b = Buffer.alloc(20);
  b[0] = 0xa0; // padding flag, no extension
  b.writeUInt16BE(0, 2);
  b[19] = 50; // padding beyond the payload
  assert.equal(parseRtp(b), null);
});

test('first sender report in a compound packet', () => {
  const sr = senderReport(0x1111, 3_908_988_800, 528_280_977, 450_000);
  const rr = Buffer.alloc(24);
  rr[0] = 0x81;
  rr[1] = 201; // receiver report before the SR
  rr.writeUInt16BE(5, 2);
  const compound = Buffer.concat([rr, sr]);
  const r = firstSenderReport(compound);
  assert.ok(r);
  assert.equal(r.ssrc, 0x1111);
  assert.equal(r.rtpTs, 450_000);
  // 3908988800 - 2208988800 = 1700000000 s; .123 s fraction rounds down
  assert.equal(r.ntpMs, Math.floor(1_700_000_000_000 + 528_280_977 / 4294967.296));
  assert.equal(r.ntpMs, 1_700_000_000_122);
});

test('no sender report', () => {
  const rr = Buffer.alloc(24);
  rr[0] = 0x81;
  rr[1] = 201;
  rr.writeUInt16BE(5, 2);
  assert.equal(firstSenderReport(rr), null);
  assert.equal(firstSenderReport(Buffer.alloc(0)), null);
});
