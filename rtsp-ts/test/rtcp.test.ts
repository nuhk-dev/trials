import test from 'node:test';
import assert from 'node:assert/strict';
import { parseRtcpCompound, ntpToUnixMs, buildSenderReport } from '../src/rtcp.ts';

test('parses a compound packet and finds the SR', () => {
  const sr = buildSenderReport(0x1234, 0xe0000000, 0x80000000, 90000);
  const rr = Buffer.from([0x81, 201, 0x00, 0x04, 0, 0, 0x12, 0x34, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
  const srs = parseRtcpCompound(Buffer.concat([sr, rr]));
  assert.equal(srs?.length, 1);
  assert.equal(srs?.[0]?.rtpTimestamp, 90000);
  assert.equal(srs?.[0]?.ssrc, 0x1234);
  assert.equal(srs?.[0]?.ntpSeconds, 0xe0000000);
});

test('rejects truncated or non-v2 packets', () => {
  assert.equal(parseRtcpCompound(Buffer.from([0x81, 200, 0x00, 0x05, 1, 2])), null);
  const sr = buildSenderReport(1, 2, 3, 4);
  sr[0] = 0x00;
  assert.equal(parseRtcpCompound(sr), null);
});

test('NTP to Unix ms', () => {
  const unix = Date.UTC(2026, 11, 13) / 1000;
  assert.equal(ntpToUnixMs(unix + 2208988800, 0), unix * 1000);
  assert.equal(ntpToUnixMs(unix + 2208988800, 0x80000000), unix * 1000 + 500);
  assert.equal(ntpToUnixMs(unix + 2208988800, 1), unix * 1000); // floor
});
