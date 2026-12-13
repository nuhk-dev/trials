import test from 'node:test';
import assert from 'node:assert/strict';
import { Depacketizer, type OutFrame } from '../src/depacketizer.ts';
import { buildSenderReport } from '../src/rtcp.ts';
import { mkRtp, stapA, fuaStart, fuaEnd } from './helpers/rtp.ts';

const SR = buildSenderReport(0x1234, 2208988800 + 1000, 0, 90000);

function mk(pt = 96) {
  const frames: OutFrame[] = [];
  const configs: { sps: Buffer | null; pps: Buffer | null }[] = [];
  const epochs: number[] = [];
  let unreadable: string | null = null;
  const d = new Depacketizer(pt, {
    onFrame: (f) => frames.push(f),
    onConfig: (sps, pps) => configs.push({ sps, pps }),
    onEpoch: (e) => epochs.push(e),
    onUnreadable: (why) => {
      unreadable = why;
    },
  });
  d.onRtcp(SR);
  return { d, frames, configs, epochs, get unreadable() { return unreadable; } };
}

const SPS = Buffer.from([0x67, 0xaa, 0xbb]);
const PPS = Buffer.from([0x68, 0xcc]);
const IDR = Buffer.from([0x65, 0x01]);
const P1 = Buffer.from([0x41, 0x02]);
const P2 = Buffer.from([0x41, 0x03]);

test('keyframe from STAP-A, then P frame; SPS/PPS extracted', () => {
  const c = mk();
  c.d.onRtp(mkRtp(0, 90000, true, stapA([SPS, PPS, IDR])));
  c.d.onRtp(mkRtp(1, 93600, true, P1));
  assert.equal(c.frames.length, 2);
  assert.deepEqual(c.frames[0]?.nals, [IDR]);
  assert.equal(c.frames[0]?.key, true);
  assert.equal(c.frames[0]?.pts, 0);
  assert.deepEqual(c.frames[1]?.nals, [P1]);
  assert.equal(c.frames[1]?.key, false);
  assert.equal(c.frames[1]?.pts, 3600);
  assert.deepEqual(c.d.getConfig(), { sps: SPS, pps: PPS });
});

test('FU-A reassembly', () => {
  const c = mk();
  c.d.onRtp(mkRtp(0, 90000, false, fuaStart(5, Buffer.from([1, 2]))));
  c.d.onRtp(mkRtp(1, 90000, true, fuaEnd(5, Buffer.from([3]))));
  assert.equal(c.frames.length, 1);
  assert.deepEqual(c.frames[0]?.nals, [Buffer.from([0x65, 1, 2, 3])]);
  assert.equal(c.frames[0]?.key, true);
});

test('frame completes at timestamp change without marker', () => {
  const c = mk();
  c.d.onRtp(mkRtp(0, 90000, true, IDR));
  c.d.onRtp(mkRtp(1, 93600, false, P1));
  c.d.onRtp(mkRtp(2, 97200, true, P2));
  assert.equal(c.frames.length, 3);
  assert.deepEqual(c.frames[1]?.nals, [P1]);
});

test('a gap loses the in-progress frame, the next frame, and all until a fresh keyframe', () => {
  const c = mk();
  c.d.onRtp(mkRtp(0, 90000, true, IDR)); // passes
  c.d.onRtp(mkRtp(1, 93600, true, P1)); // passes
  c.d.onRtp(mkRtp(3, 97200, true, IDR)); // gap: this frame is lost
  c.d.onRtp(mkRtp(4, 100800, true, P2)); // taken down with the loss
  c.d.onRtp(mkRtp(5, 104400, true, IDR)); // keyframe not lost: passes, chain ends
  c.d.onRtp(mkRtp(6, 108000, true, P1)); // passes
  assert.equal(c.frames.length, 4);
  assert.deepEqual(c.frames.map((f) => f.pts), [0, 3600, 14400, 18000]);
});

test('a gap with an incomplete in-progress frame also drops it', () => {
  const c = mk();
  c.d.onRtp(mkRtp(0, 90000, false, P1)); // not complete
  c.d.onRtp(mkRtp(2, 93600, true, IDR)); // gap: in-progress lost, and this frame lost
  c.d.onRtp(mkRtp(3, 97200, true, IDR)); // keyframe: passes
  assert.equal(c.frames.length, 1);
  assert.equal(c.frames[0]?.pts, 7200);
});

test('in-progress frame is lost, not completed, by a gap', () => {
  const c = mk();
  c.d.onRtp(mkRtp(0, 90000, false, P1)); // one NAL, incomplete
  c.d.onRtp(mkRtp(2, 90000, true, P2)); // gap, same timestamp
  assert.equal(c.frames.length, 0);
});

test('config-only unit is not a frame', () => {
  const c = mk();
  c.d.onRtp(mkRtp(0, 90000, true, stapA([SPS, PPS])));
  assert.equal(c.frames.length, 0);
  assert.deepEqual(c.d.getConfig(), { sps: SPS, pps: PPS });
});

test('other aggregation type loses its frame', () => {
  const c = mk();
  c.d.onRtp(mkRtp(0, 90000, false, Buffer.from([0x79, 1]))); // type 25
  c.d.onRtp(mkRtp(1, 90000, true, IDR));
  c.d.onRtp(mkRtp(2, 93600, true, P1));
  c.d.onRtp(mkRtp(3, 97200, true, IDR));
  assert.equal(c.frames.length, 1);
  assert.equal(c.frames[0]?.pts, 7200);
  assert.equal(c.frames[0]?.key, true);
});

test('ignores other payload type and other SSRC', () => {
  const c = mk();
  c.d.onRtp(mkRtp(0, 90000, true, IDR, 97));
  c.d.onRtp(mkRtp(1, 93600, true, IDR, 96, 0x9999));
  c.d.onRtp(mkRtp(2, 97200, true, IDR));
  assert.equal(c.frames.length, 1);
  assert.equal(c.frames[0]?.pts, 7200);
});

test('frames wait for the sender report; negative PTS is dropped', () => {
  const frames: OutFrame[] = [];
  const epochs: number[] = [];
  const d = new Depacketizer(96, {
    onFrame: (f) => frames.push(f),
    onConfig: () => {},
    onEpoch: (e) => epochs.push(e),
    onUnreadable: () => {},
  });
  d.onRtp(mkRtp(0, 86400, true, IDR)); // before SR, will be negative PTS
  d.onRtp(mkRtp(1, 90000, true, P1));
  assert.equal(frames.length, 0);
  assert.equal(epochs.length, 0);
  d.onRtcp(SR); // srTs = 90000
  assert.equal(frames.length, 1);
  assert.equal(frames[0]?.pts, 0);
  assert.equal(epochs.length, 1);
});

test('timestamp wrap around the SR', () => {
  const c = mk(); // srTs = 90000
  c.d.onRtp(mkRtp(0, 0xfffffff0, true, IDR)); // just before wrap
  c.d.onRtp(mkRtp(1, 0x00000010, true, P1)); // after wrap
  assert.equal(c.frames.length, 2);
  assert.equal(c.frames[0]?.pts, 0xfffffff0 - 90000);
  assert.equal(c.frames[1]?.pts, 0x100000010 - 90000);
});

test('sequence wrap is continuous', () => {
  const c = mk();
  c.d.onRtp(mkRtp(65535, 90000, true, IDR));
  c.d.onRtp(mkRtp(0, 93600, true, P1));
  assert.equal(c.frames.length, 2);
});

test('unreadable RTP (not v2)', () => {
  const c = mk();
  const bad = mkRtp(0, 90000, true, IDR);
  bad[0] = 0x40; // version 1
  c.d.onRtp(bad);
  assert.notEqual(c.unreadable, null);
});
