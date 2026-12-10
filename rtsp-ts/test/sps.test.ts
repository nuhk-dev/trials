import test from 'node:test';
import assert from 'node:assert/strict';
import { parseSps } from '../src/sps.ts';
import { makeSps } from './helpers.ts';

test('baseline, whole macroblocks', () => {
  const sps = makeSps({ profile: 66, widthInMbs: 20, heightInMapUnits: 15 });
  assert.deepEqual(parseSps(sps), { width: 320, height: 240 });
});

test('baseline with bottom cropping', () => {
  const sps = makeSps({
    profile: 66,
    widthInMbs: 20,
    heightInMapUnits: 15,
    crop: { bottom: 1 },
  });
  assert.deepEqual(parseSps(sps), { width: 320, height: 238 });
});

test('high profile with scaling lists and cropping', () => {
  const sps = makeSps({
    profile: 100,
    high: true,
    scalingLists: true,
    widthInMbs: 40,
    heightInMapUnits: 23, // 368
    crop: { bottom: 4 }, // 368 - 8 = 360
  });
  assert.deepEqual(parseSps(sps), { width: 640, height: 360 });
});

test('high profile without scaling lists', () => {
  const sps = makeSps({ profile: 100, high: true, widthInMbs: 11, heightInMapUnits: 9 });
  assert.deepEqual(parseSps(sps), { width: 176, height: 144 });
});

test('interlaced height doubling', () => {
  const sps = makeSps({ profile: 66, widthInMbs: 22, heightInMapUnits: 15, mbsOnly: false });
  assert.deepEqual(parseSps(sps), { width: 352, height: 480 });
});

test('garbage returns null', () => {
  assert.equal(parseSps(Buffer.from([0x67, 0x00])), null);
  // all-zero RBSP never terminates the leading zeros of an exp-Golomb code
  assert.equal(parseSps(Buffer.alloc(40, 0x00)), null);
});
