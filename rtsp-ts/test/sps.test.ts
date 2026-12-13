import test from 'node:test';
import assert from 'node:assert/strict';
import { spsFrameSize } from '../src/sps.ts';
import { encodeSps, expectedDims } from './helpers/bitwriter.ts';

test('baseline SPS with cropping', () => {
  const o = {
    profileIdc: 66,
    levelIdc: 30,
    spsId: 0,
    log2MaxFrameNumMinus4: 0,
    ppsId: 0,
    frameMbsOnly: true,
    picWidthInMbs: 7, // 128
    picHeightInMapUnits: 1, // 32
    crop: [1, 1, 1, 1] as [number, number, number, number],
  };
  const nal = encodeSps(o);
  assert.deepEqual(spsFrameSize(nal), expectedDims(o)); // 124 x 28
  assert.deepEqual(spsFrameSize(nal), { width: 124, height: 28 });
});

test('high profile with scaling lists and cropping', () => {
  const o = {
    profileIdc: 100,
    levelIdc: 31,
    spsId: 1,
    chromaFormatIdc: 1,
    scalingMatrixPresent: true,
    log2MaxFrameNumMinus4: 1,
    ppsId: 0,
    frameMbsOnly: true,
    picWidthInMbs: 19, // 320
    picHeightInMapUnits: 14, // 240
    crop: [0, 0, 0, 8] as [number, number, number, number],
  };
  const nal = encodeSps(o);
  assert.deepEqual(spsFrameSize(nal), expectedDims(o)); // 320 x 224
  assert.deepEqual(spsFrameSize(nal), { width: 320, height: 224 });
});

test('interlaced height and no crop', () => {
  const o = {
    profileIdc: 66,
    levelIdc: 40,
    spsId: 0,
    log2MaxFrameNumMinus4: 2,
    ppsId: 0,
    frameMbsOnly: false,
    picWidthInMbs: 21, // 352
    picHeightInMapUnits: 17, // 2 * 18 * 16 = 288
  };
  const nal = encodeSps(o);
  assert.deepEqual(spsFrameSize(nal), { width: 352, height: 288 });
});

test('garbage is not a frame size', () => {
  assert.equal(spsFrameSize(Buffer.from([0x67, 0x00])), null);
});
