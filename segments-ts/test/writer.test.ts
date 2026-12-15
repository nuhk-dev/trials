import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { SegmentWriter, topBoxes, parseMoof } from '../app.ts';
import { EPOCH, SPS, PPS, tmpDir } from './helper.ts';

const KEY_FLAGS = 0x02000000;
const NONKEY_FLAGS = 0x01010000;

function au(...vals: number[]): Buffer { return Buffer.from(vals); }

test('exact top-level box list and per-frame fragments', () => {
  const dir = tmpDir();
  const w = new SegmentWriter(dir, EPOCH, 640, 480, SPS, PPS);
  w.start(0);
  w.append(0, true, au(1, 2, 3));
  w.append(3600, false, au(4, 5));
  w.append(7200, false, au(6, 7, 8, 9));
  w.finalize();

  const files = fs.readdirSync(dir).filter((n) => n.endsWith('.mp4'));
  assert.equal(files.length, 1);
  // first PTS 0 -> start = epoch; end = 7200 + 3600 = 10800 -> 120 ms
  assert.equal(files[0], `${EPOCH}-120.mp4`);

  const buf = fs.readFileSync(path.join(dir, files[0]));
  const boxes = topBoxes(buf).map((b) => b.type);
  assert.deepEqual(boxes, ['ftyp', 'moov', 'moof', 'mdat', 'moof', 'mdat', 'moof', 'mdat']);
});

test('moov layout: track 1, 90000 timescale, vide handler, avcC, trex', () => {
  const dir = tmpDir();
  const w = new SegmentWriter(dir, EPOCH, 1280, 720, SPS, PPS);
  w.start(180000);
  w.append(180000, true, au(1));
  w.finalize();
  const file = fs.readdirSync(dir).find((n) => n.endsWith('.mp4')) as string;
  const buf = fs.readFileSync(path.join(dir, file));

  const boxes = topBoxes(buf);
  const moov = boxes.find((b) => b.type === 'moov') as { start: number; size: number };
  const inner = topBoxes(buf.subarray(moov.start + 8, moov.start + moov.size));
  assert.deepEqual(inner.map((b) => b.type), ['mvhd', 'trak', 'mvex']);

  const moovBuf = buf.subarray(moov.start + 8, moov.start + moov.size);
  const trak = inner.find((b) => b.type === 'trak') as { start: number; size: number };
  const trakBuf = moovBuf.subarray(trak.start + 8, trak.start + trak.size);
  const tkhd = topBoxes(trakBuf).find((b) => b.type === 'tkhd') as { start: number };
  const trackId = trakBuf.readUInt32BE(tkhd.start + 8 + 4 + 4 + 4); // ver/flags, ctime, mtime
  assert.equal(trackId, 1);

  // mdhd timescale
  const mdia = topBoxes(trakBuf).find((b) => b.type === 'mdia') as { start: number; size: number };
  const mdiaBuf = trakBuf.subarray(mdia.start + 8, mdia.start + mdia.size);
  const mdhd = topBoxes(mdiaBuf).find((b) => b.type === 'mdhd') as { start: number };
  const ts = mdiaBuf.readUInt32BE(mdhd.start + 8 + 4 + 4 + 4);
  assert.equal(ts, 90000);

  // hdlr handler type 'vide'
  const hdlr = topBoxes(mdiaBuf).find((b) => b.type === 'hdlr') as { start: number };
  assert.equal(mdiaBuf.toString('latin1', hdlr.start + 8 + 8, hdlr.start + 8 + 12), 'vide');

  // trex default track id
  const mvex = inner.find((b) => b.type === 'mvex') as { start: number; size: number };
  const mvexBuf = moovBuf.subarray(mvex.start + 8, mvex.start + mvex.size);
  const trex = topBoxes(mvexBuf).find((b) => b.type === 'trex') as { start: number };
  assert.equal(mvexBuf.readUInt32BE(trex.start + 8 + 4), 1);
});

test('avcC carries exactly the SPS and PPS; avc1 has the hello size', () => {
  const dir = tmpDir();
  const w = new SegmentWriter(dir, EPOCH, 320, 240, SPS, PPS);
  w.start(0);
  w.append(0, true, au(9));
  w.finalize();
  const file = fs.readdirSync(dir).find((n) => n.endsWith('.mp4')) as string;
  const buf = fs.readFileSync(path.join(dir, file));

  const idx = buf.indexOf('avcC');
  assert.ok(idx > 0);
  const avcCSize = buf.readUInt32BE(idx - 4);
  const payload = buf.subarray(idx + 4, idx - 4 + avcCSize);
  assert.equal(payload[0], 1);
  assert.equal(payload[1], SPS[1]);
  assert.equal(payload[2], SPS[2]);
  assert.equal(payload[3], SPS[3]);
  assert.equal(payload[4] & 0xfc, 0xfc); // reserved bits of lengthSizeMinusOne byte
  assert.equal(payload[4] & 0x03, 3); // 4-byte NAL lengths
  assert.equal(payload[5] & 0x1f, 1); // one SPS
  const spsLen = payload.readUInt16BE(6);
  assert.equal(spsLen, SPS.length);
  assert.deepEqual(payload.subarray(8, 8 + spsLen), SPS);
  assert.equal(payload[8 + spsLen] & 0x1f, 1); // one PPS
  const ppsLen = payload.readUInt16BE(9 + spsLen);
  assert.equal(ppsLen, PPS.length);
  assert.deepEqual(payload.subarray(11 + spsLen, 11 + spsLen + ppsLen), PPS);

  // avc1 width/height: locate the avc1 entry inside stsd (indexOf('avc1') would
  // also match the ftyp compatible brand)
  const boxes = topBoxes(buf);
  const moov = boxes.find((b) => b.type === 'moov')!;
  const moovBuf = buf.subarray(moov.start + 8, moov.start + moov.size);
  const trak = topBoxes(moovBuf).find((b) => b.type === 'trak')!;
  const trakBuf = moovBuf.subarray(trak.start + 8, trak.start + trak.size);
  const mdia = topBoxes(trakBuf).find((b) => b.type === 'mdia')!;
  const mdiaBuf = trakBuf.subarray(mdia.start + 8, mdia.start + mdia.size);
  const minf = topBoxes(mdiaBuf).find((b) => b.type === 'minf')!;
  const minfBuf = mdiaBuf.subarray(minf.start + 8, minf.start + minf.size);
  const stbl = topBoxes(minfBuf).find((b) => b.type === 'stbl')!;
  const stblBuf = minfBuf.subarray(stbl.start + 8, stbl.start + stbl.size);
  const stsd = topBoxes(stblBuf).find((b) => b.type === 'stsd')!;
  const stsdBuf = stblBuf.subarray(stsd.start + 8 + 8, stsd.start + stsd.size); // skip ver/flags+count
  const avc1 = topBoxes(stsdBuf).find((b) => b.type === 'avc1')!;
  // entry payload: 6 reserved + 2 drefi + 2 + 2 + 12 pre/reserved, then width/height
  const w16 = stsdBuf.readUInt16BE(avc1.start + 8 + 24);
  const h16 = stsdBuf.readUInt16BE(avc1.start + 8 + 26);
  assert.equal(w16, 320);
  assert.equal(h16, 240);
});

test('tfdt rises from 0, mfhd from 1, keyframes sync only, mdat exact', () => {
  const dir = tmpDir();
  const w = new SegmentWriter(dir, EPOCH, 640, 480, SPS, PPS);
  w.start(90000);
  const s1 = au(1, 2);
  const s2 = au(3, 4, 5);
  const s3 = au(6);
  w.append(90000, true, s1);
  w.append(94000, false, s2);
  w.append(100000, true, s3);
  w.finalize();
  const file = fs.readdirSync(dir).find((n) => n.endsWith('.mp4')) as string;
  const buf = fs.readFileSync(path.join(dir, file));

  const boxes = topBoxes(buf);
  const moofs = boxes.filter((b) => b.type === 'moof');
  const mdats = boxes.filter((b) => b.type === 'mdat');
  assert.equal(moofs.length, 3);
  assert.equal(mdats.length, 3);

  const infos = moofs.map((b) => parseMoof(buf.subarray(b.start + 8, b.start + b.size))!);
  assert.deepEqual(infos.map((i) => i.seq), [1, 2, 3]);
  assert.deepEqual(infos.map((i) => i.tfdt), [0, 4000, 10000]);
  assert.equal(infos[0].samples[0].flags, KEY_FLAGS);
  assert.equal(infos[1].samples[0].flags, NONKEY_FLAGS);
  assert.equal(infos[2].samples[0].flags, KEY_FLAGS);
  assert.equal(infos[0].samples[0].dur, 4000); // next PTS - own
  assert.equal(infos[1].samples[0].dur, 6000);
  assert.equal(infos[2].samples[0].dur, 6000); // no next frame: duration of the frame before
  assert.deepEqual(buf.subarray(mdats[0].start + 8, mdats[0].start + mdats[0].size), s1);
  assert.deepEqual(buf.subarray(mdats[2].start + 8, mdats[2].start + mdats[2].size), s3);
});

test('finalize(nextPts) patches the last sample duration to the pts difference', () => {
  const dir = tmpDir();
  const w = new SegmentWriter(dir, EPOCH, 640, 480, SPS, PPS);
  w.start(0);
  w.append(0, true, au(1));
  w.append(4500, false, au(2));
  w.finalize(5300); // a keyframe 2 s in ends the segment: dur of sample 1 = 800
  const file = fs.readdirSync(dir).find((n) => n.endsWith('.mp4')) as string;
  assert.equal(file, `${EPOCH}-58.mp4`); // end = 4500 + 800 = 5300 -> 58 ms
  const buf = fs.readFileSync(path.join(dir, file));
  const moofs = topBoxes(buf).filter((b) => b.type === 'moof');
  const infos = moofs.map((b) => parseMoof(buf.subarray(b.start + 8, b.start + b.size))!);
  assert.equal(infos[0].samples[0].dur, 4500);
  assert.equal(infos[1].samples[0].dur, 800);
});

test('single frame segment: duration 3600, length 40 ms', () => {
  const dir = tmpDir();
  const w = new SegmentWriter(dir, EPOCH, 640, 480, SPS, PPS);
  w.start(0);
  w.append(0, true, au(1, 2, 3, 4, 5, 6, 7));
  w.finalize();
  const file = fs.readdirSync(dir).find((n) => n.endsWith('.mp4')) as string;
  assert.equal(file, `${EPOCH}-40.mp4`);
});
