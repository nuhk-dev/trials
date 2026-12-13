import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { SegmentWriter, recover, topBoxes, parseMoof } from '../app.ts';
import { EPOCH, SPS, PPS, tmpDir } from './helper.ts';

function temps(dir: string, cam: string): string[] {
  return fs.readdirSync(path.join(dir, cam)).filter((n) => n.startsWith('.'));
}
function segs(dir: string, cam: string): string[] {
  return fs.readdirSync(path.join(dir, cam)).filter((n) => n.endsWith('.mp4'));
}

function writeFrames(dir: string, ptsList: number[], cam = 'cam'): { w: SegmentWriter; file: string } {
  const camDir = path.join(dir, cam);
  fs.mkdirSync(camDir, { recursive: true });
  const w = new SegmentWriter(camDir, EPOCH, 640, 480, SPS, PPS);
  w.start(ptsList[0] ?? 0);
  ptsList.forEach((p, i) => w.append(p, i === 0, Buffer.from([0x65, i])));
  return { w, file: w.tempPath };
}

test('recovery finalizes a temp file left by a kill', () => {
  const dir = tmpDir();
  const { w } = writeFrames(dir, [0, 3600, 7200]);
  // simulate the process dying: fsync what is written, drop the fd
  fs.fsyncSync(w.fd as number);
  fs.closeSync(w.fd as number);
  w.fd = null;

  recover(dir);
  assert.deepEqual(segs(dir, 'cam'), [`${EPOCH}-120.mp4`]);
  assert.deepEqual(temps(dir, 'cam'), []);
  const buf = fs.readFileSync(path.join(dir, 'cam', `${EPOCH}-120.mp4`));
  const boxes = topBoxes(buf).map((b) => b.type);
  assert.deepEqual(boxes, ['ftyp', 'moov', 'moof', 'mdat', 'moof', 'mdat', 'moof', 'mdat']);
});

test('recovery truncates a torn trailing fragment', () => {
  const dir = tmpDir();
  const { w, file } = writeFrames(dir, [0, 3600]);
  // simulate a torn write: half of the next fragment's bytes on disk
  fs.appendFileSync(file, Buffer.from([0x00, 0x00, 0x02, 0x40, 0x6d, 0x64, 0x61, 0x74, 1, 2, 3]));
  fs.closeSync(w.fd as number);
  w.fd = null;

  recover(dir);
  const names = segs(dir, 'cam');
  assert.equal(names.length, 1);
  const buf = fs.readFileSync(path.join(dir, 'cam', names[0]));
  const boxes = topBoxes(buf).map((b) => b.type);
  assert.deepEqual(boxes, ['ftyp', 'moov', 'moof', 'mdat', 'moof', 'mdat']);
  // the kept tail's last sample duration = duration of the frame before it
  const moofs = topBoxes(buf).filter((b) => b.type === 'moof');
  const infos = moofs.map((b) => parseMoof(buf.subarray(b.start + 8, b.start + b.size))!);
  assert.equal(infos[1].samples[0].dur, 3600);
  // 2 frames, end = 3600 + 3600 = 7200 ticks = 80 ms
  assert.equal(names[0], `${EPOCH}-80.mp4`);
});

test('recovery drops a temp with no complete fragment', () => {
  const dir = tmpDir();
  const { w } = writeFrames(dir, []); // start() writes ftyp+moov, no frames
  fs.closeSync(w.fd as number);
  w.fd = null;
  recover(dir);
  assert.deepEqual(fs.readdirSync(path.join(dir, 'cam')), []);
});

test('recovery drops an empty or unrecognizable temp file', () => {
  const dir = tmpDir();
  const camDir = path.join(dir, 'cam');
  fs.mkdirSync(camDir, { recursive: true });
  fs.writeFileSync(path.join(camDir, '.tmp-1700000000000-1234.mp4'), Buffer.alloc(0));
  fs.writeFileSync(path.join(camDir, '.leftover'), Buffer.from('junk'));
  recover(dir);
  assert.deepEqual(fs.readdirSync(camDir), []);
});

test('recovery keeps frames that were fsynced before the power cut', () => {
  const dir = tmpDir();
  const { w } = writeFrames(dir, [0, 3600, 7200, 10800]);
  // the last fsync covered all 4 frames; the process dies without publishing
  fs.fsyncSync(w.fd as number);
  w.fd = null;
  recover(dir);
  const names = segs(dir, 'cam');
  assert.deepEqual(names, [`${EPOCH}-160.mp4`]); // end = 10800 + 3600 = 14400 ticks
});
