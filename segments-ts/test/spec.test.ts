// Tests mirroring the spec-critical edge cases: segment rules at PTS edges,
// 60 s cap, 64-bit times, exact 4 MiB bodies, malformed-input boundaries, and
// a hello body formatted exactly like Python json.dumps writes it.
import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import type { ChildProcess } from 'node:child_process';
import {
  startApp, waitListen, connect, closed, sendH, sendC, sendF, sendRaw, sleep,
  tmpDir, freePort, waitFiles, readSegment, expectStructure, configBody, SPS, PPS,
} from './lib.ts';

const EPOCH = 1764000000000;
let dir: string;
let port: number;
let app: ChildProcess;

before(async () => {
  dir = tmpDir();
  port = await freePort();
  app = startApp(port, dir);
  await waitListen(port);
});

after(() => {
  try { app.kill('SIGKILL'); } catch { /* gone */ }
});

async function finish(s: import('node:net').Socket, cam: string, waitMs = 1300): Promise<string[]> {
  s.end();
  await closed(s);
  await sleep(waitMs);
  return (await waitFiles(path.join(dir, cam))).sort();
}

test('a single frame becomes one 40 ms segment', async () => {
  const s = await connect(port);
  sendH(s, 'sp-1', EPOCH);
  sendC(s);
  sendF(s, true, 90);
  const names = await finish(s, 'sp-1');
  assert.deepEqual(names, [`${EPOCH + 1}-40.mp4`]);
  const seg = readSegment(path.join(dir, 'sp-1', names[0]!));
  expectStructure(seg, 64, 64, SPS, PPS);
  assert.equal(seg.sampleCount, 1);
  assert.equal(seg.durations[0], 3600, 'lone frame duration defaults to 3600');
  assert.equal(seg.tfdts[0], 0);
  assert.equal(seg.keyFlags[0], true);
});

test('a keyframe whose PTS equals the previous ends the segment and starts a new one', async () => {
  const s = await connect(port);
  sendH(s, 'sp-2', EPOCH);
  sendC(s);
  for (let i = 0; i < 10; i++) sendF(s, i === 0, i * 3600);
  sendF(s, true, 9 * 3600); // same PTS as the previous frame
  for (let i = 10; i < 15; i++) sendF(s, false, i * 3600);
  const names = await finish(s, 'sp-2');
  assert.equal(names.length, 2, `two segments, got ${names}`);
  const a = readSegment(path.join(dir, 'sp-2', names[0]!));
  const b = readSegment(path.join(dir, 'sp-2', names[1]!));
  assert.equal(a.sampleCount + b.sampleCount, 16, 'all frames recorded exactly once');
  assert.equal(b.sampleCount, 6);
  assert.equal(b.keyFlags[0], true, 'second segment starts with a sync sample');
  for (const n of names) {
    const seg = readSegment(path.join(dir, 'sp-2', n));
    assert.ok(seg.seqs.every((q, i) => q === i + 1), 'mfhd rises from 1');
  }
});

test('PTS going backwards: the keyframe starts the new segment, nothing is lost', async () => {
  const s = await connect(port);
  sendH(s, 'sp-3', EPOCH);
  sendC(s);
  for (let i = 0; i < 30; i++) sendF(s, i === 0, 900000 + i * 3600);
  for (let i = 0; i < 30; i++) sendF(s, i === 0, i * 3600);
  const names = await finish(s, 'sp-3');
  assert.deepEqual(names, [`${EPOCH}-1200.mp4`, `${EPOCH + 10000}-1200.mp4`]);
  let total = 0;
  for (const n of names) {
    const seg = readSegment(path.join(dir, 'sp-3', n));
    total += seg.sampleCount;
    assert.equal(seg.durations[seg.sampleCount - 1], 3600);
  }
  assert.equal(total, 60, 'all 60 frames kept');
});

test('exactly 5 s continues, over 5 s ends the segment', async () => {
  const s = await connect(port);
  sendH(s, 'sp-4', EPOCH);
  sendC(s);
  for (let i = 0; i < 10; i++) sendF(s, i === 0, i * 3600);
  const fA = 32400n + 450000n; // exactly 5 s after frame 9: continues
  sendF(s, false, Number(fA));
  const fB = fA + 450001n; // over 5 s: ends the segment, frame dropped
  sendF(s, false, Number(fB));
  const fC = fB + 3600n; // keyframe one frame later
  sendF(s, true, Number(fC));
  const names = await finish(s, 'sp-4');
  assert.equal(names.length, 2, `got ${names}`);
  assert.equal(names[0], `${EPOCH}-${Number((9n * 3600n + 900000n) / 90n)}.mp4`);
  assert.equal(names[1], `${EPOCH + Number(fC / 90n)}-40.mp4`);
  const a = readSegment(path.join(dir, 'sp-4', names[0]!));
  assert.equal(a.sampleCount, 11);
  assert.equal(a.durations[9], 450000, 'gap of exactly 5 s is the duration');
  assert.equal(a.durations[10], 450000, 'frame over 5 s away: previous duration');
});

test('a segment ends at 60 s even without a keyframe', async () => {
  const s = await connect(port);
  sendH(s, 'sp-5', EPOCH);
  sendC(s);
  for (let i = 0; i < 1625; i++) sendF(s, i === 0, i * 3600);
  for (let i = 1650; i <= 1660; i++) sendF(s, i === 1650, i * 3600);
  const names = await finish(s, 'sp-5');
  assert.deepEqual(names, [`${EPOCH}-60000.mp4`, `${EPOCH + 66000}-440.mp4`]);
  const a = readSegment(path.join(dir, 'sp-5', names[0]!));
  assert.equal(a.sampleCount, 1500);
  assert.equal(a.durations[1499], 3600, 'cut at 60 s uses the next frame gap');
  const b = readSegment(path.join(dir, 'sp-5', names[1]!));
  assert.equal(b.sampleCount, 11);
});

test('times beyond 32 bits', async () => {
  const epoch = 8999999999999;
  const s = await connect(port);
  const hello = Buffer.from(JSON.stringify({ camera: 'sp-6', epoch, width: 64, height: 64 }), 'utf8');
  sendRaw(s, 'H', hello);
  sendC(s);
  const first = (1n << 41n) + 13n;
  for (let i = 0; i < 60; i++) sendF(s, i === 0, Number(first + BigInt(i) * 3600n));
  const names = await finish(s, 'sp-6');
  assert.equal(names.length, 1, `one segment, got ${names}`);
  assert.equal(names[0], `${BigInt(epoch) + first / 90n}-2400.mp4`);
  const seg = readSegment(path.join(dir, 'sp-6', names[0]!));
  expectStructure(seg, 64, 64, SPS, PPS);
  assert.equal(seg.sampleCount, 60);
  assert.equal(seg.tfdts[59], 59 * 3600);
});

test('an exact 4 MiB frame body with extreme sizes is accepted', async () => {
  const s = await connect(port);
  sendRaw(s, 'H', Buffer.from(JSON.stringify({ camera: 'sp-7', epoch: EPOCH, width: 16, height: 8192 })));
  sendC(s);
  const nalLen = 4 * 1024 * 1024 - 13; // body = 9 + 4 + nal = exactly 4 MiB
  const nal = Buffer.alloc(nalLen, 0x77);
  const body = Buffer.alloc(9 + 4 + nalLen);
  body.writeUInt8(1, 0);
  body.writeBigUInt64BE(0n, 1);
  body.writeUInt32BE(nalLen, 9);
  nal.copy(body, 13);
  assert.equal(body.length, 4 * 1024 * 1024);
  const h = Buffer.alloc(5);
  h.writeUInt8(0x46, 0);
  h.writeUInt32BE(body.length, 1);
  s.write(Buffer.concat([h, body]));
  for (let i = 1; i <= 5; i++) sendF(s, false, i * 3600);
  const names = await finish(s, 'sp-7');
  assert.equal(names.length, 1, `got ${names}`);
  const seg = readSegment(path.join(dir, 'sp-7', names[0]!));
  expectStructure(seg, 16, 8192, SPS, PPS);
  assert.equal(seg.sampleCount, 6);
  assert.equal(seg.sampleBytes[0]!.subarray(4).equals(nal), true, '4 MiB sample byte-for-byte');
});

test('malformed input closes the connection but keeps the earlier frames', async () => {
  const s = await connect(port);
  // A standard client may coalesce everything into one write; the frames sent
  // before the bad bytes must still be recorded.
  const parts: Buffer[] = [];
  const msg = (t: string, b: Buffer): void => {
    const hh = Buffer.alloc(5);
    hh.writeUInt8(t.charCodeAt(0), 0);
    hh.writeUInt32BE(b.length, 1);
    parts.push(hh, b);
  };
  msg('H', Buffer.from(JSON.stringify({ camera: 'sp-8', epoch: EPOCH, width: 64, height: 64 }), 'utf8'));
  msg('C', configBody(SPS, PPS));
  for (let i = 0; i < 5; i++) {
    const f = Buffer.alloc(17);
    f.writeUInt8(i === 0 ? 1 : 0, 0);
    f.writeBigUInt64BE(BigInt(i * 3600), 1);
    f.writeUInt32BE(4, 9);
    f.set([0x41, 0x9a, 0xf5, 0x77], 13);
    msg('F', f);
  }
  // F with declared body length 4 MiB + 1, in the same chunk
  const h = Buffer.alloc(5);
  h.writeUInt8(0x46, 0);
  h.writeUInt32BE(4 * 1024 * 1024 + 1, 1);
  parts.push(h);
  s.write(Buffer.concat(parts));
  await closed(s, 2000);
  const cam = path.join(dir, 'sp-8');
  const names = await waitFiles(cam, 2000);
  assert.equal(names.length, 1, `frames before the bad bytes are kept: ${names}`);
  const seg = readSegment(path.join(cam, names[0]!));
  assert.equal(seg.sampleCount, 5);
});

test('hello body as Python json.dumps would write it', async () => {
  const s = await connect(port);
  // json.dumps({"camera": "sp-9", "epoch": 1764000000000, "width": 64, "height": 64})
  const body = Buffer.from('{"camera": "sp-9", "epoch": 1764000000000, "width": 64, "height": 64}', 'utf8');
  const hh = Buffer.alloc(5);
  hh.writeUInt8(0x48, 0);
  hh.writeUInt32BE(body.length, 1);
  s.write(Buffer.concat([hh, body]));
  sendC(s);
  for (let i = 0; i < 3; i++) sendF(s, i === 0, i * 3600);
  const names = await finish(s, 'sp-9');
  assert.deepEqual(names, [`${EPOCH}-120.mp4`]);
  readSegment(path.join(dir, 'sp-9', names[0]!)); // must pass the full structure read
});

test('identical config does not split, a new config ends the segment', async () => {
  const s = await connect(port);
  sendH(s, 'sp-10', EPOCH);
  sendC(s);
  for (let i = 0; i < 20; i++) sendF(s, i === 0, i * 3600);
  sendRaw(s, 'C', configBody(SPS, PPS)); // identical bytes again
  for (let i = 20; i < 40; i++) sendF(s, false, i * 3600);
  const sps2 = Buffer.from([0x67, 0x64, 0x00, 0x33, 0x0a, 0x0b]);
  sendRaw(s, 'C', configBody(sps2, PPS)); // change
  for (let i = 40; i < 50; i++) sendF(s, false, i * 3600); // dropped: no keyframe
  for (let i = 50; i < 60; i++) sendF(s, i === 50, i * 3600);
  const names = await finish(s, 'sp-10');
  assert.deepEqual(names, [`${EPOCH}-1600.mp4`, `${EPOCH + 2000}-400.mp4`]);
  const b = readSegment(path.join(dir, 'sp-10', names[1]!));
  expectStructure(b, 64, 64, sps2, PPS);
  const a = readSegment(path.join(dir, 'sp-10', names[0]!));
  assert.equal(a.sampleCount, 40);
});

test('cut at the first keyframe at least 2 s into a segment, exact file set', async () => {
  const s = await connect(port);
  sendH(s, 'sp-11', EPOCH);
  sendC(s);
  // 175 frames, keyframe every 25: keys at 0,25,50,...
  for (let i = 0; i < 175; i++) sendF(s, i % 25 === 0, i * 3600);
  const names = await finish(s, 'sp-11');
  assert.deepEqual(names, [
    `${EPOCH}-2000.mp4`,
    `${EPOCH + 2000}-2000.mp4`,
    `${EPOCH + 4000}-2000.mp4`,
    `${EPOCH + 6000}-1000.mp4`,
  ], `got ${names}`);
  let total = 0;
  for (const n of names) total += readSegment(path.join(dir, 'sp-11', n)).sampleCount;
  assert.equal(total, 175);
});
