import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import type { ChildProcess } from 'node:child_process';
import {
  startApp, waitListen, connect, closed, sendH, sendC, sendF, sendRaw, sleep,
  tmpDir, freePort, waitFiles, readSegment, expectStructure, SPS, PPS,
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

test('valid flow: two segments with exact structure and names', async () => {
  const s = await connect(port);
  sendH(s, 'cam-a', EPOCH);
  sendC(s);
  // S1: keyframe at 0, then p frames; keyframe at 183600 (>=2 s) closes S1 and opens S2.
  sendF(s, true, 0);
  for (let i = 1; i <= 48; i++) sendF(s, false, i * 3600);
  sendF(s, true, 183600);
  sendF(s, false, 187200);
  await sleep(300);
  s.end();
  await closed(s);
  await sleep(1200);

  const cam = path.join(dir, 'cam-a');
  const names = (await waitFiles(cam)).sort();
  assert.equal(names.length, 2, `expected 2 segments, got ${names.join(',')}`);
  const s1 = `${String(EPOCH).padStart(13, '0')}-2040.mp4`;
  const s2 = `${String(EPOCH + 2040).padStart(13, '0')}-80.mp4`;
  assert.equal(names[0], s1);
  assert.equal(names[1], s2);
  assert.deepEqual(fs.readdirSync(cam).filter((f) => f.startsWith('.')), [], 'no temps left');

  const seg = readSegment(path.join(cam, s1));
  assert.equal(seg.sampleCount, 49, 'S1 has 49 samples');
  assert.deepEqual(seqsAscending(seg.seqs), true, 'mfhd sequences rise from 1');
  assert.equal(segsStartAt1(seg.seqs), true);
  // tfdt = frame pts minus first pts (one sample per fragment)
  for (let i = 0; i < 49; i++) assert.equal(seg.tfdts[i], i * 3600 - 0, `tfdt[${i}]`);
  // durations: 48 frames with next frame = 3600; last = next keyframe pts - its pts = 7200
  for (let i = 0; i < 48; i++) assert.equal(seg.durations[i], 3600, `dur[${i}]`);
  assert.equal(seg.durations[48], 10800, 'boundary last frame duration = next pts - own');
  // only the first sample is a sync sample
  assert.equal(seg.keyFlags[0], true, 'first frame sync');
  assert.equal(seg.keyFlags.includes(true), true);
  for (let i = 1; i < 49; i++) assert.equal(seg.keyFlags[i], false, `sample ${i} non-sync`);
  // sample bytes equal the received access units (4-byte length + NAL)
  for (const b of seg.sampleBytes) assert.equal(b.length, 8, 'sample is the received AU');

  const seg2 = readSegment(path.join(cam, s2));
  assert.equal(seg2.sampleCount, 2, 'S2 has 2 samples');
  assert.equal(seg2.durations[1], 3600, 'connection-end last duration = previous');
  expectStructure(seg, 64, 64, SPS, PPS);
  // S2's first tfdt is 0 (relative to its own first PTS)
  assert.equal(seg2.tfdts[0], 0);
});

function seqsAscending(seqs: number[]): boolean {
  for (let i = 1; i < seqs.length; i++) if (seqs[i]! <= seqs[i - 1]!) return false;
  return true;
}
function segsStartAt1(seqs: number[]): boolean {
  return seqs[0] === 1;
}

test('PTS jump ends the segment; jump frame is not recorded', async () => {
  const s = await connect(port);
  sendH(s, 'cam-b', EPOCH);
  sendC(s);
  sendF(s, true, 0);
  sendF(s, false, 3600);
  sendF(s, false, 1000000); // jump: closes, frame excluded, connection stays open
  await sleep(300);
  const cam = path.join(dir, 'cam-b');
  let names = await waitFiles(cam);
  assert.equal(names.length, 1, `jump should close one segment: ${names}`);
  assert.equal(names[0], `${String(EPOCH).padStart(13, '0')}-80.mp4`);
  const seg = readSegment(path.join(cam, names[0]!));
  assert.equal(seg.sampleCount, 2);
  assert.equal(seg.durations[1], 3600, 'jump last frame keeps previous duration');
  // a new segment starts at the next keyframe
  sendF(s, true, 1003600);
  await sleep(300);
  s.end();
  await closed(s);
  await sleep(1200);
  names = (await waitFiles(cam)).sort();
  assert.equal(names.length, 2);
  assert.equal(names[1], `${String(EPOCH + Math.floor(1003600 / 90)).padStart(13, '0')}-40.mp4`);
});

test('config change closes the segment; next keyframe opens a new one', async () => {
  const s = await connect(port);
  sendH(s, 'cam-c', EPOCH);
  sendC(s);
  sendF(s, true, 0);
  sendF(s, false, 3600);
  sendC(s); // identical bytes: no change
  sendF(s, false, 7200);
  await sleep(250);
  const sps2 = Buffer.from([0x67, 0x64, 0x00, 0x28, 0x01]);
  sendC(s, sps2, PPS); // change
  await sleep(300);
  const cam = path.join(dir, 'cam-c');
  let names = await waitFiles(cam);
  assert.equal(names.length, 1, `config change closes one segment: ${names}`);
  assert.equal(names[0], `${String(EPOCH).padStart(13, '0')}-120.mp4`);
  // frames after the change are not recorded until a keyframe
  sendF(s, false, 10800);
  await sleep(200);
  assert.equal((await waitFiles(cam)).length, 1, 'non-keyframe after config does not start a segment');
  sendF(s, true, 14400);
  await sleep(250);
  s.end();
  await closed(s);
  await sleep(1200);
  names = (await waitFiles(cam)).sort();
  assert.equal(names.length, 2);
  const s2 = readSegment(path.join(cam, names[1]!));
  assert.equal(s2.sampleCount, 1);
  assert.equal(s2.durations[0], 3600, 'lone frame duration');
  expectStructure(s2, 64, 64, sps2, PPS); // new SPS is in the new segment
});

test('malformed frame closes the connection but keeps the segment', async () => {
  const s = await connect(port);
  sendH(s, 'cam-d', EPOCH);
  sendC(s);
  sendF(s, true, 0);
  sendF(s, false, 3600);
  // NAL length zero -> malformed
  const body = Buffer.alloc(9 + 4);
  body.writeUInt8(0, 0);
  body.writeBigUInt64BE(7200n, 1);
  body.writeUInt32BE(0, 9);
  s.write(Buffer.concat([Buffer.from([0x46]), len32(body.length), body]));
  await closed(s);
  await sleep(1200);
  const cam = path.join(dir, 'cam-d');
  const names = await waitFiles(cam);
  assert.equal(names.length, 1);
  const seg = readSegment(path.join(cam, names[0]!));
  assert.equal(seg.sampleCount, 2);
});

function len32(n: number): Buffer {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n, 0);
  return b;
}

test('a new connection for the same camera ends the old one within a second', async () => {
  const s1 = await connect(port);
  sendH(s1, 'cam-e', EPOCH);
  sendC(s1);
  sendF(s1, true, 0);
  sendF(s1, false, 3600);
  await sleep(200);
  const s2 = await connect(port);
  sendH(s2, 'cam-e', EPOCH);
  await closed(s1, 2000);
  const cam = path.join(dir, 'cam-e');
  const names = await waitFiles(cam, 2000);
  assert.equal(names.length, 1, `old connection's segment is kept: ${names}`);
  sendC(s2);
  sendF(s2, true, 7200);
  await sleep(200);
  s2.end();
  await closed(s2);
  await sleep(1200);
  assert.equal((await waitFiles(cam)).length, 2);
});

test('protocol errors end the connection', async () => {
  const cases: [string, (s: import('node:net').Socket) => void][] = [
    ['unknown type', (s) => { sendH(s, 'err-1', EPOCH); sendRaw(s, 'X', Buffer.alloc(0)); }],
    ['frame before config', (s) => { sendH(s, 'err-2', EPOCH); sendF(s, true, 0); }],
    ['config before hello', (s) => sendC(s)],
    ['second hello', (s) => { sendH(s, 'err-4', EPOCH); sendH(s, 'err-4', EPOCH); }],
    ['bad camera name', (s) => sendRaw(s, 'H', Buffer.from(JSON.stringify({ camera: 'BAD!', epoch: 0, width: 64, height: 64 })))],
    ['width out of range', (s) => sendRaw(s, 'H', Buffer.from(JSON.stringify({ camera: 'err-6', epoch: 0, width: 8, height: 64 })))],
    ['frame flags high bits', (s) => {
      sendH(s, 'err-7', EPOCH);
      sendC(s);
      const b = Buffer.from(frameB(3, 0, [0x41])); // flags 3 -> not allowed
      s.write(Buffer.concat([Buffer.from([0x46]), len32(b.length), b]));
    }],
    ['trailing bytes after config', (s) => {
      sendH(s, 'err-8', EPOCH);
      sendRaw(s, 'C', Buffer.concat([Buffer.from([0, 2, 0x67, 0x42, 0, 1, 0x68]), Buffer.from([1])]));
    }],
    ['empty frame body', (s) => { sendH(s, 'err-9', EPOCH); sendC(s); s.write(Buffer.concat([Buffer.from([0x46]), len32(0)])); }],
  ];
  for (const [name, act] of cases) {
    const s = await connect(port);
    act(s);
    await closed(s, 3000);
    s.destroy();
  }
});

function frameB(key: boolean, pts: number, nals: number[]): Buffer {
  const parts: Buffer[] = [Buffer.from([key ? 1 : 0])];
  const p = Buffer.alloc(8);
  p.writeBigUInt64BE(BigInt(pts), 0);
  parts.push(p);
  for (const n of nals) {
    const h = Buffer.alloc(4);
    h.writeUInt32BE(n, 0);
    parts.push(h, Buffer.alloc(n, 0x41));
  }
  return Buffer.concat(parts);
}

test('body over 4 MiB ends the connection', async () => {
  const s = await connect(port);
  sendH(s, 'err-10', EPOCH);
  const h = Buffer.alloc(5);
  h.writeUInt8(0x43, 0);
  h.writeUInt32BE(4 * 1024 * 1024 + 1, 1);
  s.write(h);
  await closed(s, 3000);
});

test('16 cameras concurrently lose nothing', async () => {
  const sockets = [];
  for (let i = 0; i < 16; i++) {
    const s = await connect(port);
    sendH(s, `cam-p${i}`, EPOCH);
    sendC(s);
    for (let k = 0; k < 10; k++) sendF(s, k === 0, k * 3600);
    sockets.push(s);
  }
  for (const s of sockets) { s.end(); await closed(s); }
  await sleep(1500);
  for (let i = 0; i < 16; i++) {
    const cam = path.join(dir, `cam-p${i}`);
    const names = await waitFiles(cam, 2000);
    assert.equal(names.length, 1, `cam-p${i} segment`);
    const seg = readSegment(path.join(cam, names[0]!));
    assert.equal(seg.sampleCount, 10, `cam-p${i} samples`);
  }
});
