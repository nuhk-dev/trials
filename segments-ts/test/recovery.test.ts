import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import type { ChildProcess } from 'node:child_process';
import { startApp, waitListen, connect, sendH, sendC, sendF, sleep, tmpDir, freePort } from './lib.ts';
import { FTYP, buildMoov, buildFragment } from '../app.ts';

const EPOCH = 1764000000000;
const CAM = 'cam-r';
const SPS = Buffer.from([0x67, 0x42, 0xc0, 0x1f, 0xab, 0xcd]);
const PPS = Buffer.from([0x68, 0xce, 0x38, 0x80]);

let dir: string;
let port: number;
let app: ChildProcess;

function frag(seq: number, base: number, dur: number): Buffer {
  const payload = Buffer.from([0x41, 0x9a, 0xf5, 0x77]);
  return buildFragment(seq, base, [{ dur, flags: seq === 1 ? 0x02000000 : 0x01010000, size: payload.length }], payload);
}

before(async () => {
  dir = tmpDir();
  const cam = path.join(dir, CAM);
  fs.mkdirSync(cam, { recursive: true });
  const moov = buildMoov(64, 64, SPS, PPS);

  // A: two full fragments + trailing garbage; start 13 digits; length = (3600+7200)/90 = 120
  const a = Buffer.concat([FTYP, moov, frag(1, 0, 3600), frag(2, 3600, 7200), Buffer.alloc(500, 0xdd)]);
  fs.writeFileSync(path.join(cam, `.seg.${String(EPOCH).padStart(13, '0')}.0.part`), a);

  // B: no fragments -> dropped
  fs.writeFileSync(path.join(cam, `.seg.${String(EPOCH + 999).padStart(13, '0')}.100000.part`), Buffer.concat([FTYP, moov]));

  // C: garbage -> dropped
  fs.writeFileSync(path.join(cam, `.seg.${String(EPOCH + 1000).padStart(13, '0')}.200000.part`), Buffer.alloc(64, 0x5a));

  // D: a half-written fragment after the first -> truncated to the first
  const d = Buffer.concat([FTYP, moov, frag(1, 0, 3600), Buffer.alloc(1200, 0x11)]);
  fs.writeFileSync(path.join(cam, `.seg.${String(EPOCH + 2000).padStart(13, '0')}.300000.part`), d);

  // E: second fragment present but its mdat is cut short -> only the first fragment kept
  const f2 = frag(2, 3600, 7200);
  const e = Buffer.concat([FTYP, moov, frag(1, 0, 3600), f2.subarray(0, f2.length - 60)]);
  fs.writeFileSync(path.join(cam, `.seg.${String(EPOCH + 3000).padStart(13, '0')}.400000.part`), e);

  port = await freePort();
  app = startApp(port, dir);
  await waitListen(port); // recovery happens before listen
});

after(() => {
  try { app.kill('SIGKILL'); } catch { /* gone */ }
});

test('crash leftovers become named segments', () => {
  const cam = path.join(dir, CAM);
  const names = fs.readdirSync(cam).filter((f) => !f.startsWith('.')).sort();
  assert.deepEqual(names, [
    `${String(EPOCH).padStart(13, '0')}-120.mp4`,
    `${String(EPOCH + 2000).padStart(13, '0')}-40.mp4`,
    `${String(EPOCH + 3000).padStart(13, '0')}-40.mp4`,
  ]);
  assert.deepEqual(fs.readdirSync(cam).filter((f) => f.startsWith('.')), [], 'no temps left');
});

test('recovered segments are complete fMP4 ending at a box boundary', () => {
  const cam = path.join(dir, CAM);
  for (const n of fs.readdirSync(cam).filter((f) => !f.startsWith('.'))) {
    const buf = fs.readFileSync(path.join(cam, n));
    let off = 0;
    let lastType = '';
    while (off + 8 <= buf.length) {
      const size = buf.readUInt32BE(off);
      assert.ok(size >= 8 && off + size <= buf.length, `${n}: all boxes complete`);
      lastType = buf.toString('latin1', off + 4, off + 8);
      off += size;
    }
    assert.equal(off, buf.length, `${n}: ends exactly at a box boundary`);
    assert.equal(lastType, 'mdat', `${n}: ends with mdat`);
    assert.equal(buf.includes(Buffer.alloc(32, 0xdd)), false, `${n}: trailing garbage gone`);
  }
});

test('new stream after recovery works and does not touch old segments', async () => {
  const cam = path.join(dir, CAM);
  const before = fs.readdirSync(cam).filter((f) => !f.startsWith('.')).sort();
  const s = await connect(port);
  sendH(s, CAM, EPOCH);
  sendC(s);
  sendF(s, true, 50000000);
  sendF(s, false, 50003600);
  await sleep(300);
  s.end();
  await sleep(1200);
  const after_ = fs.readdirSync(cam).filter((f) => !f.startsWith('.')).sort();
  assert.ok(after_.length > before.length, 'new segment appears');
  for (const n of before) assert.ok(after_.includes(n), `kept ${n}`);
});
