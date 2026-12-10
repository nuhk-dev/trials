import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import type { ChildProcess } from 'node:child_process';
import { startApp, waitListen, connect, sendH, sendC, sendF, sleep, tmpDir, freePort, waitFiles } from './lib.ts';
import { readSegment } from './lib.ts';

const EPOCH = 1764000000000;
const CAM = 'kill-a';

let dir: string;
let port: number;
let app: ChildProcess;
let sent = 0;

before(async () => {
  dir = tmpDir();
  port = await freePort();
  app = startApp(port, dir);
  await waitListen(port);
});

after(() => {
  try { app.kill('SIGKILL'); } catch { /* gone */ }
});

test('SIGKILL: frames older than a second survive the restart', async () => {
  const s = await connect(port);
  sendH(s, CAM, EPOCH);
  sendC(s);
  // one keyframe, then 40 ms p-frames for about 2.2 s
  sendF(s, true, 0);
  sent = 1;
  const iv = setInterval(() => {
    sendF(s, false, sent * 3600);
    sent++;
    if (sent > 55) clearInterval(iv);
  }, 40);
  await sleep(2400);
  clearInterval(iv);
  const framesSent = sent;
  app.kill('SIGKILL');
  await new Promise((r) => app.once('exit', r));

  // restart: must listen and expose the segment within 10 s
  const port2 = await freePort();
  const t0 = Date.now();
  app = startApp(port2, dir);
  await waitListen(port2);
  const cam = path.join(dir, CAM);
  const names = await waitFiles(cam, 10000);
  assert.ok(names.length >= 1, 'segment named within 10 s of restart');
  assert.ok(Date.now() - t0 < 10000, 'well within 10 s');
  const seg = readSegment(path.join(cam, names[0]!));
  // frames received more than 1 s before the kill were flushed (200 ms fsync cadence);
  // at 25 fps one second is 25 frames, so far more than half must be present.
  assert.ok(seg.sampleCount >= framesSent - 30, `lost too many: ${seg.sampleCount} of ~${framesSent}`);
  assert.ok(seg.sampleCount < framesSent, 'the unflushed tail is the allowed exception');
  assert.equal(seg.tfdts[0], 0);
  assert.equal(seg.keyFlags[0], true, 'starts with a sync sample');
  for (let i = 0; i < seg.sampleCount; i++) assert.equal(seg.tfdts[i], i * 3600);
});
