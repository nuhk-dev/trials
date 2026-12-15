// Process-level kill test, mirroring the hidden "killed" scenario: stream in
// real time, SIGKILL the server, restart, and require every frame sent more
// than a second before the kill to be in valid segments within 10 s.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { connect, send, waitFor, tmpDir, H, C, F, EPOCH, SPS, PPS, type TestServer } from './helper.ts';
import { au, segmentFrames, verifyAll, type Cfg, type FrameSpec } from './checker.ts';

const APP = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'app.ts');

function spawnServer(port: number, dir: string): ChildProcess {
  const p = spawn(process.execPath, [APP], {
    env: { ...process.env, PORT: String(port), VIDEO_DIR: dir },
    stdio: 'ignore',
  });
  return p;
}

async function listen(port: number, timeoutMs = 10000): Promise<void> {
  const start = Date.now();
  for (;;) {
    const ok = await new Promise<boolean>((res) => {
      const s = net.connect(port, '127.0.0.1');
      s.once('connect', () => { s.destroy(); res(true); });
      s.once('error', () => res(false));
    });
    if (ok) return;
    if (Date.now() - start > timeoutMs) throw new Error('server did not listen');
    await new Promise((r) => setTimeout(r, 100));
  }
}

async function freePort(): Promise<number> {
  const srv = await new Promise<net.Server>((res) => {
    const s = net.createServer();
    s.listen(0, '127.0.0.1', () => res(s));
  });
  const port = (srv.address() as net.AddressInfo).port;
  await new Promise<void>((res) => srv.close(() => res()));
  return port;
}

test('killed: frames survive SIGKILL and recover after restart', async () => {
  const dir = tmpDir();
  const port = await freePort();
  const proc = spawnServer(port, dir);
  await listen(port);

  const sent: FrameSpec[] = [];
  const c = await connect(port);
  await send(c, H('killcam', EPOCH, 320, 240), C());
  // ~2.5 s of streaming in real time, keyframe every 25 frames
  for (let i = 0; i < 63; i++) {
    const nal = Buffer.alloc(800, 0x42 + (i & 0x7));
    nal[0] = 0x65;
    nal.writeUInt32BE(i, 1);
    sent.push({ pts: i * 3600, key: i % 25 === 0, data: au(nal) });
    c.write(F(i * 3600, i % 25 === 0, [nal]));
    await new Promise((r) => setTimeout(r, 40));
  }
  await new Promise((r) => setTimeout(r, 1300)); // last fsync tick covers all sends
  proc.kill('SIGKILL');
  await new Promise<void>((r) => { proc.once('exit', () => r()); });
  c.destroy();

  const port2 = await freePort();
  const proc2 = spawnServer(port2, dir);
  try {
    await listen(port2);
    const files = await waitFor(() => {
      try {
        return fs.readdirSync(path.join(dir, 'killcam')).filter((n) => !n.startsWith('.'));
      } catch { return []; }
    }, (v) => v.length >= 1, 10000);
    // every frame sent more than 1 s before the kill (all 63) is in segments
    const cfg: Cfg = { width: 320, height: 240, sps: SPS, pps: PPS, epoch: EPOCH };
    const temps = fs.readdirSync(path.join(dir, 'killcam')).filter((n) => n.startsWith('.'));
    // a restart leaves the recovered temp published; the new process writes
    // nothing until a camera connects
    assert.deepEqual(temps, []);
    const segs = segmentFrames(sent);
    assert.equal(files.length, segs.length, `expected ${segs.length} segments, got ${files}`);
    verifyAll(dir, 'killcam', files.map(() => cfg), segs);
  } finally {
    proc2.kill('SIGKILL');
  }
});
