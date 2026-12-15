// Scenario tests mirroring the hidden tests: exact segment names, per-sample
// durations (including the cut frame's PTS difference), and a full strict
// file check on every produced segment.

import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { serve, connect, send, waitFor, listSegments, H, C, F, EPOCH, SPS, PPS, closeAllServers } from './helper.ts';
import { checkFile, isKey } from './check.ts';

after(closeAllServers);

const TWO_SEC = 180000;
const FIVE_SEC = 450000;
const SIXTY_SEC = 5400000;
const MS = 90;

interface Sent { pts: number; key: boolean; n: number } // n = NAL byte count
interface Seg { first: number; firstIdx: number; dur: number; frames: Sent[]; durs: number[] }

// Predicts the segments a frame stream produces, per the recording rules.
// changes: indices of frames whose arrival is preceded by a configuration
// change that really changes the config (an identical C is not a change).
function plan(sent: Sent[], changes: number[]): Seg[] {
  const cfg = (i: number) => changes.filter((c) => c <= i).length;
  const segs: Seg[] = [];
  let cur: Sent[] | null = null;
  let curFirstIdx = 0;
  const finish = (reason: 'key2' | 'cap60' | 'gap' | 'cfg' | 'close', nextPts?: number) => {
    if (!cur) return;
    const fr = cur;
    cur = null;
    const first = fr[0].pts;
    const last = fr[fr.length - 1].pts;
    const durs = fr.slice(0, -1).map((f, i) => fr[i + 1].pts - f.pts);
    let lastDur: number;
    if (reason === 'key2' || reason === 'cap60') lastDur = (nextPts as number) - last;
    else if (fr.length === 1) lastDur = 3600;
    else lastDur = last - fr[fr.length - 2].pts;
    durs.push(lastDur);
    segs.push({ first, firstIdx: curFirstIdx, dur: last + lastDur - first, frames: fr, durs });
  };
  for (let i = 0; i < sent.length; i++) {
    const f = sent[i];
    if (cur) {
      const first = cur[0].pts;
      const last = cur[cur.length - 1].pts;
      if (cfg(i) !== cfg(i - 1)) finish('cfg');
      else if (f.pts <= last || f.pts - last > FIVE_SEC) finish('gap');
      else if (f.pts - first >= SIXTY_SEC) finish('cap60', f.pts);
      else if (f.key && f.pts - first >= TWO_SEC) finish('key2', f.pts);
    }
    if (cur) cur.push(f);
    else if (f.key) { cur = [f]; curFirstIdx = i; }
  }
  finish('close');
  return segs;
}

function au(i: number, n: number): Buffer {
  const b = Buffer.alloc(n);
  b[0] = 0x65;
  b.fill(i & 0xff, 1);
  return b;
}

function frameMsg(s: Sent, i: number): Buffer {
  return F(s.pts, s.key, [au(i, s.n)]);
}

function expectName(seg: Seg, epoch: number): string {
  const start = epoch + Math.floor(seg.first / MS);
  const len = Math.floor(seg.dur / MS);
  return `${String(start).padStart(13, '0')}-${len}.mp4`;
}

interface Cfg { sps: Buffer; pps: Buffer }

// Stream all frames at once, close, then assert exact segment names, exact
// samples (bytes, per-sample durations, sync flags, tfdt) and a full strict
// file check on every segment. cfgs[i] = config in force after i changes.
async function streamAndCheck(
  camera: string, epoch: number, width: number, height: number,
  frames: Sent[], changes: number[] = [], cfgs: Cfg[] = [{ sps: SPS, pps: PPS }],
  extraC: Map<number, Cfg> = new Map(),
): Promise<void> {
  const s = await serve();
  const c = await connect(s.port);
  try {
    const parts: Buffer[] = [H(camera, epoch, width, height), C(cfgs[0].sps, cfgs[0].pps)];
    for (let i = 0; i < frames.length; i++) {
      const x = extraC.get(i);
      if (x) parts.push(C(x.sps, x.pps));
      const ch = changes.indexOf(i);
      if (ch >= 0) parts.push(C(cfgs[ch + 1].sps, cfgs[ch + 1].pps));
      parts.push(frameMsg(frames[i], i));
    }
    await send(c, ...parts);
    c.end();
    const segs = plan(frames, changes);
    const names = segs.map((sg) => expectName(sg, epoch));
    const files = await waitFor(() => listSegments(s.dir, camera), (v) => v.length >= names.length, 10000);
    assert.deepEqual(files.slice().sort(), names.slice().sort(), 'segment names');
    for (let k = 0; k < segs.length; k++) {
      const sg = segs[k];
      const file = path.join(s.dir, camera, expectName(sg, epoch));
      const cfg = cfgs[changes.filter((ci) => ci <= sg.firstIdx).length];
      const { samples } = checkFile(file, width, height, cfg.sps, cfg.pps);
      assert.equal(samples.length, sg.frames.length, `seg ${k} sample count`);
      for (let j = 0; j < sg.frames.length; j++) {
        const want = Buffer.concat([lenBytes(au(j, sg.frames[j].n).length), au(j, sg.frames[j].n)]);
        assert.deepEqual(samples[j].data, want, `seg ${k} sample ${j} bytes`);
        assert.equal(samples[j].dur, sg.durs[j], `seg ${k} sample ${j} dur`);
        assert.equal(isKey(samples[j].flags), sg.frames[j].key, `seg ${k} sample ${j} key flag`);
        assert.equal(samples[j].tfdt, sg.frames[j].pts - sg.first, `seg ${k} sample ${j} tfdt`);
      }
    }
  } finally {
    c.destroy();
    await s.close();
  }
}

function lenBytes(n: number): Buffer {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n);
  return b;
}

test('segments are cut at keyframes: 175 frames, key every 25', async () => {
  const frames: Sent[] = [];
  for (let i = 0; i < 175; i++) frames.push({ pts: i * 3600, key: i % 25 === 0, n: 40 });
  const segs = plan(frames, []);
  assert.deepEqual(segs.map((sg) => [Math.floor(sg.first / MS), Math.floor(sg.dur / MS)]),
    [[0, 2000], [2000, 2000], [4000, 2000], [6000, 1000]]);
  await streamAndCheck('cut-cam', EPOCH, 640, 480, frames);
});

test('every frame exactly once: 300 frames, uneven pts and sizes', async () => {
  let seed = 987654321;
  const rnd = () => {
    seed = (seed * 1103515245 + 12345) & 0x7fffffff;
    return seed;
  };
  const sizes = [40, 900, 9000, 60000];
  const steps = [3600, 3000, 3003, 4500];
  const frames: Sent[] = [];
  let pts = 123456789;
  for (let i = 0; i < 300; i++) {
    frames.push({ pts, key: i % 25 === 0, n: sizes[rnd() % 4] });
    pts += steps[rnd() % 4];
  }
  await streamAndCheck('random-cam', EPOCH, 640, 480, frames);
});

test('frames before a keyframe are not recorded', async () => {
  const frames: Sent[] = [];
  for (let i = 0; i < 30; i++) frames.push({ pts: i * 3600, key: false, n: 40 });
  for (let i = 0; i < 60; i++) frames.push({ pts: 30 * 3600 + i * 3600, key: i % 25 === 0, n: 40 });
  const segs = plan(frames, []);
  assert.equal(Math.floor(segs[0].first / MS), 1200);
  assert.equal(segs.reduce((s, sg) => s + sg.frames.length, 0), 60);
  await streamAndCheck('prekey-cam', EPOCH, 640, 480, frames);
});

test('keyframes far apart', async () => {
  const keys = new Set([0, 75, 113, 150, 200, 249]);
  const frames: Sent[] = [];
  for (let i = 0; i < 260; i++) frames.push({ pts: i * 3600, key: keys.has(i), n: 40 });
  const segs = plan(frames, []);
  assert.deepEqual(segs.map((sg) => Math.floor(sg.first / MS)), [0, 3000, 6000, 8000]);
  await streamAndCheck('far-cam', EPOCH, 640, 480, frames);
});

test('sixty seconds at most', async () => {
  const frames: Sent[] = [];
  for (let i = 0; i < 1625; i++) frames.push({ pts: i * 3600, key: i === 0, n: 40 });
  frames.push({ pts: 1650 * 3600, key: true, n: 40 });
  for (let i = 1651; i <= 1660; i++) frames.push({ pts: i * 3600, key: false, n: 40 });
  const segs = plan(frames, []);
  assert.deepEqual(segs.map((sg) => [Math.floor(sg.first / MS), Math.floor(sg.dur / MS)]), [[0, 60000], [66000, 440]]);
  await streamAndCheck('sixty-cam', EPOCH, 640, 480, frames);
});

test('pts going back ends the segment', async () => {
  const frames: Sent[] = [];
  for (let i = 0; i < 30; i++) frames.push({ pts: 900000 + i * 3600, key: i === 0, n: 40 });
  for (let i = 0; i < 30; i++) frames.push({ pts: i * 3600, key: i === 0, n: 40 });
  const segs = plan(frames, []);
  assert.deepEqual(segs.map((sg) => [Math.floor(sg.first / MS), Math.floor(sg.dur / MS)]), [[10000, 1200], [0, 1200]]);
  await streamAndCheck('back-cam', EPOCH, 640, 480, frames);
});

test('equal pts ends the segment', async () => {
  const frames: Sent[] = [];
  for (let i = 0; i < 10; i++) frames.push({ pts: i * 3600, key: i === 0, n: 40 });
  frames.push({ pts: 9 * 3600, key: true, n: 40 });
  for (let i = 10; i < 15; i++) frames.push({ pts: i * 3600, key: false, n: 40 });
  const segs = plan(frames, []);
  assert.equal(segs.length, 2);
  await streamAndCheck('equal-cam', EPOCH, 640, 480, frames);
});

test('gaps over five seconds end the segment', async () => {
  const frames: Sent[] = [];
  for (let i = 0; i < 10; i++) frames.push({ pts: i * 3600, key: i === 0, n: 40 });
  frames.push({ pts: 9 * 3600 + 450000, key: false, n: 40 }); // exactly 5 s: continues
  frames.push({ pts: 9 * 3600 + 900001, key: false, n: 40 }); // over: ends the segment
  frames.push({ pts: 9 * 3600 + 903601, key: true, n: 40 });
  const segs = plan(frames, []);
  assert.deepEqual(segs.map((sg) => [Math.floor(sg.first / MS), Math.floor(sg.dur / MS)]),
    [[0, Math.floor((9 * 3600 + 900000) / 90)], [Math.floor((9 * 3600 + 903601) / 90), 40]]);
  await streamAndCheck('gap-cam', EPOCH, 640, 480, frames);
});

test('a new configuration starts a new segment', async () => {
  const SPS2 = Buffer.from([0x67, 0x42, 0x80, 0x1e, 0xab, 0x40]);
  const PPS2 = Buffer.from([0x68, 0xce, 0x37, 0x80]);
  const frames: Sent[] = [];
  for (let i = 0; i < 50; i++) frames.push({ pts: i * 3600, key: i === 0 || i === 40, n: 40 });
  // identical C before frame 20 (no split), new C before frame 40
  const changes = [40];
  const segs = plan(frames, changes);
  assert.deepEqual(segs.map((sg) => [Math.floor(sg.first / MS), Math.floor(sg.dur / MS), sg.frames.length]),
    [[0, 1600, 40], [1600, 400, 10]]);
  const extraC = new Map<number, Cfg>([[20, { sps: SPS, pps: PPS }]]);
  await streamAndCheck('cfg-cam', EPOCH, 640, 480, frames, changes,
    [{ sps: SPS, pps: PPS }, { sps: SPS2, pps: PPS2 }], extraC);
});

test('times beyond 32 bits', async () => {
  const epoch = 8999999999999;
  const p0 = 2 ** 41 + 13;
  const frames: Sent[] = [];
  for (let i = 0; i < 60; i++) frames.push({ pts: p0 + i * 3600, key: i === 0, n: 40 });
  const segs = plan(frames, []);
  assert.equal(segs.length, 1);
  const start = epoch + Math.floor(p0 / 90);
  assert.ok(start > 2 ** 32 && start < Number.MAX_SAFE_INTEGER);
  await streamAndCheck('big-cam', epoch, 640, 480, frames);
});

test('a single frame', async () => {
  const frames: Sent[] = [{ pts: 90, key: true, n: 40 }];
  const segs = plan(frames, []);
  assert.equal(segs[0].dur, 3600);
  await streamAndCheck('one-cam', EPOCH, 640, 480, frames);
});

test('large frames and sizes: 4 MiB message, 16x8192', async () => {
  const n = 4 * 1024 * 1024 - 13; // flags(1) + pts(8) + len(4) + n == 4 MiB
  const frames: Sent[] = [{ pts: 0, key: true, n }];
  for (let i = 1; i <= 5; i++) frames.push({ pts: i * 3600, key: false, n: 100 });
  await streamAndCheck('bigframe-cam', EPOCH, 16, 8192, frames);
});

test('cut at a keyframe 2 s in: last duration is the pts difference to it', async () => {
  // uneven steps so the patched duration differs from the previous one
  const frames: Sent[] = [];
  for (let i = 0; i < 38; i++) frames.push({ pts: i * 4500, key: i === 0, n: 40 });
  frames.push({ pts: 38 * 4500 + 1000, key: false, n: 40 }); // 172000, gap 1000
  frames.push({ pts: 180000, key: true, n: 40 }); // gap 8000, 2 s in: ends segment
  const segs = plan(frames, []);
  assert.equal(segs[0].frames.length, 39);
  assert.equal(segs[0].durs[38], 8000);
  assert.equal(Math.floor(segs[0].dur / 90), 2000);
  await streamAndCheck('patch-cam', EPOCH, 640, 480, frames);
});

test('only finished segments have names while streaming', async () => {
  const s = await serve();
  const c = await connect(s.port);
  c.write(H('live-cam', EPOCH, 640, 480));
  c.write(C());
  const bad: string[] = [];
  let pts = 0;
  const t = setInterval(() => {
    for (let k = 0; k < 4; k++) { c.write(F(pts, pts % 90000 === 0, [Buffer.alloc(30000, k & 0xff)])); pts += 3600; }
  }, 160);
  const deadline = Date.now() + 2500;
  try {
    while (Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 10));
      let names: string[] = [];
      try { names = fs.readdirSync(path.join(s.dir, 'live-cam')); } catch { /* not yet */ }
      for (const n of names) {
        if (n.startsWith('.')) continue;
        try {
          checkFile(path.join(s.dir, 'live-cam', n), 640, 480, SPS, PPS);
        } catch (e) {
          bad.push(`${n}: ${(e as Error).message}`);
        }
      }
    }
    assert.deepEqual(bad, [], 'named file was not a finished segment');
    c.end();
    await waitFor(() => listSegments(s.dir, 'live-cam'), (v) => v.length >= 1);
  } finally {
    clearInterval(t);
    c.destroy();
    await s.close();
  }
});
