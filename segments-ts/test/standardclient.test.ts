// End-to-end tests that drive the service exactly as a standard client
// library would: one write() per message, hello JSON spelled the way Python
// json.dumps writes it (spaces after ':' and ','), no exotic framing.
// Expected sample bytes are the access units exactly as sent (4-byte NAL
// length prefixes included).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { serve, connect, send, socketClosed, waitFor, listSegments, msg, C, F, EPOCH, SPS, PPS, installServerCleanup } from './helper.ts';
import { au, segmentFrames, verifyAll, verifySegment, type Cfg, type FrameSpec } from './checker.ts';

installServerCleanup();

// json.dumps({"camera": ..., "epoch": ..., "width": ..., "height": ...})
function pyHello(camera: string, epoch: number, width: number, height: number): Buffer {
  const j = `{"camera": ${JSON.stringify(camera)}, "epoch": ${epoch}, "width": ${width}, "height": ${height}}`;
  return msg('H', Buffer.from(j, 'utf8'));
}

// data = expected sample bytes (prefixed); the NAL sent is data.subarray(4)
function frames(n: number, startPts: number, step: number, keyEvery: number, size = 60): FrameSpec[] {
  const out: FrameSpec[] = [];
  let pts = startPts;
  for (let i = 0; i < n; i++) {
    const nal = Buffer.alloc(size);
    nal[0] = 0x65;
    nal.writeUInt32BE(i, 1);
    out.push({ pts, key: keyEvery > 0 && i % keyEvery === 0, data: au(nal) });
    pts += step;
  }
  return out;
}

function sendFrame(c: import('node:net').Socket, f: FrameSpec): Promise<void> {
  return send(c, F(f.pts, f.key, [f.data.subarray(4)]));
}

async function stream(port: number, h: Buffer, fr: FrameSpec[], sps: Buffer, pps: Buffer): Promise<void> {
  const c = await connect(port);
  await send(c, h, C(sps, pps));
  for (const f of fr) await sendFrame(c, f);
  c.end();
  await socketClosed(c);
}

test('segments_are_cut_at_keyframes: 175 frames, key every 25', async () => {
  const s = await serve();
  try {
    const fr = frames(175, 0, 3600, 25);
    await stream(s.port, pyHello('cut', EPOCH, 640, 480), fr, SPS, PPS);
    const files = await waitFor(() => listSegments(s.dir, 'cut'), (v) => v.length === 4);
    assert.deepEqual(files, [`${EPOCH}-2000.mp4`, `${EPOCH + 2000}-2000.mp4`, `${EPOCH + 4000}-2000.mp4`, `${EPOCH + 6000}-1000.mp4`]);
    const cfg: Cfg = { width: 640, height: 480, sps: SPS, pps: PPS, epoch: EPOCH };
    verifyAll(s.dir, 'cut', [cfg, cfg, cfg, cfg], segmentFrames(fr));
  } finally { await s.close(); }
});

test('every_frame_exactly_once: random pts steps, all frames in order', async () => {
  const s = await serve();
  try {
    const steps = [3600, 3000, 3003, 4500];
    const fr: FrameSpec[] = [];
    let pts = 123456789;
    for (let i = 0; i < 300; i++) {
      fr.push({ pts, key: i % 25 === 0, data: au(Buffer.from([0x65, i & 0xff, (i * 7) & 0xff])) });
      pts += steps[(i * 13) % steps.length];
    }
    await stream(s.port, pyHello('once', EPOCH, 640, 480), fr, SPS, PPS);
    const files = await waitFor(() => listSegments(s.dir, 'once'), (v) => v.length > 1);
    const cfg: Cfg = { width: 640, height: 480, sps: SPS, pps: PPS, epoch: EPOCH };
    verifyAll(s.dir, 'once', files.map(() => cfg), segmentFrames(fr));
  } finally { await s.close(); }
});

test('frames_before_a_keyframe_are_not_recorded', async () => {
  const s = await serve();
  try {
    const fr = frames(30, 0, 3600, 0)
      .concat(frames(60, 30 * 3600, 3600, 25));
    await stream(s.port, pyHello('pre', EPOCH, 640, 480), fr, SPS, PPS);
    // first recorded pts 30*3600; the keyframe at pts 80*3600 is 2 s into it
    const files = await waitFor(() => listSegments(s.dir, 'pre'), (v) => v.length === 2);
    assert.deepEqual(files, [`${EPOCH + 1200}-2000.mp4`, `${EPOCH + 3200}-400.mp4`]);
    const cfg: Cfg = { width: 640, height: 480, sps: SPS, pps: PPS, epoch: EPOCH };
    verifyAll(s.dir, 'pre', [cfg, cfg], segmentFrames(fr));
  } finally { await s.close(); }
});

test('gaps_over_five_seconds_end_the_segment', async () => {
  const s = await serve();
  try {
    const fr = frames(10, 0, 3600, 25);
    const p10 = 9 * 3600 + 450000;
    fr.push({ pts: p10, key: false, data: au(Buffer.from([0x65, 10])) });
    const p11 = p10 + 450001;
    fr.push({ pts: p11, key: false, data: au(Buffer.from([0x65, 11])) });
    const p12 = p11 + 3600;
    fr.push({ pts: p12, key: true, data: au(Buffer.from([0x65, 12])) });
    await stream(s.port, pyHello('gap', EPOCH, 640, 480), fr, SPS, PPS);
    const files = await waitFor(() => listSegments(s.dir, 'gap'), (v) => v.length === 2);
    assert.deepEqual(files, [`${EPOCH}-10360.mp4`, `${EPOCH + Math.floor(p12 / 90)}-40.mp4`]);
    const cfg: Cfg = { width: 640, height: 480, sps: SPS, pps: PPS, epoch: EPOCH };
    verifyAll(s.dir, 'gap', [cfg, cfg], segmentFrames(fr));
  } finally { await s.close(); }
});

test('a_new_configuration_starts_a_new_segment', async () => {
  const s = await serve();
  try {
    const SPS2 = Buffer.from([0x67, 0x42, 0x80, 0x1e, 0xab, 0x40, 0x11]);
    const PPS2 = Buffer.from([0x68, 0xee, 0x3c, 0xb0]);
    // 20 frames, identical C, 20 frames, new C, 10 non-key frames (dropped),
    // 10 frames starting with a keyframe
    const fr = frames(40, 0, 3600, 25)
      .concat(frames(10, 40 * 3600, 3600, 1))
      .concat(frames(10, 50 * 3600, 3600, 1));
    for (let i = 40; i < 50; i++) fr[i].key = false; // dropped: non-key after new C
    const c = await connect(s.port);
    await send(c, pyHello('cfg', EPOCH, 640, 480), C(SPS, PPS));
    for (let i = 0; i < 20; i++) await sendFrame(c, fr[i]);
    await send(c, C(SPS, PPS)); // identical: no split
    for (let i = 20; i < 40; i++) await sendFrame(c, fr[i]);
    await send(c, C(SPS2, PPS2)); // new config: ends the segment
    for (let i = 40; i < 60; i++) await sendFrame(c, fr[i]); // 40..49 dropped
    c.end();
    await socketClosed(c);
    const files = await waitFor(() => listSegments(s.dir, 'cfg'), (v) => v.length === 2);
    assert.deepEqual(files, [`${EPOCH}-1600.mp4`, `${EPOCH + 2000}-400.mp4`]);
    const rec = fr.slice(0, 40).concat(fr.slice(50, 60));
    verifyAll(s.dir, 'cfg', [
      { width: 640, height: 480, sps: SPS, pps: PPS, epoch: EPOCH },
      { width: 640, height: 480, sps: SPS2, pps: PPS2, epoch: EPOCH },
    ], segmentFrames(rec, [39]));
  } finally { await s.close(); }
});

test('times_beyond_32_bits: epoch 8999999999999, pts 2^41+13', async () => {
  const s = await serve();
  try {
    const epoch = 8999999999999;
    const pts0 = 2 ** 41 + 13;
    const fr = frames(60, pts0, 3600, 25);
    await stream(s.port, pyHello('big', epoch, 640, 480), fr, SPS, PPS);
    const files = await waitFor(() => listSegments(s.dir, 'big'), (v) => v.length === 2);
    const start = epoch + Math.floor(pts0 / 90); // 9024433591727: 13 digits
    assert.equal(files[0], `${start}-2000.mp4`);
    assert.equal(files[1], `${epoch + Math.floor((pts0 + 50 * 3600) / 90)}-400.mp4`);
    const cfg: Cfg = { width: 640, height: 480, sps: SPS, pps: PPS, epoch };
    verifyAll(s.dir, 'big', [cfg, cfg], segmentFrames(fr));
  } finally { await s.close(); }
});

test('a_single_frame: pts 90 -> EPOCH+1-40', async () => {
  const s = await serve();
  try {
    const fr = [{ pts: 90, key: true, data: au(Buffer.from([0x65, 1, 2, 3])) }];
    await stream(s.port, pyHello('one', EPOCH, 640, 480), fr, SPS, PPS);
    const files = await waitFor(() => listSegments(s.dir, 'one'), (v) => v.length === 1);
    assert.equal(files[0], `${EPOCH + 1}-40.mp4`);
    verifySegment(path.join(s.dir, 'one', files[0]),
      { width: 640, height: 480, sps: SPS, pps: PPS, epoch: EPOCH },
      [{ pts: 90, key: true, data: fr[0].data, dur: 3600 }]);
  } finally { await s.close(); }
});

test('large_frames_and_sizes: 4 MiB F body, width 16 height 8192', async () => {
  const s = await serve();
  try {
    const big = Buffer.alloc(4 * 1024 * 1024 - 13 - 4);
    big[0] = 0x65;
    big.fill(0xa5, 4096);
    const fr = [
      { pts: 0, key: true, data: au(big) },
      { pts: 3600, key: false, data: au(Buffer.from([0x65, 1])) },
      { pts: 7200, key: false, data: au(Buffer.from([0x65, 2])) },
    ];
    const c = await connect(s.port);
    await send(c, pyHello('huge', EPOCH, 16, 8192), C(SPS, PPS));
    for (const f of fr) await sendFrame(c, f);
    c.end();
    await socketClosed(c);
    const files = await waitFor(() => listSegments(s.dir, 'huge'), (v) => v.length === 1);
    const cfg: Cfg = { width: 16, height: 8192, sps: SPS, pps: PPS, epoch: EPOCH };
    verifyAll(s.dir, 'huge', [cfg], segmentFrames(fr));
  } finally { await s.close(); }
});

test('only_finished_segments_have_names while streaming', async () => {
  const s = await serve();
  try {
    const c = await connect(s.port);
    await send(c, pyHello('live', EPOCH, 640, 480), C(SPS, PPS));
    const nal = () => { const b = Buffer.alloc(30 * 1024, 0x5a); b[0] = 0x65; return b; };
    let bad: string[] = [];
    let stop = false;
    const poll = setInterval(() => {
      let names: string[] = [];
      try { names = fs.readdirSync(path.join(s.dir, 'live')).filter((n) => !n.startsWith('.')); } catch { return; }
      for (const n of names) {
        try {
          if (!/^\d{13,}-\d+\.mp4$/.test(n)) { bad.push(n); continue; }
          const buf = fs.readFileSync(path.join(s.dir, 'live', n));
          let i = 0;
          while (i + 8 <= buf.length) {
            const size = buf.readUInt32BE(i);
            if (size < 8 || i + size > buf.length) { bad.push(`${n}: torn at ${i}`); break; }
            i += size;
          }
          if (i !== buf.length) bad.push(`${n}: trailing bytes`);
        } catch (e) {
          bad.push(`${n}: ${(e as Error).message}`);
        }
      }
    }, 10);
    const N = 125; // ~5 s at 25 fps
    for (let i = 0; i < N; i++) {
      c.write(F(i * 3600, i % 25 === 0, [nal()]));
      await new Promise((r) => setTimeout(r, 40));
      if (bad.length) { stop = true; break; }
    }
    clearInterval(poll);
    c.end();
    await socketClosed(c);
    if (stop) { assert.fail(`named file was not a finished segment: ${bad.join('; ')}`); }
    assert.deepEqual(bad, []);
    const files = await waitFor(() => listSegments(s.dir, 'live'), (v) => v.length >= 3);
    const cfg: Cfg = { width: 640, height: 480, sps: SPS, pps: PPS, epoch: EPOCH };
    verifyAll(s.dir, 'live', files.map(() => cfg), segmentFrames(
      Array.from({ length: N }, (_, i) => ({ pts: i * 3600, key: i % 25 === 0, data: au(nal()) })),
    ));
  } finally { await s.close(); }
});
