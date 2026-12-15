import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  serve, connect, send, socketClosed, waitFor, listSegments, listAll,
  H, C, F, rawMsg, EPOCH, SPS, PPS, installServerCleanup,
} from './helper.ts';
import { topBoxes, parseMoof } from '../app.ts';

installServerCleanup();

test('happy path: segment on close, named within 1 s', async () => {
  const s = await serve();
  const c = await connect(s.port);
  await send(c, H('cam-a'), C(), F(0, true), F(3600, false), F(7200, false));
  c.end();
  const files = await waitFor(() => listSegments(s.dir, 'cam-a'), (v) => v.length === 1);
  assert.equal(files[0], `${EPOCH}-120.mp4`);
  const noTemps = await waitFor(() => listAll(s.dir, 'cam-a'), (v) => v.length === 1);
  assert.deepEqual(noTemps, [`${EPOCH}-120.mp4`]);
  await s.close();
});

test('frames before the first keyframe are not recorded', async () => {
  const s = await serve();
  const c = await connect(s.port);
  await send(c, H('cam-b'), C(), F(0, false), F(3600, false), F(7200, true), F(10800, false));
  c.end();
  const files = await waitFor(() => listSegments(s.dir, 'cam-b'), (v) => v.length === 1);
  // first recorded PTS 7200: start = epoch + 80
  assert.equal(files[0], `${EPOCH + 80}-80.mp4`);
  const buf = fs.readFileSync(path.join(s.dir, 'cam-b', files[0]));
  const moofs = topBoxes(buf).filter((b) => b.type === 'moof');
  assert.equal(moofs.length, 2);
  await s.close();
});

test('segment ends at the first keyframe >= 2 s after the first PTS', async () => {
  const s = await serve();
  const c = await connect(s.port);
  await send(
    c, H('cam-c'), C(),
    F(0, true), F(3600, false),
    F(176400, false),           // keyframe at 1.96 s: same segment
    F(180000, true),            // keyframe at 2 s: ends segment before it
    F(183600, false),
  );
  c.end();
  const files = await waitFor(() => listSegments(s.dir, 'cam-c'), (v) => v.length === 2);
  // seg1: pts 0, 3600, 176400; last sample dur = gap to the arriving cut
  // frame = 180000-176400 = 3600; end = 180000 -> 2000 ms
  assert.deepEqual(files, [`${EPOCH}-2000.mp4`, `${EPOCH + 2000}-80.mp4`]);
  await s.close();
});

test('PTS jump ends the segment before the frame', async () => {
  const s = await serve();
  const c = await connect(s.port);
  await send(
    c, H('cam-d'), C(),
    F(0, true), F(3600, false),
    F(455000, true),  // > 5 s after the previous frame
  );
  c.end();
  const files = await waitFor(() => listSegments(s.dir, 'cam-d'), (v) => v.length === 2);
  // last sample dur = gap to the arriving frame: 455000-3600 = 451400;
  // end = 3600 + 451400 = 455000 ticks = 5055 ms
  assert.equal(files[0], `${EPOCH}-5055.mp4`);
  assert.equal(files[1], `${EPOCH + 5055}-40.mp4`);
  await s.close();
});

test('non-keyframe after a PTS jump is dropped until a keyframe', async () => {
  const s = await serve();
  const c = await connect(s.port);
  await send(
    c, H('cam-e'), C(),
    F(0, true), F(3600, false),
    F(3600, false),   // not greater: ends segment; not a keyframe: dropped
    F(4000, false),   // no active segment: dropped
    F(8000, true),    // starts a new segment
  );
  c.end();
  const files = await waitFor(() => listSegments(s.dir, 'cam-e'), (v) => v.length === 2);
  assert.equal(files[0], `${EPOCH}-80.mp4`);
  assert.equal(files[1], `${EPOCH + 88}-40.mp4`);
  await s.close();
});

test('60 s cap ends a segment before a non-keyframe', async () => {
  const s = await serve();
  const c = await connect(s.port);
  await send(
    c, H('cam-f'), C(),
    F(0, true), F(5400000, false),
  );
  c.end();
  const files = await waitFor(() => listSegments(s.dir, 'cam-f'), (v) => v.length === 1);
  // 60 s cut: last sample dur = gap to the arriving frame (5400000 ticks)
  assert.equal(files[0], `${EPOCH}-60000.mp4`);
  assert.deepEqual(listSegments(s.dir, 'cam-f'), [`${EPOCH}-60000.mp4`]);
  await s.close();
});

test('configuration change ends the segment; frames until next keyframe dropped', async () => {
  const s = await serve();
  const c = await connect(s.port);
  const SPS2 = Buffer.from([0x67, 0x42, 0x80, 0x1e, 0xab, 0x40]);
  await send(
    c, H('cam-g'), C(),
    F(0, true), F(3600, false),
    C(SPS2),            // change: ends the segment
    F(7200, false),     // dropped (no keyframe yet)
    F(10800, true),     // new segment with the new config
  );
  c.end();
  const files = await waitFor(() => listSegments(s.dir, 'cam-g'), (v) => v.length === 2);
  assert.deepEqual(files, [`${EPOCH}-80.mp4`, `${EPOCH + 120}-40.mp4`]);
  const buf2 = fs.readFileSync(path.join(s.dir, 'cam-g', files[1]));
  assert.ok(buf2.includes(SPS2), 'new SPS is in the new segment avcC');
  const buf1 = fs.readFileSync(path.join(s.dir, 'cam-g', files[0]));
  assert.ok(buf1.includes(SPS), 'old SPS is in the old segment avcC');
  await s.close();
});

test('re-sending the same configuration changes nothing', async () => {
  const s = await serve();
  const c = await connect(s.port);
  await send(c, H('cam-h'), C(), F(0, true), C(), C(), F(3600, false));
  c.end();
  const files = await waitFor(() => listSegments(s.dir, 'cam-h'), (v) => v.length === 1);
  assert.equal(files[0], `${EPOCH}-80.mp4`);
  await s.close();
});

test('takeover ends the old connection and keeps its segment', async () => {
  const s = await serve();
  const c1 = await connect(s.port);
  await send(c1, H('cam-i'), C(), F(0, true), F(3600, false));
  const c2 = await connect(s.port);
  const closed = socketClosed(c1);
  await send(c2, H('cam-i'), C(), F(1000000, true));
  await closed;
  const files = await waitFor(() => listSegments(s.dir, 'cam-i'), (v) => v.length === 1);
  assert.equal(files[0], `${EPOCH}-80.mp4`);
  c2.end();
  const files2 = await waitFor(() => listSegments(s.dir, 'cam-i'), (v) => v.length === 2);
  assert.equal(files2[1], `${EPOCH + 11111}-40.mp4`);
  await s.close();
});

test('protocol violations close the connection, data kept', async () => {
  const s = await serve();

  const c1 = await connect(s.port);
  await send(c1, H('cam-j'), C(), F(0, true), rawMsg('Z'.charCodeAt(0), Buffer.from('hi')));
  await socketClosed(c1);
  const f1 = await waitFor(() => listSegments(s.dir, 'cam-j'), (v) => v.length === 1);
  assert.equal(f1[0], `${EPOCH}-40.mp4`);

  const c2 = await connect(s.port);
  await send(c2, H('cam-j'), C(), F(0, true), H('cam-j'));
  await socketClosed(c2);

  const c3 = await connect(s.port);
  await send(c3, H('cam-j'), F(0, true)); // frame before configuration
  await socketClosed(c3);

  const c4 = await connect(s.port);
  await send(c4, F(0, true)); // frame before hello
  await socketClosed(c4);

  const c5 = await connect(s.port);
  await send(c5, H('cam-j'), C(), F(0, true, [Buffer.alloc(0)])); // empty NAL
  await socketClosed(c5);

  const c6 = await connect(s.port);
  await send(c6, H('cam-j'), C(), Buffer.concat([F(0, true), Buffer.from([0x46, 0, 0, 0, 1])])); // truncated
  c6.end();
  await socketClosed(c6);

  // all six closed; cam-j keeps its segments and has no temps
  const all = await waitFor(() => listAll(s.dir, 'cam-j'), (v) => v.every((n) => !n.startsWith('.')));
  assert.ok(all.every((n) => n.endsWith('.mp4')));
  await s.close();
});

test('bad hello and oversized body close the connection', async () => {
  const s = await serve();
  const c1 = await connect(s.port);
  await send(c1, H('Bad Name'));
  await socketClosed(c1);
  const c2 = await connect(s.port);
  await send(c2, Buffer.concat([Buffer.from([0x48]), (() => { const b = Buffer.alloc(4); b.writeUInt32BE(5 * 1024 * 1024); return b; })()]));
  await socketClosed(c2);
  await s.close();
});

test('frames split across TCP writes are parsed', async () => {
  const s = await serve();
  const c = await connect(s.port);
  const all = Buffer.concat([H('cam-k'), C(), F(0, true), F(3600, false), F(7200, false)]);
  for (let i = 0; i < all.length; i += 7) {
    c.write(all.subarray(i, Math.min(i + 7, all.length)));
  }
  await new Promise((r) => setTimeout(r, 100));
  c.end();
  const files = await waitFor(() => listSegments(s.dir, 'cam-k'), (v) => v.length === 1);
  assert.equal(files[0], `${EPOCH}-120.mp4`);
  await s.close();
});

test('one connection failure never affects another', async () => {
  const s = await serve();
  const good = await connect(s.port);
  await send(good, H('cam-good'), C(), F(0, true));
  const bad = await connect(s.port);
  await send(bad, H('cam-bad'), Buffer.from([0x58, 0, 0, 0, 0])); // unknown type
  await socketClosed(bad);
  await send(good, F(3600, false));
  good.end();
  const files = await waitFor(() => listSegments(s.dir, 'cam-good'), (v) => v.length === 1);
  assert.equal(files[0], `${EPOCH}-80.mp4`);
  await s.close();
});
