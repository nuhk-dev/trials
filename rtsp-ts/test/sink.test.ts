import test from 'node:test';
import assert from 'node:assert/strict';
import { SinkClient } from '../src/sink.ts';
import { makeSps, makePps, nalSingle } from './helpers.ts';
import { startRecorder, decode, waitFor, type Recorder } from './recorder.ts';

const spsA = makeSps({ profile: 66, widthInMbs: 20, heightInMapUnits: 15 }); // 320x240
const spsB = makeSps({ profile: 66, widthInMbs: 22, heightInMapUnits: 9 }); // 352x144
const pps = makePps();
const pps2 = Buffer.from([0x68, 0x01, 0x02]);

function keyFrame(): { pts: number; nals: Buffer[]; isKey: boolean } {
  return { pts: 0, nals: [nalSingle(5, 0x55, 30)], isKey: true };
}

test('H, then C, then F on the first frame; a non-key first frame is dropped', async () => {
  const rec: Recorder = await startRecorder();
  const sink = new SinkClient('cam9', '127.0.0.1', rec.port);
  sink.open();
  try {
    sink.setEpoch(12345);
    sink.provideConfig(spsA, pps);
    sink.pushFrame({ pts: 100, nals: [nalSingle(1, 9, 10)], isKey: false }); // dropped: not a keyframe
    await waitFor(() => rec.conns.length === 1 && rec.conns[0].msgs.length === 0, 1500, 'connection');
    sink.pushFrame({ pts: 3600, nals: [nalSingle(5, 0x55, 30)], isKey: true });
    await waitFor(() => rec.conns[0].msgs.length >= 3, 1500, 'H, C, F');
    sink.pushFrame({ pts: 7200, nals: [nalSingle(1, 9, 10)], isKey: false });
    await waitFor(() => rec.conns[0].msgs.length >= 4, 1500, 'second F');

    const h = decode(rec.conns[0].msgs[0]);
    assert.deepEqual(h, { type: 'H', camera: 'cam9', epoch: 12345, width: 320, height: 240 });
    const c = decode(rec.conns[0].msgs[1]);
    assert.equal(c.type, 'C');
    if (c.type === 'C') {
      assert.deepEqual(c.sps, spsA);
      assert.deepEqual(c.pps, pps);
    }
    const f1 = decode(rec.conns[0].msgs[2]);
    assert.equal(f1.type, 'F');
    if (f1.type === 'F') {
      assert.equal(f1.key, true);
      assert.equal(f1.pts, 3600);
      assert.equal(f1.nals.length, 1);
    }
    const f2 = decode(rec.conns[0].msgs[3]);
    if (f2.type === 'F') assert.equal(f2.key, false);
  } finally {
    sink.end();
    await rec.close();
  }
});

test('a config change sends C before the next frame', async () => {
  const rec = await startRecorder();
  const sink = new SinkClient('c', '127.0.0.1', rec.port);
  sink.open();
  try {
    sink.setEpoch(1);
    sink.provideConfig(spsA, pps);
    sink.pushFrame(keyFrame());
    await waitFor(() => rec.conns[0]?.msgs.length === 3, 1500, 'first batch');
    sink.provideConfig(null, pps2);
    sink.pushFrame(keyFrame());
    try {
      await waitFor(() => rec.conns[0].msgs.length === 5, 1500, 'C + F');
    } catch (e) {
      const got = rec.conns.map((c) => `[${c.msgs.map((m) => m.type).join(',')}]`).join(' ');
      throw new Error(`${(e as Error).message}: conns=${got} pending=${sink.pending()}`);
    }
    const c2 = decode(rec.conns[0].msgs[3]);
    assert.equal(c2.type, 'C');
    if (c2.type === 'C') assert.deepEqual(c2.pps, pps2);
  } finally {
    sink.end();
    await rec.close();
  }
});

test('a size change closes the connection and restarts with H on a new one', async () => {
  const rec = await startRecorder();
  const sink = new SinkClient('c', '127.0.0.1', rec.port);
  sink.open();
  try {
    sink.setEpoch(7);
    sink.provideConfig(spsA, pps);
    sink.pushFrame(keyFrame());
    await waitFor(() => rec.conns[0]?.msgs.length === 3, 1500, 'first connection');
    sink.provideConfig(spsB, null);
    await waitFor(() => rec.conns.length === 2, 1500, 'new connection');
    await waitFor(() => rec.conns[0].closed, 1500, 'old connection closed');
    sink.pushFrame(keyFrame());
    await waitFor(() => rec.conns[1].msgs.length >= 3, 1500, 'H, C, F on new connection');
    const h2 = decode(rec.conns[1].msgs[0]);
    assert.equal(h2.type, 'H');
    if (h2.type === 'H') {
      assert.equal(h2.width, 352);
      assert.equal(h2.height, 144);
    }
    assert.equal(rec.conns[1].msgs[1].type, 'C');
    assert.equal(rec.conns[1].msgs[2].type, 'F');
  } finally {
    sink.end();
    await rec.close();
  }
});

test('overflow drops frames until a keyframe that fits', async () => {
  const maxQueue = 4096;
  const sink = new SinkClient('c', '127.0.0.1', 1, maxQueue); // nothing listens
  try {
    sink.setEpoch(1);
    sink.provideConfig(spsA, pps);
    const key50 = { pts: 0, nals: [nalSingle(5, 5, 50)], isKey: true };
    sink.pushFrame(key50);
    const pmsg = { pts: 0, nals: [nalSingle(1, 1, 400)], isKey: false };
    for (let i = 0; i < 40; i++) sink.pushFrame(pmsg);
    assert.ok(sink.pending() <= maxQueue, `pending ${sink.pending()} should stay at or under the cap`);
    // after an overflow only a keyframe can resume the stream
    const pAfterOverflow = sink.pending();
    sink.pushFrame(pmsg);
    sink.pushFrame(pmsg);
    assert.equal(sink.pending(), pAfterOverflow, 'P frames after an overflow are dropped');
    sink.pushFrame(key50);
    assert.ok(sink.pending() > pAfterOverflow, 'the next keyframe fits');
    // a keyframe that cannot fit is dropped as well
    sink.pushFrame({ pts: 0, nals: [nalSingle(5, 5, maxQueue * 2)], isKey: true });
    assert.equal(sink.pending(), 0);
    sink.pushFrame(key50);
    assert.ok(sink.pending() > 0);
  } finally {
    sink.end();
  }
});

test('end closes the recorder connection quickly after flushing', async () => {
  const rec = await startRecorder();
  const sink = new SinkClient('c', '127.0.0.1', rec.port);
  sink.open();
  try {
    sink.setEpoch(1);
    sink.provideConfig(spsA, pps);
    sink.pushFrame(keyFrame());
    await waitFor(() => rec.conns[0]?.msgs.length === 3, 1500, 'messages');
    const t0 = Date.now();
    sink.end();
    await waitFor(() => rec.conns[0].closed, 1100, 'close');
    assert.ok(Date.now() - t0 <= 1100);
  } finally {
    sink.end();
    await rec.close();
  }
});
