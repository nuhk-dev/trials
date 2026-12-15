import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { RecorderSink, encodeH, encodeC, encodeF } from '../src/sink.ts';

function parseSinkMessages(buf: Buffer): { type: string; body: Buffer }[] {
  const out: { type: string; body: Buffer }[] = [];
  let off = 0;
  while (off + 5 <= buf.length) {
    const len = buf.readUInt32BE(off + 1);
    if (off + 5 + len > buf.length) break;
    out.push({ type: String.fromCharCode(buf[off]), body: buf.subarray(off + 5, off + 5 + len) });
    off += 5 + len;
  }
  return out;
}

test('encodeH bytes', () => {
  const m = encodeH('cam-1', 1700000000000, 640, 480);
  const [msg] = parseSinkMessages(m);
  assert.equal(msg?.type, 'H');
  assert.deepEqual(JSON.parse(msg?.body.toString() ?? ''), {
    camera: 'cam-1',
    epoch: 1700000000000,
    width: 640,
    height: 480,
  });
});

test('encodeC bytes', () => {
  const m = encodeC(Buffer.from([1, 2]), Buffer.from([3]));
  const [msg] = parseSinkMessages(m);
  assert.equal(msg?.type, 'C');
  assert.deepEqual(msg?.body, Buffer.from([0x00, 0x02, 1, 2, 0x00, 0x01, 3]));
});

test('encodeF bytes', () => {
  const m = encodeF(true, 4294967296, [Buffer.from([1, 2, 3])]);
  const [msg] = parseSinkMessages(m);
  assert.equal(msg?.type, 'F');
  const expected = Buffer.alloc(9 + 7);
  expected[0] = 1;
  expected.writeBigUInt64BE(4294967296n, 1);
  expected.writeUInt32BE(3, 9);
  expected[13] = 1;
  expected[14] = 2;
  expected[15] = 3;
  assert.deepEqual(msg?.body, expected);
});

function sinkServer(): { port: number; received: () => Buffer; server: net.Server } {
  let chunks: Buffer[] = [];
  const server = net.createServer((s) => {
    s.on('data', (d) => chunks.push(d));
  });
  const address = () => server.address() as { port: number };
  return {
    get port() {
      return address().port;
    },
    received: () => Buffer.concat(chunks),
    server,
  };
}

function listen(server: net.Server): Promise<void> {
  return new Promise((res) => server.listen(0, '127.0.0.1', res));
}

test('sink sends H and C before the first frame, and C again on config change', async () => {
  const srv = sinkServer();
  await listen(srv.server);
  const sink = new RecorderSink('cam-1', { host: '127.0.0.1', port: srv.port });
  sink.setEpoch(1700000000000);
  sink.setDims(640, 480);
  sink.setConfig(Buffer.from([1]), Buffer.from([2]));
  assert.equal(sink.sendFrame(true, 0, [Buffer.from([5])]), true);
  assert.equal(sink.sendFrame(false, 3600, [Buffer.from([6])]), true);
  sink.setConfig(Buffer.from([9]), Buffer.from([2]));
  assert.equal(sink.sendFrame(false, 7200, [Buffer.from([7])]), true);
  await new Promise((res) => setTimeout(res, 300));
  const msgs = parseSinkMessages(srv.received());
  sink.close();
  srv.server.close();
  assert.deepEqual(msgs.map((m) => m.type), ['H', 'C', 'F', 'F', 'C', 'F']);
});

test('first frame on a connection must be a keyframe', async () => {
  const srv = sinkServer();
  await listen(srv.server);
  const sink = new RecorderSink('cam-1', { host: '127.0.0.1', port: srv.port });
  sink.setEpoch(1);
  sink.setDims(16, 16);
  sink.setConfig(Buffer.from([1]), Buffer.from([2]));
  assert.equal(sink.sendFrame(false, 0, [Buffer.from([5])]), false);
  assert.equal(sink.sendFrame(true, 10, [Buffer.from([5])]), true);
  await new Promise((res) => setTimeout(res, 300));
  const msgs = parseSinkMessages(srv.received());
  sink.close();
  srv.server.close();
  assert.deepEqual(msgs.map((m) => m.type), ['H', 'C', 'F']);
});

test('slow recorder: >8 MB queued drops frames until a keyframe fits', async () => {
  // Server accepts but keeps the socket paused: the queue grows.
  const peer: { s: net.Socket | null } = { s: null };
  const server = net.createServer((s) => {
    peer.s = s;
    s.pause();
  });
  await listen(server);
  const sink = new RecorderSink('cam-1', { host: '127.0.0.1', port: (server.address() as { port: number }).port });
  sink.setEpoch(1);
  sink.setDims(16, 16);
  sink.setConfig(Buffer.from([1]), Buffer.from([2]));
  // 1 MB frames: the kernel + node write buffers absorb a few, then "waiting"
  // (queued + inflight) crosses 8 MB and frames are dropped.
  const big = Buffer.alloc(1024 * 1024, 7);
  try {
    assert.equal(sink.sendFrame(true, 0, [big]), true);
    let dropped = false;
    for (let i = 1; i < 200 && !dropped; i++) {
      // Pump must get event-loop time to push queued bytes into the socket.
      await new Promise((res) => setTimeout(res, 2));
      dropped = sink.sendFrame(i % 25 === 0, i * 3600, [big]) === false;
    }
    assert.ok(dropped, 'frames are dropped past the 8 MB limit');
    assert.ok(
      sink.waitingBytes() <= 8 * 1024 * 1024 + 1024 * 1024,
      `memory stays bounded (waiting=${sink.waitingBytes()})`,
    );
    // The recorder starts consuming: the limit frees up and a keyframe fits.
    peer.s?.on('data', () => {});
    peer.s?.resume();
    for (let w = 0; w < 500 && sink.waitingBytes() > 6 * 1024 * 1024; w++) {
      await new Promise((res) => setTimeout(res, 20));
    }
    assert.ok(
      sink.waitingBytes() <= 6 * 1024 * 1024,
      `the recorder drained well below the limit (waiting=${sink.waitingBytes()})`,
    );
    const small = Buffer.alloc(1024, 9);
    assert.equal(sink.sendFrame(false, 1001, [small]), false, 'non-key frames wait for a keyframe');
    assert.equal(sink.sendFrame(true, 1002, [small]), true, 'a keyframe that fits is passed');
    assert.equal(sink.sendFrame(false, 1003, [small]), true, 'after a passing keyframe, frames pass again');
  } finally {
    sink.close();
    peer.s?.destroy();
    server.close();
  }
});
