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

test('sink sends H and C before the first frame, and C again on config change', async (t) => {
  const srv = sinkServer();
  await listen(srv.server);
  const sink = new RecorderSink('cam-1', { host: '127.0.0.1', port: srv.port });
  t.after(() => {
    sink.close();
    srv.server.close();
  });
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

test('first frame on a connection must be a keyframe', async (t) => {
  const srv = sinkServer();
  await listen(srv.server);
  const sink = new RecorderSink('cam-1', { host: '127.0.0.1', port: srv.port });
  t.after(() => {
    sink.close();
    srv.server.close();
  });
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

test('slow recorder: >8 MB queued drops frames until a keyframe fits', async (t) => {
  // Server accepts but keeps the socket unread: the queue grows.
  const peer: { s: net.Socket | null } = { s: null };
  let socketUp: () => void = () => {};
  const socketAccepted = new Promise<void>((res) => {
    socketUp = res;
  });
  const server = net.createServer((s) => {
    peer.s = s;
    s.pause();
    socketUp();
  });
  await listen(server);
  const sink = new RecorderSink('cam-1', { host: '127.0.0.1', port: (server.address() as { port: number }).port });
  t.after(() => {
    sink.close();
    peer.s?.destroy();
    server.close();
  });
  sink.setEpoch(1);
  sink.setDims(16, 16);
  sink.setConfig(Buffer.from([1]), Buffer.from([2]));
  const big = Buffer.alloc(300 * 1024, 7);
  assert.equal(sink.sendFrame(true, 0, [big]), true);
  let i = 1;
  for (; sink.waitingBytes() <= 8 * 1024 * 1024 && i < 300; i++) {
    sink.sendFrame(i % 50 === 0, i * 3600, [big]);
  }
  assert.ok(i < 300, 'the queue grew past 8 MB');
  // Over the limit: frames are dropped (queued and incoming).
  assert.equal(sink.sendFrame(false, 1000, [big]), false);
  const over = sink.waitingBytes();
  // The recorder starts consuming: now a keyframe fits. The handshake only
  // runs once the event loop turns, so wait for the accept before draining.
  await socketAccepted;
  peer.s?.on('data', () => {});
  peer.s?.resume();
  let w = 0;
  for (; w < 300 && sink.waitingBytes() > 8 * 1024 * 1024; w++) {
    await new Promise((res) => setTimeout(res, 20));
  }
  process.stdout.write(`[diag] over-limit=${over} drained=${sink.waitingBytes()} after=${w * 20}ms\n`);
  assert.ok(sink.waitingBytes() <= 8 * 1024 * 1024, `the recorder drained below the limit (${sink.waitingBytes()})`);
  assert.equal(sink.sendFrame(false, 1001, [big]), false, 'non-key frames wait for a keyframe');
  assert.equal(sink.sendFrame(true, 1002, [big]), true, 'a keyframe that fits is passed');
  assert.equal(sink.sendFrame(false, 1003, [big]), true, 'after a passing keyframe, frames pass again');
});
