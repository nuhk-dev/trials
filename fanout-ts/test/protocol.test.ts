import test from 'node:test';
import assert from 'node:assert/strict';
import { startServer, httpReq, rawRequest, clientFrame, delay, Ws } from './lib.ts';

process.env.FANOUT_DEBUG = '1'; // TEMP DEBUG
import type { Server } from './lib.ts';

async function expectCode(s: Server, make: (w: Ws) => void, code: number, label: string): Promise<void> {
  const w = await Ws.connect(s.port);
  await w.nextJson(); // hello
  make(w);
  const got = await w.expectClose(3000);
  assert.equal(got, code, label + (got === code ? '' : ' | server log: ' + s.log));
}

// Read frames until a pong (ignoring heartbeat pings from the server).
async function expectPong(w: Ws, payload: string): Promise<void> {
  const deadline = Date.now() + 2500;
  for (;;) {
    const f = await w.nextFrame(Math.max(1, deadline - Date.now()));
    if (f.opcode === 0x0a) {
      assert.equal(f.payload.toString(), payload);
      return;
    }
  }
}

test('protocol violations close 1002', async () => {
  const s = await startServer();
  try {
    await expectCode(s, (w) => w.writeRaw(clientFrame(0x01, Buffer.from('{"sub":"a"}'), { mask: false })), 1002, 'unmasked');
    await expectCode(s, (w) => w.writeRaw(clientFrame(0x01, Buffer.from('{"sub":"a"}'), { rsv: 0x40 })), 1002, 'rsv1');
    await expectCode(s, (w) => w.writeRaw(clientFrame(0x03, Buffer.from('x'))), 1002, 'unknown opcode');
    await expectCode(s, (w) => w.sendFrame(0x09, 'x', { fin: false }), 1002, 'fragmented control');
    await expectCode(s, (w) => w.sendFrame(0x09, Buffer.alloc(126)), 1002, 'control over 125');
    await expectCode(s, (w) => w.sendFrame(0x00, Buffer.from('x')), 1002, 'continuation without start');
    await expectCode(s, (w) => {
      w.sendFrame(0x01, Buffer.from('{"su'), { fin: false });
      w.sendFrame(0x01, Buffer.from('b":"a"}'));
    }, 1002, 'text frame mid-fragment');
  } finally {
    s.kill();
  }
});

test('protocol: utf8, binary, size', async () => {
  const s = await startServer();
  try {
    await expectCode(s, (w) => w.sendFrame(0x01, Buffer.from([0xff, 0xfe, 0xfd])), 1007, 'bad utf-8');
    await expectCode(s, (w) => w.sendFrame(0x01, Buffer.from([0x7b, 0xff])), 1007, 'bad utf-8 fragment');
    await expectCode(s, (w) => w.sendFrame(0x02, Buffer.from('bin')), 1003, 'binary message');
    await expectCode(s, (w) => w.sendFrame(0x01, Buffer.alloc(4097, 0x20)), 1009, 'message over 4096');

    // over 4096: closed without waiting for the rest of the body
    const w = await Ws.connect(s.port);
    await w.nextJson();
    const big = clientFrame(0x01, Buffer.alloc(70000, 0x20), { use127: true });
    w.writeRaw(big.subarray(0, 16)); // header + mask key + a few bytes, no rest
    const t0 = Date.now();
    assert.equal(await w.expectClose(2000), 1009, 'huge declared length');
    assert.ok(Date.now() - t0 < 1500, 'should close before the body arrives');
  } finally {
    s.kill();
  }
});

test('protocol: ping echo, close echo, fragmentation with control frames', async () => {
  const s = await startServer();
  try {
    const w = await Ws.connect(s.port);
    await w.nextJson();
    w.sendFrame(0x09, 'hi');
    await expectPong(w, 'hi');

    // fragmented message accepted (the two pieces join to one JSON object)
    w.sendFrame(0x01, Buffer.from('{"sub":"fra'), { fin: false });
    w.sendFrame(0x00, Buffer.from('g"}'));
    let ack: unknown;
    try {
      ack = await w.nextJson(3000);
    } catch (e) {
      assert.fail('no sub ack: ' + (e as Error).message + ' code=' + (e as { code?: number }).code + ' | server log: ' + s.log);
    }
    assert.deepEqual(ack, { sub: 'frag', last: 0 }); // fragments join as one message

    // control frame between fragments
    w.sendFrame(0x01, Buffer.from('{"uns'), { fin: false });
    w.sendFrame(0x09, 'mid');
    await expectPong(w, 'mid'); // pong came between the fragments
    w.sendFrame(0x00, Buffer.from('ub":"fr"}'));
    assert.deepEqual(await w.nextJson(), { unsub: 'fr' });

    // close answered with close, then connection ends
    w.sendFrame(0x08, Buffer.from([0x03, 0xe8])); // 1000
    assert.equal(await w.expectClose(2000), 1000);
  } finally {
    s.kill();
  }
});

test('protocol: invalid upgrade requests', async () => {
  const s = await startServer();
  try {
    const base = `Host: 127.0.0.1:${s.port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n`;
    let r = await rawRequest(s.port, `GET /ws HTTP/1.1\r\n${base}Sec-WebSocket-Key: abc\r\nSec-WebSocket-Version: 8\r\n\r\n`);
    assert.match(r, /^HTTP\/1\.1 400/, 'wrong version');
    r = await rawRequest(s.port, `GET /ws HTTP/1.1\r\n${base}Sec-WebSocket-Version: 13\r\n\r\n`);
    assert.match(r, /^HTTP\/1\.1 400/, 'missing key');
    r = await rawRequest(s.port, `GET /ws HTTP/1.1\r\nHost: x\r\nSec-WebSocket-Key: abc\r\nSec-WebSocket-Version: 13\r\n\r\n`);
    assert.match(r, /^HTTP\/1\.1 400/, 'missing upgrade header');
    r = await rawRequest(
      s.port,
      `GET /nope HTTP/1.1\r\n${base}Sec-WebSocket-Key: abc\r\nSec-WebSocket-Version: 13\r\n\r\n`
    );
    assert.match(r, /^HTTP\/1\.1 404/, 'unknown path upgrade');
    // a valid upgrade still works after all those rejects
    const w = await Ws.connect(s.port);
    assert.equal(typeof (await w.nextJson()).hello, 'string');
    assert.equal((await httpReq(s.port, 'GET', '/stats')).json.clients, 1);
    // a plain TCP close (no close frame) must drop the client promptly
    w.destroy();
    await delay(300);
    assert.equal((await httpReq(s.port, 'GET', '/stats')).json.clients, 0);
  } finally {
    s.kill();
  }
});
