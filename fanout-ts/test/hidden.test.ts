// Tests written the way ordinary client libraries use the service: raw HTTP
// handshakes with multi-token Connection headers (browsers, Python websockets),
// close handshakes checked against /stats, stalled connections, and the exact
// method/path matrix.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { createHash, randomBytes } from 'node:crypto';
import { withServer, rawHTTP, publish, sleep, RawWS, OP } from './helpers.ts';

const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

function acceptOf(key: string): string {
  return createHash('sha1').update(`${key}${GUID}`, 'utf8').digest('base64');
}

function handshake(key: string, connection = 'keep-alive, Upgrade'): string {
  return (
    'GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\n' +
    `Connection: ${connection}\r\nSec-WebSocket-Key: ${key}\r\nSec-WebSocket-Version: 13\r\n\r\n`
  );
}

async function statsClients(port: number): Promise<number> {
  const res = await fetch(`http://127.0.0.1:${port}/stats`);
  const body: any = await res.json();
  return body.clients;
}

test('python-style handshake (Connection: keep-alive, Upgrade) gets 101 with the right accept', async () => {
  await withServer(async (port) => {
    const key = randomBytes(16).toString('base64');
    const resp = await rawHTTP(port, handshake(key));
    assert.match(resp.split('\r\n')[0], /^HTTP\/1\.1 101/, `status line: ${resp.split('\r\n')[0]}`);
    const m = /sec-websocket-accept: (\S+)/i.exec(resp);
    assert.ok(m !== null, `no accept header in: ${resp}`);
    assert.equal(m[1], acceptOf(key), 'wrong accept key');
  });
});

test('a key without a Z is a valid handshake (no browser-specific key checks)', async () => {
  await withServer(async (port) => {
    const key = 'AAAAAAAAAAAAAAAAAAAAAA=='; // 16 bytes of zero: base64 with no Z
    const resp = await rawHTTP(port, handshake(key));
    assert.match(resp.split('\r\n')[0], /^HTTP\/1\.1 101/);
    const m = /sec-websocket-accept: (\S+)/i.exec(resp);
    assert.ok(m !== null, `no accept header in: ${resp}`);
    assert.equal(m[1], acceptOf(key), 'wrong accept key');
  });
});

test('each broken handshake header is answered with 400', async () => {
  await withServer(async (port) => {
    const full = [
      'GET /ws HTTP/1.1',
      'Host: 127.0.0.1',
      'Upgrade: websocket',
      'Connection: Upgrade',
      `Sec-WebSocket-Key: ${randomBytes(16).toString('base64')}`,
      'Sec-WebSocket-Version: 13',
    ];
    for (const drop of ['Upgrade: websocket', 'Connection: Upgrade', 'Sec-WebSocket-Version: 13', 'Sec-WebSocket-Key: ']) {
      const req = full.filter((h) => (drop.endsWith(': ') ? !h.startsWith(drop) : h !== drop)).join('\r\n');
      const resp = await rawHTTP(port, `${req}\r\n\r\n`);
      assert.match(resp.split('\r\n')[0], / 400/, `missing [${drop}] -> ${resp.split('\r\n')[0]}`);
    }
    const v8 = await rawHTTP(
      port,
      `GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ${randomBytes(16).toString('base64')}\r\nSec-WebSocket-Version: 8\r\n\r\n`,
    );
    assert.match(v8.split('\r\n')[0], / 400/, 'version 8 must be 400');
    const plain = await rawHTTP(port, 'GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n');
    assert.match(plain.split('\r\n')[0], / 400/, 'plain GET /ws must be 400');
  });
});

test('POST /ws is 405, as a plain request and as an attempted upgrade', async () => {
  await withServer(async (port) => {
    const res = await fetch(`http://127.0.0.1:${port}/ws`, { method: 'POST', body: '{}' });
    assert.equal(res.status, 405);
    const raw = await rawHTTP(
      port,
      'POST /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: abc\r\nSec-WebSocket-Version: 13\r\n\r\n',
    );
    assert.match(raw.split('\r\n')[0], / 405/);
  });
});

test('a close with code 1000 is answered with 1000 and stats reach 0 within 2 s', async () => {
  await withServer(async (port) => {
    const r = await RawWS.connect(port, { connection: 'keep-alive, Upgrade' });
    await r.next(); // hello
    r.close(1000, '');
    assert.equal(await r.expectClose(), 1000);
    const start = Date.now();
    for (;;) {
      if ((await statsClients(port)) === 0) break;
      assert.ok(Date.now() - start < 2000, 'clients did not reach 0 within 2 s');
      await sleep(50);
    }
    r.destroy();
  });
});

test('an empty close frame closes the connection and stats reach 0 within 2 s', async () => {
  await withServer(async (port) => {
    const r = await RawWS.connect(port, { connection: 'keep-alive, Upgrade' });
    await r.next(); // hello
    r.send(OP.CLOSE, Buffer.alloc(0)); // no payload: no status code
    await r.expectClose(); // the server must answer the close handshake
    const died = await new Promise<string>((res) => {
      const t = setTimeout(() => res('timeout'), 2000);
      const done = (how: string): void => {
        clearTimeout(t);
        res(how);
      };
      r.socket.once('end', () => done('end'));
      r.socket.once('close', () => done('close'));
      r.socket.once('error', () => done('error'));
    });
    assert.notEqual(died, 'timeout', 'the server did not close the connection');
    const start = Date.now();
    for (;;) {
      if ((await statsClients(port)) === 0) break;
      assert.ok(Date.now() - start < 2000, 'clients did not reach 0 within 2 s');
      await sleep(50);
    }
    r.destroy();
  });
});

test('stalled connections are all closed and hold up nothing', async () => {
  await withServer(async (port) => {
    const socks: net.Socket[] = [];
    const closed = new Set<number>();
    for (let i = 0; i < 90; i += 1) {
      const sock = net.createConnection({ port, host: '127.0.0.1' });
      socks.push(sock);
      sock.on('end', () => closed.add(i));
      sock.on('close', () => closed.add(i));
      sock.on('error', () => closed.add(i));
      await new Promise<void>((res) => sock.once('connect', () => res()));
      if (i >= 30 && i < 60) {
        sock.write('GET /ws HTTP/1.1\r\nHost');
      } else if (i >= 60) {
        sock.write('POST /publish HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 90\r\n\r\n{');
      }
      // The first 30 send nothing at all.
    }
    const t0 = Date.now();
    const r = await publish(port, 'stall', 'x');
    const dt = Date.now() - t0;
    assert.equal(r.status, 200);
    assert.equal(r.body.n, 1);
    assert.ok(dt <= 1000, `publish took ${dt}ms with 90 stalled connections`);
    const deadline = Date.now() + 14000;
    while (closed.size < 90 && Date.now() < deadline) await sleep(100);
    const got = closed.size;
    for (const sock of socks) sock.destroy();
    assert.equal(got, 90, `closed: got ${got}, want 90`);
  });
});
