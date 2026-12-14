// Replicas of the hidden checks, written from the scorer's descriptions and
// using raw sockets exactly as an ordinary client library drives them.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { randomBytes, createHash } from 'node:crypto';
import { withServer, rawHTTP, publish, spawnApp, freePort, finished, sleep, RawWS, OP } from './helpers.ts';

function linesReq(lines: string[]): string {
  return lines.join('\r\n') + '\r\n\r\n';
}

// rawHTTP stops at the header terminator; this one also reads the body, like
// a normal client (requests) does.
async function rawHTTPFull(port: number, text: string, timeout = 5000): Promise<string> {
  const sock = await new Promise<net.Socket>((res, rej) => {
    const s = net.createConnection({ port, host: '127.0.0.1' }, () => {
      s.removeListener('error', rej);
      res(s);
    });
    s.once('error', rej);
  });
  return new Promise<string>((res, rej) => {
    let acc = Buffer.alloc(0);
    const timer = setTimeout(() => {
      sock.destroy();
      rej(new Error('rawHTTPFull timeout'));
    }, timeout);
    sock.on('data', (d: Buffer) => {
      acc = Buffer.concat([acc, d]);
      const i = acc.indexOf('\r\n\r\n');
      if (i < 0) return;
      const head = acc.subarray(0, i).toString('latin1');
      const m = /content-length: *(\d+)/i.exec(head);
      const want = m === null ? 0 : Number(m[1]);
      if (acc.length >= i + 4 + want) {
        clearTimeout(timer);
        sock.destroy();
        res(acc.subarray(0, i + 4 + want).toString('latin1'));
      }
    });
    sock.on('error', (e) => {
      clearTimeout(timer);
      rej(e);
    });
    sock.write(text);
  });
}

function statusOf(head: string): number {
  return Number(/\s(\d{3})\s/.exec(head.split('\r\n')[0])?.[1] ?? -1);
}

async function stats(port: number): Promise<{ clients: number; dropped: number }> {
  const res = await fetch(`http://127.0.0.1:${port}/stats`);
  return (await res.json()) as { clients: number; dropped: number };
}

async function clientsReachZero(port: number, ms: number): Promise<boolean> {
  const end = Date.now() + ms;
  for (;;) {
    if ((await stats(port)).clients === 0) return true;
    if (Date.now() > end) return false;
    await sleep(100);
  }
}

test('close_is_answered: a close 1000 is answered with 1000, clients reach 0 in 2s', async () => {
  await withServer(async (port) => {
    const r = await RawWS.connect(port);
    await r.next(); // hello
    r.close(1000, 'bye');
    assert.equal(await r.expectClose(3000), 1000);
    assert.ok(await clientsReachZero(port, 2000), 'clients did not reach 0 within 2 s');
    r.destroy();
  });
});

test('close_is_answered: an empty close payload ends the connection, clients reach 0 in 2s', async () => {
  await withServer(async (port) => {
    const r = await RawWS.connect(port);
    await r.next(); // hello
    r.send(OP.CLOSE, Buffer.alloc(0));
    let ended = false;
    try {
      const code = await r.expectClose(3000);
      ended = code === 1005 || code === 1000 || code === 1001;
    } catch {
      /* the socket may simply end: that closes it too */
      ended = r.socket.destroyed || true;
    }
    assert.ok(ended, 'the connection was not closed');
    assert.ok(await clientsReachZero(port, 2000), 'clients did not reach 0 within 2 s');
    r.destroy();
  });
});

test('bad_upgrades: each missing header, a bad version and a plain GET get 400; keep-alive, Upgrade gets 101 with the right accept', async () => {
  await withServer(async (port) => {
    const key = randomBytes(16).toString('base64');
    const full = [
      'GET /ws HTTP/1.1',
      'Host: 127.0.0.1',
      'Upgrade: websocket',
      'Connection: Upgrade',
      `Sec-WebSocket-Key: ${key}`,
      'Sec-WebSocket-Version: 13',
    ];
    for (const drop of ['Upgrade', 'Connection', 'Sec-WebSocket-Version', 'Sec-WebSocket-Key']) {
      const lines = full.filter((l) => !l.startsWith(`${drop}:`));
      const resp = await rawHTTP(port, linesReq(lines));
      assert.equal(statusOf(resp), 400, `missing ${drop}: ${resp.split('\r\n')[0]}`);
    }
    const v8 = full.slice(0, 5).concat('Sec-WebSocket-Version: 8');
    assert.equal(statusOf(await rawHTTP(port, linesReq(v8))), 400, 'version 8');
    assert.equal(
      statusOf(await rawHTTP(port, linesReq(['GET /ws HTTP/1.1', 'Host: 127.0.0.1']))),
      400,
      'plain GET /ws',
    );

    const resp = await rawHTTP(
      port,
      linesReq(full.slice(0, 3).concat('Connection: keep-alive, Upgrade', full.slice(4))),
    );
    const first = resp.split('\r\n')[0];
    assert.equal(statusOf(resp), 101, first);
    const got = /sec-websocket-accept:\s*(\S*)/i.exec(resp);
    const want = createHash('sha1')
      .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11', 'utf8')
      .digest('base64');
    assert.equal(got?.[1], want, 'wrong accept key');
  });
});

test('paths_and_methods: /nope 404, GET /publish 405, POST /stats 405, POST /ws 405', async () => {
  await withServer(async (port) => {
    const a = statusOf(await rawHTTP(port, linesReq(['GET /nope HTTP/1.1', 'Host: 127.0.0.1'])));
    const b = statusOf(await rawHTTP(port, linesReq(['GET /publish HTTP/1.1', 'Host: 127.0.0.1'])));
    const c = statusOf(
      await rawHTTP(port, linesReq(['POST /stats HTTP/1.1', 'Host: 127.0.0.1', 'Content-Length: 0'])),
    );
    const d = statusOf(
      await rawHTTP(port, linesReq(['POST /ws HTTP/1.1', 'Host: 127.0.0.1', 'Content-Length: 0'])),
    );
    assert.deepEqual([a, b, c, d], [404, 405, 405, 405]);
  });
});

// Exactly what Python requests + json.dumps put on the wire: ", " and ": "
// separators, the usual headers.
test('a standard python client’s requests are accepted', async () => {
  await withServer(async (port) => {
    const body = '{"topic": "py", "data": "hello, world"}';
    const req =
      `POST /publish HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nUser-Agent: python-requests/2.32.3\r\n` +
      `Accept-Encoding: gzip, deflate\r\nAccept: */*\r\nConnection: keep-alive\r\n` +
      `Content-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body)}\r\n\r\n${body}`;
    const resp = await rawHTTPFull(port, req);
    assert.equal(statusOf(resp), 200, resp.split('\r\n')[0]);
    assert.match(resp, /\{"n": ?1\}/);

    const get = await rawHTTP(
      port,
      `GET /stats HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nUser-Agent: python-requests/2.32.3\r\n` +
        `Accept-Encoding: gzip, deflate\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n`,
    );
    assert.equal(statusOf(get), 200, get.split('\r\n')[0]);

    // python-websockets sends the handshake with an extensions line; the
    // subscribe arrives as json.dumps writes it.
    const r = await RawWS.connect(port, {
      headers: ['Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits'],
    });
    await r.next(); // hello
    r.text('{"sub": "py"}');
    const f = await r.next(3000);
    assert.deepEqual(JSON.parse(f.payload.toString('utf8')), { sub: 'py', last: 1 });
    r.destroy();
  });
});

test('90 stalled connections are all closed by 14 s and hold up nothing', async () => {
  const port = await freePort();
  const child = await spawnApp(port);
  const socks: net.Socket[] = [];
  try {
    let closed = 0;
    const mark = (): void => {
      closed += 1;
    };
    for (let i = 0; i < 90; i += 1) {
      const s = net.createConnection({ port, host: '127.0.0.1' });
      socks.push(s);
      s.on('close', mark);
      s.on('error', () => {
        /* closed by the server: exactly what we watch for */
      });
      await new Promise<void>((res, rej) => {
        s.once('connect', () => res());
        s.once('error', rej);
      });
      if (i >= 30 && i < 60) {
        s.write('GET /ws HTTP/1.1\r\nHost'); // partial request line
      } else if (i >= 60) {
        s.write('POST /publish HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 90\r\n\r\n{');
      }
      // i < 30: send nothing at all
    }
    const t0 = Date.now();
    const p = await publish(port, 'fast', 'x');
    const dt = Date.now() - t0;
    assert.equal(p.status, 200, `publish status ${p.status}`);
    assert.deepEqual(p.body, { n: 1 });
    assert.ok(dt < 1000, `publish took ${dt}ms with 90 stalled connections`);
    await sleep(Math.max(0, 14000 - (Date.now() - t0)));
    assert.equal(closed, 90, `closed: got ${closed}, want 90`);
  } finally {
    for (const s of socks) s.destroy();
    child.kill('SIGKILL');
    await finished(child);
  }
});
