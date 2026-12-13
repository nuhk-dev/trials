import { test } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { spawnApp, freePort, finished, connectClient, Client, wsConnect } from './helpers.ts';

test('SIGTERM closes every websocket with 1001 and exits 0 within 3s', async () => {
  const port = await freePort();
  const child = await spawnApp(port);
  const c1 = new Client(await wsConnect(`ws://127.0.0.1:${port}/ws`));
  const c2 = new Client(await wsConnect(`ws://127.0.0.1:${port}/ws`));
  await c1.expect((m) => typeof m.hello === 'string');
  await c2.expect((m) => typeof m.hello === 'string');
  const t0 = Date.now();
  child.kill('SIGTERM');
  assert.equal((await c1.waitClose(3000)).code, 1001);
  assert.equal((await c2.waitClose(3000)).code, 1001);
  const exit = await finished(child);
  const dt = Date.now() - t0;
  assert.equal(exit.code, 0, `exit code ${exit.code} signal ${exit.signal}`);
  assert.ok(dt <= 3000, `exited after ${dt}ms`);
});

test('the epoch is stable inside a process and differs after a restart', async () => {
  const p1 = await freePort();
  const a = await spawnApp(p1);
  const c1 = await connectClient(p1);
  const c2 = await connectClient(p1);
  const e1 = c1.all[0].hello;
  assert.equal(e1, c2.all[0].hello);
  assert.ok(typeof e1 === 'string' && e1.length >= 8);
  c1.ws.close();
  c2.ws.close();
  a.kill('SIGKILL');
  await finished(a);

  const p2 = await freePort();
  const b = await spawnApp(p2);
  const c3 = await connectClient(p2);
  assert.notEqual(c3.all[0].hello, e1);
  c3.ws.close();
  b.kill('SIGKILL');
  await finished(b);
});

test('a plain HTTP request to the running process works, and a stalled request dies', async () => {
  const port = await freePort();
  const child = await spawnApp(port);
  const res = await fetch(`http://127.0.0.1:${port}/stats`);
  assert.equal(res.status, 200);
  // Open a socket that starts a request and never finishes it.
  const sock = net.createConnection({ port, host: '127.0.0.1' });
  await new Promise<void>((r) => sock.once('connect', () => r()));
  sock.write('POST /publish HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 1000\r\n\r\npartial');
  const died = await new Promise<boolean>((res2) => {
    const t = setTimeout(() => res2(false), 12000);
    sock.once('close', () => {
      clearTimeout(t);
      res2(true);
    });
    sock.on('error', () => {
      /* ECONNRESET is how a killed socket usually shows */
    });
  });
  assert.ok(died, 'the stalled connection was not closed');
  sock.destroy();
  child.kill('SIGKILL');
  await finished(child);
});
