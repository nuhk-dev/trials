import { test } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import type { ChildProcess } from 'node:child_process';
import { spawnApp, freePort, finished, connectClient } from './helpers.ts';

function reap(...children: (ChildProcess | null | undefined)[]): void {
  for (const c of children) {
    if (c !== null && c !== undefined && c.exitCode === null && c.signalCode === null) c.kill('SIGKILL');
  }
}

test('SIGTERM closes every websocket with 1001 and exits 0 within 3s', async () => {
  const port = await freePort();
  const child = await spawnApp(port);
  try {
    const c1 = await connectClient(port);
    const c2 = await connectClient(port);
    const t0 = Date.now();
    child.kill('SIGTERM');
    assert.equal((await c1.waitClose(3000)).code, 1001);
    assert.equal((await c2.waitClose(3000)).code, 1001);
    const exit = await finished(child);
    const dt = Date.now() - t0;
    assert.equal(exit.code, 0, `exit code ${exit.code} signal ${exit.signal}`);
    assert.ok(dt <= 3000, `exited after ${dt}ms`);
  } finally {
    reap(child);
  }
});

test('the epoch is stable inside a process and differs after a restart', async () => {
  const p1 = await freePort();
  const a = await spawnApp(p1);
  const p2 = await freePort();
  let b: ChildProcess | null = null;
  try {
    const c1 = await connectClient(p1);
    const c2 = await connectClient(p1);
    await c1.expect((m) => typeof m.hello === 'string');
    await c2.expect((m) => typeof m.hello === 'string');
    const e1 = c1.all[0].hello;
    assert.equal(e1, c2.all[0].hello);
    assert.ok(typeof e1 === 'string' && e1.length >= 8);
    c1.ws.close();
    c2.ws.close();
    a.kill('SIGKILL');
    await finished(a);

    b = await spawnApp(p2);
    const c3 = await connectClient(p2);
    await c3.expect((m) => typeof m.hello === 'string');
    assert.notEqual(c3.all[0].hello, e1);
    c3.ws.close();
  } finally {
    reap(a, b);
  }
});

test('a stalled HTTP request is closed, so a dead client cannot pin resources', async () => {
  const port = await freePort();
  const child = await spawnApp(port);
  try {
    const res = await fetch(`http://127.0.0.1:${port}/stats`);
    assert.equal(res.status, 200);
    // Connect only now: an await between createConnection and the listener
    // would let 'connect' fire unobserved and hang the test.
    const sock = net.createConnection({ port, host: '127.0.0.1' });
    try {
      await new Promise<void>((r) => sock.once('connect', () => r()));
      sock.write('POST /publish HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 1000\r\n\r\npartial');
      const died = await new Promise<string>((res2) => {
        const t = setTimeout(() => res2('timeout'), 12000);
        const done = (how: string): void => {
          clearTimeout(t);
          res2(how);
        };
        sock.once('end', () => done('end'));
        sock.once('close', () => done('close'));
        sock.once('error', () => done('error'));
      });
      assert.notEqual(died, 'timeout', 'the stalled connection was never closed');
    } finally {
      sock.destroy();
    }
  } finally {
    child.kill('SIGKILL');
    await finished(child);
  }
    const died = await new Promise<string>((res2) => {
      const t = setTimeout(() => res2('timeout'), 12000);
      const done = (how: string): void => {
        clearTimeout(t);
        res2(how);
      };
      sock.once('end', () => done('end'));
      sock.once('close', () => done('close'));
      sock.once('error', () => done('error'));
    });
    assert.notEqual(died, 'timeout', 'the stalled connection was never closed');
  } finally {
    sock.destroy();
    child.kill('SIGKILL');
    await finished(child);
  }
});
