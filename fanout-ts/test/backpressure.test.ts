import test from 'node:test';
import assert from 'node:assert/strict';
import { startServer, httpReq, slowConnect, silentConnect, Ws } from './lib.ts';

process.env.FANOUT_DEBUG = '1'; // TEMP DEBUG

test('slow client: closed within 2 s, code 1013 or broken, counted in dropped', async () => {
  const s = await startServer();
  try {
    const slow = await slowConnect(s.port); // reads nothing
    const closedP = new Promise<string>((res) => {
      slow.once('close', () => res('close'));
      slow.once('error', () => res('error'));
    });
    const big = 'x'.repeat(16384);
    let dropped = 0;
    let exceededAt = 0;
    // Publish well past the 1 MiB queue limit even if the kernel's TCP buffers
    // on this machine are large: 4000 x 16 KB = 64 MB of offered load.
    for (let i = 1; i <= 4000; i++) {
      const r = await httpReq(s.port, 'POST', '/publish', { topic: 'heavy', data: big });
      assert.equal(r.status, 200, 'publish failed: ' + r.status);
      const st = (await httpReq(s.port, 'GET', '/stats')).json;
      dropped = st.dropped;
      if (i <= 3 || i % 100 === 0) console.log(`[slowtest] i=${i} clients=${st.clients} dropped=${st.dropped}`);
      if (dropped >= 1) {
        exceededAt = Date.now();
        break;
      }
    }
    assert.ok(dropped >= 1, 'dropped must count the slow client | server log: ' + s.log);
    const res = await Promise.race([closedP, new Promise((r) => setTimeout(() => r('timeout'), 2200))]);
    assert.notEqual(res, 'timeout', 'slow client must be gone within 2 s of passing the limit');
    assert.ok(Date.now() - exceededAt < 2200);
    assert.equal((await httpReq(s.port, 'GET', '/stats')).json.clients, 0);
    slow.destroy();
  } finally {
    s.kill();
  }
});

test('a client that keeps up survives a 500x1KB burst and gets all of it', async () => {
  const s = await startServer();
  try {
    const w = await Ws.connect(s.port);
    await w.nextJson();
    w.sendJson({ sub: 'burst' });
    await w.nextJson();
    for (let i = 1; i <= 500; i++) {
      const r = await httpReq(s.port, 'POST', '/publish', { topic: 'burst', data: 'x'.repeat(1024) });
      assert.equal(r.status, 200);
    }
    for (let i = 1; i <= 500; i++) {
      const m = await w.nextJson(3000);
      assert.equal(m.n, i);
    }
    assert.equal((await httpReq(s.port, 'GET', '/stats')).json.dropped, 0);
    // still usable
    await httpReq(s.port, 'POST', '/publish', { topic: 'burst', data: 'after' });
    assert.equal((await w.nextJson()).n, 501);
    w.destroy();
  } finally {
    s.kill();
  }
});

test('slow clients never delay readers', async () => {
  const s = await startServer();
  try {
    const slows = await Promise.all(Array.from({ length: 20 }, () => slowConnect(s.port)));
    const w = await Ws.connect(s.port);
    await w.nextJson();
    w.sendJson({ sub: 'lat' });
    await w.nextJson();
    // pile ~640 KB of queue onto each non-reading client (just under their limit)
    for (let i = 0; i < 40; i++) {
      await httpReq(s.port, 'POST', '/publish', { topic: 'heavy', data: 'y'.repeat(16384) });
    }
    const t0 = Date.now();
    await httpReq(s.port, 'POST', '/publish', { topic: 'lat', data: 'go' });
    const m = await w.nextJson(500); // throws on timeout
    assert.equal(m.data, 'go');
    assert.ok(Date.now() - t0 < 450, 'reader must see the message within half a second');
    for (const c of slows) c.destroy();
    w.destroy();
  } finally {
    s.kill();
  }
});

test('silent client (no pong, no frames) is closed after ~10s idle', async () => {
  const s = await startServer();
  try {
    const c = await silentConnect(s.port); // reads, never sends
    const t0 = Date.now();
    const closed = await Promise.race([
      new Promise<boolean>((res) => c.once('close', () => res(true))),
      new Promise<boolean>((res) => setTimeout(() => res(false), 14000)),
    ]);
    const elapsed = Date.now() - t0;
    assert.ok(closed, 'silent client must be closed');
    assert.ok(elapsed < 13500, 'must be closed within 13 s of the last frame');
    assert.ok(elapsed > 9800, 'must not be closed early');
    c.destroy();
  } finally {
    s.kill();
  }
});
