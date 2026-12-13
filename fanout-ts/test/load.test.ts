import { test } from 'node:test';
import assert from 'node:assert/strict';
import { withServer, publishMany, connectClient, wsConnect, RawWS, sleep } from './helpers.ts';

test('500 publishes from 16 publishers reach 50 clients in order, once', async () => {
  await withServer(async (port) => {
    const N = 500;
    const C = 50;
    const clients = await Promise.all(Array.from({ length: C }, () => connectClient(port)));
    for (const c of clients) {
      c.send({ sub: 'load' });
      await c.expect((m) => m.sub === 'load');
    }
    const chunks: string[][] = Array.from({ length: 16 }, () => []);
    for (let i = 0; i < N; i += 1) chunks[i % 16].push(`m${i}`);
    await Promise.all(chunks.map((ch) => publishMany(port, 'load', ch, 1)));
    for (const c of clients) {
      await c.waitFor((m) => m.topic === 'load' && m.n === N, 20000, `message ${N}`);
      const ns = c.all.filter((m) => m.topic === 'load').map((m) => m.n);
      assert.equal(ns.length, N);
      assert.deepEqual(ns, Array.from({ length: N }, (_, i) => i + 1));
      assert.equal(c.closed, null);
      c.ws.close();
    }
  });
});

test('300 clients with 100 not reading keep memory under 250 MB', async () => {
  await withServer(async (port) => {
    const raws: RawWS[] = [];
    for (let i = 0; i < 100; i += 1) {
      const r = await RawWS.connect(port);
      r.text('{"sub":"mem"}');
      r.stopReading();
      raws.push(r);
    }
    const socks = await Promise.all(Array.from({ length: 200 }, () => wsConnect(`ws://127.0.0.1:${port}/ws`)));
    for (const s of socks) {
      s.on('message', () => {
        /* reading fast is the point */
      });
      s.on('error', () => {
        /* sockets are torn down at the end */
      });
      s.send(JSON.stringify({ sub: 'mem' }));
    }
    const datas = Array.from({ length: 500 }, () => 'x'.repeat(1024));
    const res = await publishMany(port, 'mem', datas, 16);
    assert.equal(res[res.length - 1].body.n, 500);
    await sleep(500);
    const stats: any = await (await fetch(`http://127.0.0.1:${port}/stats`)).json();
    assert.ok(stats.clients >= 250, `clients=${stats.clients}`);
    const rss = process.memoryUsage().rss;
    assert.ok(rss < 250 * 1024 * 1024, `rss ${(rss / 1048576).toFixed(1)} MB`);
    for (const s of socks) s.close();
    for (const r of raws) r.destroy();
  });
});
