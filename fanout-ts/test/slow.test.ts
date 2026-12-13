import { test } from 'node:test';
import assert from 'node:assert/strict';
import { withServer, publish, publishMany, connectClient, RawWS } from './helpers.ts';

test('a client that falls behind by over 1 MiB is closed 1013 and counted', async () => {
  await withServer(async (port) => {
    const r = await RawWS.connect(port);
    await r.next(); // hello
    r.text('{"sub":"slow1"}');
    await r.next(); // sub reply
    r.stopReading(); // kernel buffer fills, server writes stall
    const datas = Array.from({ length: 1500 }, () => 'x'.repeat(1024));
    const res = await publishMany(port, 'slow1', datas, 16);
    assert.equal(res[res.length - 1].body.n, 1500);
    r.resumeReading();
    assert.equal(await r.expectClose(8000), 1013);
    const stats: any = await (await fetch(`http://127.0.0.1:${port}/stats`)).json();
    assert.ok(stats.dropped >= 1, `dropped=${stats.dropped}`);
    r.destroy();
  });
});

test('a client that falls behind by over 1000 messages is closed 1013', async () => {
  await withServer(async (port) => {
    const r = await RawWS.connect(port);
    await r.next();
    r.text('{"sub":"slow2"}');
    await r.next();
    r.stopReading();
    const datas = Array.from({ length: 1200 }, (_, i) => `m${i}`); // small payloads
    const res = await publishMany(port, 'slow2', datas, 16);
    assert.equal(res[res.length - 1].body.n, 1200);
    r.resumeReading();
    assert.equal(await r.expectClose(8000), 1013);
    r.destroy();
  });
});

test('bursts of 500 messages of 1 KiB are never dropped', async () => {
  await withServer(async (port) => {
    const c = await connectClient(port);
    c.send({ sub: 'burst' });
    await c.expect((m) => m.sub === 'burst');
    const datas = Array.from({ length: 500 }, (_, i) => `${'x'.repeat(1024)}${i}`);
    const res = await publishMany(port, 'burst', datas, 16);
    assert.equal(res[res.length - 1].body.n, 500);
    await c.waitFor((m) => m.topic === 'burst' && m.n === 500, 20000, 'burst message 500');
    assert.equal(c.closed, null);
    const ns = c.all.filter((m) => m.topic === 'burst').map((m) => m.n);
    assert.deepEqual(ns, Array.from({ length: 500 }, (_, i) => i + 1));
    c.ws.close();
  });
});

test('100 clients that do not read never delay the ones that do', async () => {
  await withServer(async (port) => {
    const raws: RawWS[] = [];
    await Promise.all(
      Array.from({ length: 100 }, async () => {
        const r = await RawWS.connect(port);
        r.text('{"sub":"fanout"}');
        r.stopReading();
        raws.push(r);
      }),
    );
    const c = await connectClient(port);
    c.send({ sub: 'fanout' });
    await c.expect((m) => m.sub === 'fanout');
    const t0 = Date.now();
    await publish(port, 'fanout', 'x'.repeat(1024));
    await c.waitFor((m) => m.topic === 'fanout' && m.n === 1, 500, 'fanout message 1');
    const dt = Date.now() - t0;
    assert.ok(dt < 500, `delivery took ${dt}ms with 100 stalled clients`);
    for (const r of raws) r.destroy();
    c.ws.close();
  });
});
