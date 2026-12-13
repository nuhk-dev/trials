import { test } from 'node:test';
import assert from 'node:assert/strict';
import { withServer, publish, publishMany, pipelinePublishes, connectClient, RawWS } from './helpers.ts';

// A client that is not reading must be closed for falling behind, not left
// open with messages it will never get. Many KiB are published so its kernel
// buffers are certainly overrun.
test('a client that falls behind is closed 1013 and counted as dropped', async () => {
  await withServer(async (port) => {
    const r = await RawWS.connect(port);
    await r.next(); // hello
    r.text('{"sub":"slow1"}');
    await r.next(); // sub reply
    r.stopReading(); // kernel buffers fill, server writes stall
    const pub = await pipelinePublishes(
      port,
      'slow1',
      Array.from({ length: 6000 }, () => 'x'.repeat(1024)),
    );
    r.resumeReading();
    assert.equal(await r.expectClose(10000), 1013);
    const stats: any = await (await fetch(`http://127.0.0.1:${port}/stats`)).json();
    assert.ok(stats.dropped >= 1, `dropped=${stats.dropped}`);
    pub.destroy();
    r.destroy();
  });
});

test('publishers keep going at full speed while a client is being dropped', async () => {
  await withServer(async (port) => {
    const r = await RawWS.connect(port);
    await r.next();
    r.text('{"sub":"slow2"}');
    await r.next();
    r.stopReading();
    const t0 = Date.now();
    const pub = await pipelinePublishes(
      port,
      'slow2',
      Array.from({ length: 6000 }, (_, i) => `${i}${'x'.repeat(1023)}`),
    );
    const wroteMs = Date.now() - t0;
    // A healthy publisher path: 6000 messages of 1 KiB handed over quickly.
    assert.ok(wroteMs < 10000, `publishing 6 MiB took ${wroteMs}ms`);
    const c = await connectClient(port);
    c.send({ sub: 'slow2' });
    const reply = await c.expect((m) => m.sub === 'slow2');
    assert.ok(reply.last >= 1);
    await publish(port, 'slow2', 'after');
    const m = await c.expect((x) => x.topic === 'slow2' && x.data === 'after', 5000);
    assert.equal(m.data, 'after');
    r.resumeReading();
    assert.equal(await r.expectClose(10000), 1013);
    pub.destroy();
    r.destroy();
    c.ws.close();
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
