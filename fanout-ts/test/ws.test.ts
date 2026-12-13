import { test } from 'node:test';
import assert from 'node:assert/strict';
import { withServer, publish, publishMany, connectClient, sleep } from './helpers.ts';

test('every connection starts with a hello carrying the process epoch', async () => {
  await withServer(async (port) => {
    const a = await connectClient(port);
    const b = await connectClient(port);
    const ea = a.all[0].hello;
    const eb = b.all[0].hello;
    assert.equal(typeof ea, 'string');
    assert.ok(ea.length > 0);
    assert.equal(ea, eb);
    a.ws.close();
    b.ws.close();
  });
});

test('sub is answered with last, then messages flow', async () => {
  await withServer(async (port) => {
    const c = await connectClient(port);
    c.send({ sub: 'flow' });
    assert.deepEqual(await c.expect((m) => m.sub === 'flow'), { sub: 'flow', last: 0 });
    const r = await publish(port, 'flow', 'hello-data');
    const m = await c.expect((x) => x.topic === 'flow');
    assert.deepEqual(m, { topic: 'flow', n: r.body.n, data: 'hello-data' });
    c.ws.close();
  });
});

test('subbing with a backlog gets last=L and only messages above L', async () => {
  await withServer(async (port) => {
    const before = await publishMany(port, 'backlog', ['a', 'b', 'c']);
    assert.deepEqual(before.map((r) => r.body.n), [1, 2, 3]);
    const c = await connectClient(port);
    c.send({ sub: 'backlog' });
    const reply = await c.expect((m) => m.sub === 'backlog');
    assert.equal(reply.last, 3);
    assert.equal(c.all.filter((m) => m.topic === 'backlog').length, 0);
    await publish(port, 'backlog', 'd');
    const m = await c.expect((x) => x.topic === 'backlog');
    assert.equal(m.n, 4);
    assert.equal(m.data, 'd');
    await sleep(100);
    assert.equal(c.all.filter((m) => m.topic === 'backlog').length, 1);
    c.ws.close();
  });
});

test('resubscribing answers again and never repeats a message', async () => {
  await withServer(async (port) => {
    const c = await connectClient(port);
    c.send({ sub: 'twice' });
    assert.equal((await c.expect((m) => m.sub === 'twice')).last, 0);
    const got = [];
    for (let i = 0; i < 5; i += 1) {
      const r = await publish(port, 'twice', `m${i}`);
      const m = await c.expect((x) => x.topic === 'twice' && x.n === r.body.n);
      got.push(m.n);
    }
    assert.deepEqual(got, [1, 2, 3, 4, 5]);
    c.send({ sub: 'twice' });
    const again = await c.expect((m) => m.sub === 'twice' && m.last === 5);
    assert.equal(again.last, 5);
    await publish(port, 'twice', 'last-one');
    const m6 = await c.expect((x) => x.topic === 'twice' && x.n === 6);
    assert.equal(m6.data, 'last-one');
    await sleep(100);
    const ns = c.all.filter((m) => m.topic === 'twice').map((m) => m.n);
    assert.deepEqual(ns, [1, 2, 3, 4, 5, 6]);
    c.ws.close();
  });
});

test('unsub is answered, also when not subscribed, and stops the flow', async () => {
  await withServer(async (port) => {
    const c = await connectClient(port);
    c.send({ unsub: 'never' });
    assert.deepEqual(await c.expect((m) => m.unsub === 'never'), { unsub: 'never' });
    c.send({ sub: 'stop' });
    await c.expect((m) => m.sub === 'stop');
    await publish(port, 'stop', 'one');
    await c.waitFor((m) => m.topic === 'stop' && m.n === 1);
    c.send({ unsub: 'stop' });
    await c.expect((m) => m.unsub === 'stop');
    await publishMany(port, 'stop', ['two', 'three']);
    await sleep(150);
    assert.deepEqual(
      c.all.filter((m) => m.topic === 'stop').map((m) => m.n),
      [1],
    );
    c.ws.close();
  });
});

test('201st topic closes with 1008', async () => {
  await withServer(async (port) => {
    const c = await connectClient(port);
    for (let i = 0; i < 200; i += 1) c.send({ sub: `many${i}` });
    await c.waitFor((m) => m.sub === 'many199', 5000, '200 sub replies');
    c.send({ sub: 'many200' });
    const cl = await c.waitClose(5000);
    assert.equal(cl.code, 1008);
  });
});

test('malformed client messages close with 1008', async () => {
  const cases: unknown[] = ['not json', '{}', '[]', '3', '{"sub":"a","unsub":"b"}', '{"foo":1}', '{"sub":1}', '{"sub":"UPPER"}', '{"sub":""}', '{"sub":"a","extra":1}', '{"unsub":{}}', 'null'];
  for (const bad of cases) {
    await withServer(async (port) => {
      const c = await connectClient(port);
      c.ws.send(typeof bad === 'string' ? bad : JSON.stringify(bad));
      const cl = await c.waitClose(5000);
      assert.equal(cl.code, 1008, `expected 1008 for ${JSON.stringify(bad)}`);
    });
  }
});

test('binary messages close with 1003', async () => {
  await withServer(async (port) => {
    const c = await connectClient(port);
    c.ws.send(Buffer.from('hello'));
    assert.equal((await c.waitClose(5000)).code, 1003);
  });
});

test('a client sees a gapless run from L+1 while publishers race the sub', async () => {
  await withServer(async (port) => {
    const N = 120;
    const datas = Array.from({ length: N }, (_, i) => `m${i}`);
    const inflight = publishMany(port, 'race', datas, 16);
    const c = await connectClient(port);
    c.send({ sub: 'race' });
    const reply = await c.expect((m) => m.sub === 'race', 10000);
    await inflight;
    await c.waitFor((m) => m.topic === 'race' && m.n === N, 15000, `message ${N}`);
    await sleep(150);
    const ns = c.all.filter((m) => m.topic === 'race').map((m) => m.n);
    const want: number[] = [];
    for (let n = reply.last + 1; n <= N; n += 1) want.push(n);
    assert.deepEqual(ns, want);
    assert.ok(want.length >= 1);
    c.ws.close();
  });
});

test('publishes are numbered and seen in the order they were begun', async () => {
  await withServer(async (port) => {
    const c = await connectClient(port);
    c.send({ sub: 'order' });
    await c.expect((m) => m.sub === 'order');
    const ns: number[] = [];
    for (let i = 0; i < 30; i += 1) {
      const r = await publish(port, 'order', `x${i}`);
      ns.push(r.body.n);
      const m = await c.expect((x) => x.topic === 'order' && x.n === i + 1, 5000);
      assert.equal(m.data, `x${i}`);
    }
    assert.deepEqual(ns, Array.from({ length: 30 }, (_, i) => i + 1));
    c.ws.close();
  });
});
