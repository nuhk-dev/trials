import test from 'node:test';
import assert from 'node:assert/strict';
import { startServer, httpReq, delay, Ws } from './lib.ts';

test('ws: hello, subscribe, ordering, unsub', async () => {
  const s = await startServer();
  try {
    const w = await Ws.connect(s.port);
    const h = await w.nextJson();
    assert.equal(typeof h.hello, 'string');
    assert.ok((h.hello as string).length > 0);

    // second client sees the same hello for the life of the process
    const w2 = await Ws.connect(s.port);
    assert.equal((await w2.nextJson()).hello, h.hello);

    // sub a fresh topic: last = 0, then exactly the messages above 0
    w.sendJson({ sub: 't' });
    assert.deepEqual(await w.nextJson(), { sub: 't', last: 0 });
    for (let i = 1; i <= 3; i++) {
      assert.equal((await httpReq(s.port, 'POST', '/publish', { topic: 't', data: 'd' + i })).json.n, i);
      const m = await w.nextJson();
      assert.deepEqual(m, { topic: 't', n: i, data: 'd' + i });
    }

    // subscribe after messages exist: last = highest, nothing old is sent
    await httpReq(s.port, 'POST', '/publish', { topic: 'late', data: 'a' });
    await httpReq(s.port, 'POST', '/publish', { topic: 'late', data: 'b' });
    w2.sendJson({ sub: 'late' });
    assert.deepEqual(await w2.nextJson(), { sub: 'late', last: 2 });
    await httpReq(s.port, 'POST', '/publish', { topic: 'late', data: 'c' });
    assert.deepEqual(await w2.nextJson(), { topic: 'late', n: 3, data: 'c' });

    // re-subscribe: answered the same, nothing twice, nothing left out
    w.sendJson({ sub: 't' });
    assert.deepEqual(await w.nextJson(), { sub: 't', last: 3 });
    await httpReq(s.port, 'POST', '/publish', { topic: 't', data: 'd4' });
    assert.deepEqual(await w.nextJson(), { topic: 't', n: 4, data: 'd4' });

    // unsub: answered even for topics not held; then no more of that topic
    w.sendJson({ sub: 'other' });
    await w.nextJson();
    w.sendJson({ unsub: 't' });
    assert.deepEqual(await w.nextJson(), { unsub: 't' });
    w.sendJson({ unsub: 'never-held' });
    assert.deepEqual(await w.nextJson(), { unsub: 'never-held' });
    await httpReq(s.port, 'POST', '/publish', { topic: 't', data: 'gone' });
    await httpReq(s.port, 'POST', '/publish', { topic: 'other', data: 'kept' });
    assert.deepEqual(await w.nextJson(), { topic: 'other', n: 1, data: 'kept' }); // and nothing about t

    w.destroy();
    w2.destroy();
  } finally {
    s.kill();
  }
});

test('ws: messages from L+1 while publishes race with subscribing', async () => {
  const s = await startServer();
  try {
    const pubs = Promise.all(
      Array.from({ length: 30 }, (_, i) => httpReq(s.port, 'POST', '/publish', { topic: 'race', data: 'd' + i }))
    );
    const w = await Ws.connect(s.port);
    await w.nextJson(); // hello
    w.sendJson({ sub: 'race' });
    const ack = await w.nextJson();
    const L = ack.last as number;
    const results = await pubs;
    const ns = results.map((r) => r.json.n).sort((a, b) => a - b);
    assert.deepEqual(ns, Array.from({ length: 30 }, (_, i) => i + 1));
    const got: number[] = [];
    while (got.length < 30 - L) got.push((await w.nextJson(4000)).n);
    for (let i = 0; i < got.length; i++) assert.equal(got[i], L + 1 + i); // exactly L+1..30, in order
    w.destroy();
  } finally {
    s.kill();
  }
});

test('ws: stats counts clients', async () => {
  const s = await startServer();
  try {
    assert.deepEqual((await httpReq(s.port, 'GET', '/stats')).json, { clients: 0, dropped: 0 });
    const w = await Ws.connect(s.port);
    await w.nextJson();
    const w2 = await Ws.connect(s.port);
    await w2.nextJson();
    assert.equal((await httpReq(s.port, 'GET', '/stats')).json.clients, 2);
    w.destroy();
    const deadline = Date.now() + 3000;
    let c = 2;
    for (;;) {
      c = (await httpReq(s.port, 'GET', '/stats')).json.clients;
      if (c === 1) break;
      assert.ok(Date.now() < deadline, `client count did not drop (stayed ${c}) | server log: ` + s.log);
      await delay(50);
    }
    w2.destroy();
  } finally {
    s.kill();
  }
});

test('ws: topic cap 200 then 1008, malformed closes 1008', async () => {
  const s = await startServer();
  try {
    const w = await Ws.connect(s.port);
    await w.nextJson();
    for (let i = 0; i < 200; i++) w.sendJson({ sub: 'tp' + i });
    for (let i = 0; i < 200; i++) {
      const ack = await w.nextJson(4000);
      assert.equal(ack.sub, 'tp' + i);
    }
    w.sendJson({ sub: 'tp200' }); // one more than 200
    assert.equal(await w.expectClose(3000), 1008);

    for (const bad of [
      '{"unknown":1}',
      'garbage',
      '{"sub":"A"}',
      '{"sub":5}',
      '[1,2]',
      '{}',
      '{"sub":"a","unsub":"b"}',
      '{"unsub":"BAD TOPIC"}',
    ]) {
      const c = await Ws.connect(s.port);
      await c.nextJson();
      c.sendFrame(0x01, bad);
      assert.equal(await c.expectClose(3000), 1008, 'expected 1008 for ' + bad);
    }
  } finally {
    s.kill();
  }
});

test('ws: hello differs between process starts', async () => {
  const s1 = await startServer();
  let hello1 = '';
  try {
    const w = await Ws.connect(s1.port);
    hello1 = (await w.nextJson()).hello;
    w.destroy();
  } finally {
    s1.kill();
  }
  const s2 = await startServer();
  try {
    const w = await Ws.connect(s2.port);
    const hello2 = (await w.nextJson()).hello;
    assert.notEqual(hello1, hello2);
    w.destroy();
  } finally {
    s2.kill();
  }
});
