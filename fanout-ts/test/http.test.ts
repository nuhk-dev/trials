import { test } from 'node:test';
import assert from 'node:assert/strict';
import { withServer, publish } from './helpers.ts';

async function post(port: number, body: string, path = '/publish'): Promise<number> {
  const res = await fetch(`http://127.0.0.1:${port}${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body,
  });
  return res.status;
}

async function get(port: number, path: string): Promise<number> {
  return (await fetch(`http://127.0.0.1:${port}${path}`)).status;
}

test('publish numbers each topic 1,2,3 with no gaps', async () => {
  await withServer(async (port) => {
    const a = await publish(port, 'num', 'x');
    assert.equal(a.status, 200);
    assert.equal(a.body.n, 1);
    for (const expect of [2, 3, 4]) {
      const r = await publish(port, 'num', 'y');
      assert.equal(r.body.n, expect);
    }
    const other = await publish(port, 'num-other', '');
    assert.equal(other.status, 200);
    assert.equal(other.body.n, 1);
  });
});

test('empty data is allowed, long data is 413', async () => {
  await withServer(async (port) => {
    assert.equal((await publish(port, 'len', '')).status, 200);
    assert.equal((await publish(port, 'len', 'a'.repeat(16384))).status, 200);
    assert.equal((await publish(port, 'len', 'a'.repeat(16385))).status, 413);
    assert.equal((await publish(port, 'len', 'é'.repeat(16385))).status, 413); // characters, not bytes
    assert.equal((await publish(port, 'len', 'a'.repeat(200000))).status, 413);
  });
});

test('malformed publish bodies are 400', async () => {
  await withServer(async (port) => {
    assert.equal(await post(port, '{'), 400);
    assert.equal(await post(port, ''), 400);
    assert.equal(await post(port, 'not json'), 400);
    assert.equal(await post(port, '[]'), 400);
    assert.equal(await post(port, '"str"'), 400);
    assert.equal(await post(port, JSON.stringify({ topic: 'ok' })), 400);
    assert.equal(await post(port, JSON.stringify({ data: 'x' })), 400);
    assert.equal(await post(port, JSON.stringify({ topic: 'ok', data: 7 })), 400);
    assert.equal(await post(port, JSON.stringify({ topic: 'ok', data: 'x', extra: 1 })), 400);
    assert.equal(await post(port, JSON.stringify({ topic: '', data: 'x' })), 400);
    assert.equal(await post(port, JSON.stringify({ topic: 'UPPER', data: 'x' })), 400);
    assert.equal(await post(port, JSON.stringify({ topic: 'has space', data: 'x' })), 400);
    assert.equal(await post(port, JSON.stringify({ topic: 'x'.repeat(61), data: 'x' })), 400);
    assert.equal(await post(port, JSON.stringify({ topic: 'a.b-c_d'.replace('_', 'z'), data: 'x' })), 200);
  });
});

test('unknown path is 404, wrong method is 405', async () => {
  await withServer(async (port) => {
    assert.equal(await get(port, '/nope'), 404);
    assert.equal(await post(port, '{}', '/nope'), 404);
    assert.equal(await get(port, '/'), 404);
    assert.equal(await get(port, '/publish'), 405);
    assert.equal(await post(port, '{}', '/stats'), 405);
    const del = await fetch(`http://127.0.0.1:${port}/publish`, { method: 'DELETE' });
    assert.equal(del.status, 405);
  });
});

test('GET /ws without upgrade headers is 400', async () => {
  await withServer(async (port) => {
    assert.equal(await get(port, '/ws'), 400);
  });
});

test('stats reports clients and dropped', async () => {
  await withServer(async (port) => {
    const res = await fetch(`http://127.0.0.1:${port}/stats`);
    assert.equal(res.status, 200);
    const body: any = await res.json();
    assert.equal(typeof body.clients, 'number');
    assert.equal(typeof body.dropped, 'number');
    assert.ok(Number.isInteger(body.clients) && Number.isInteger(body.dropped));
  });
});
