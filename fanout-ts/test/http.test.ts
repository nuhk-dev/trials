import test from 'node:test';
import assert from 'node:assert/strict';
import { startServer, httpReq } from './lib.ts';

test('http: publish, stats, errors', async () => {
  const s = await startServer();
  try {
    let r = await httpReq(s.port, 'GET', '/stats');
    assert.equal(r.status, 200);
    assert.deepEqual(r.json, { clients: 0, dropped: 0 });

    r = await httpReq(s.port, 'POST', '/publish', { topic: 'a.b-c', data: '' });
    assert.equal(r.status, 200);
    assert.equal(r.json.n, 1);
    r = await httpReq(s.port, 'POST', '/publish', { topic: 'a.b-c', data: 'x' });
    assert.equal(r.status, 200);
    assert.equal(r.json.n, 2);
    r = await httpReq(s.port, 'POST', '/publish', { topic: 'other', data: 'y' });
    assert.equal(r.json.n, 1); // numbering is per topic

    // unknown path is 404 whatever the method
    assert.equal((await httpReq(s.port, 'GET', '/nope')).status, 404);
    assert.equal((await httpReq(s.port, 'POST', '/nope')).status, 404);
    assert.equal((await httpReq(s.port, 'DELETE', '/nope')).status, 404);

    // wrong method on known paths is 405
    assert.equal((await httpReq(s.port, 'GET', '/publish')).status, 405);
    assert.equal((await httpReq(s.port, 'POST', '/stats')).status, 405);

    // malformed is 400
    assert.equal((await httpReq(s.port, 'POST', '/publish', '{{bad')).status, 400);
    assert.equal((await httpReq(s.port, 'POST', '/publish', '')).status, 400);
    assert.equal((await httpReq(s.port, 'POST', '/publish', [])).status, 400);
    assert.equal((await httpReq(s.port, 'POST', '/publish', {})).status, 400);
    assert.equal((await httpReq(s.port, 'POST', '/publish', { topic: 'ok' })).status, 400);
    assert.equal((await httpReq(s.port, 'POST', '/publish', { data: 'x' })).status, 400);
    assert.equal((await httpReq(s.port, 'POST', '/publish', { topic: 'ok', data: 'x', extra: 1 })).status, 400);
    assert.equal((await httpReq(s.port, 'POST', '/publish', { topic: 'A', data: '' })).status, 400);
    assert.equal((await httpReq(s.port, 'POST', '/publish', { topic: 'a b', data: '' })).status, 400);
    assert.equal((await httpReq(s.port, 'POST', '/publish', { topic: 'a_b', data: '' })).status, 400);
    assert.equal((await httpReq(s.port, 'POST', '/publish', { topic: '', data: '' })).status, 400);
    assert.equal((await httpReq(s.port, 'POST', '/publish', { topic: 'a'.repeat(61), data: '' })).status, 400);
    assert.equal((await httpReq(s.port, 'POST', '/publish', { topic: 'ok', data: 5 })).status, 400);

    // data length boundary
    assert.equal((await httpReq(s.port, 'POST', '/publish', { topic: 'big', data: 'x'.repeat(16384) })).status, 200);
    assert.equal((await httpReq(s.port, 'POST', '/publish', { topic: 'big', data: 'x'.repeat(16385) })).status, 413);

    // topic boundary: 60 chars ok
    assert.equal((await httpReq(s.port, 'POST', '/publish', { topic: 'a'.repeat(60), data: '' })).status, 200);

    // /ws without an upgrade is a malformed request
    assert.equal((await httpReq(s.port, 'GET', '/ws')).status, 400);
    assert.equal((await httpReq(s.port, 'POST', '/ws')).status, 405);
  } finally {
    s.kill();
  }
});

test('http: no gaps in per-topic numbering under many publishes', async () => {
  const s = await startServer();
  try {
    const ns: number[] = [];
    for (let i = 0; i < 30; i++) {
      const r = await httpReq(s.port, 'POST', '/publish', { topic: 'seq', data: 'm' + i });
      assert.equal(r.status, 200);
      ns.push(r.json.n);
    }
    for (let i = 0; i < ns.length; i++) assert.equal(ns[i], i + 1);
  } finally {
    s.kill();
  }
});
