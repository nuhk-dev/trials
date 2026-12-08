'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { start } = require('../app.ts');

function tmpdir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'feed-test-'));
}

async function withServer(fn) {
  const dataDir = tmpdir();
  const { server } = start({ port: 0, dataDir });
  await new Promise((r) => server.once('listening', r));
  const port = server.address().port;
  try {
    await fn(port);
  } finally {
    server.closeAllConnections();
    await new Promise((r) => server.close(r));
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
}

async function req(port, method, p, body) {
  const url = 'http://127.0.0.1:' + port + p;
  const opts = { method, headers: {} };
  if (body !== undefined) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = typeof body === 'string' ? body : JSON.stringify(body);
  }
  const res = await fetch(url, opts);
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* plain */ }
  return { status: res.status, json: json, text: text };
}

test('put increments and since returns them in order', async () => {
  await withServer(async (port) => {
    let r = await req(port, 'POST', '/put', { id: 'a', data: '1', key: 'k1' });
    assert.equal(r.status, 200);
    assert.deepEqual(r.json, { n: 1 });
    r = await req(port, 'POST', '/put', { id: 'b', data: '2', key: 'k2' });
    assert.deepEqual(r.json, { n: 2 });
    r = await req(port, 'GET', '/since?n=0');
    assert.equal(r.status, 200);
    assert.deepEqual(r.json.changes, [
      { n: 1, id: 'a', op: 'put', data: '1' },
      { n: 2, id: 'b', op: 'put', data: '2' },
    ]);
    assert.equal(r.json.last, 2);
  });
});

test('empty feed returns last 0 and no changes', async () => {
  await withServer(async (port) => {
    const r = await req(port, 'GET', '/since?n=0');
    assert.equal(r.status, 200);
    assert.deepEqual(r.json, { changes: [], last: 0 });
  });
});

test('same key + same request returns first n and adds nothing', async () => {
  await withServer(async (port) => {
    let r = await req(port, 'POST', '/put', { id: 'a', data: '1', key: 'dup' });
    assert.deepEqual(r.json, { n: 1 });
    r = await req(port, 'POST', '/put', { id: 'a', data: '1', key: 'dup' });
    assert.deepEqual(r.json, { n: 1 });
    r = await req(port, 'POST', '/put', { id: 'a', data: '1', key: 'dup' });
    assert.deepEqual(r.json, { n: 1 });
    r = await req(port, 'GET', '/since?n=0');
    assert.equal(r.json.last, 1);
  });
});

test('same key, different request => 409', async () => {
  await withServer(async (port) => {
    await req(port, 'POST', '/put', { id: 'a', data: '1', key: 'k' });
    const r = await req(port, 'POST', '/put', { id: 'a', data: '2', key: 'k' });
    assert.equal(r.status, 409);
    const s = await req(port, 'GET', '/since?n=0');
    assert.equal(s.json.last, 1);
  });
});

test('remove returns n then 404; 404 does not use the key', async () => {
  await withServer(async (port) => {
    await req(port, 'POST', '/put', { id: 'a', data: '1', key: 'pk' });
    let r = await req(port, 'POST', '/remove', { id: 'a', key: 'rk' });
    assert.equal(r.status, 200);
    assert.equal(r.json.n, 2);
    // remove same id again (now absent) -> 404
    r = await req(port, 'POST', '/remove', { id: 'a', key: 'rk2' });
    assert.equal(r.status, 404);
    const s = await req(port, 'GET', '/since?n=0');
    assert.equal(s.json.changes[1].op, 'remove');
    assert.ok(!('data' in s.json.changes[1]));
    assert.equal(s.json.last, 2);
  });
});

test('remove of never-present id => 404 and no change allocated', async () => {
  await withServer(async (port) => {
    const r = await req(port, 'POST', '/remove', { id: 'ghost', key: 'rk' });
    assert.equal(r.status, 404);
    const s = await req(port, 'GET', '/since?n=0');
    assert.equal(s.json.last, 0);
  });
});

test('validation: 400 missing key, 413 long data, 405 wrong method, 404 unknown path', async () => {
  await withServer(async (port) => {
    let r = await req(port, 'POST', '/put', { id: '', data: 'x', key: 'k' });
    assert.equal(r.status, 400);
    r = await req(port, 'POST', '/put', { id: 'a', data: 'x' });
    assert.equal(r.status, 400);
    r = await req(port, 'POST', '/put', { id: 'a', data: 'y'.repeat(32769), key: 'k' });
    assert.equal(r.status, 413);
    r = await req(port, 'GET', '/put');
    assert.equal(r.status, 405);
    r = await req(port, 'GET', '/since?n=0');
    assert.equal(r.status, 200); // GET /since is valid
    r = await req(port, 'DELETE', '/since?n=0');
    assert.equal(r.status, 405);
    r = await req(port, 'GET', '/nope');
    assert.equal(r.status, 404);
  });
});

test('since with n above last => 410 at once', async () => {
  await withServer(async (port) => {
    await req(port, 'POST', '/put', { id: 'a', data: '1', key: 'k' });
    const r = await req(port, 'GET', '/since?n=5');
    assert.equal(r.status, 410);
  });
});

test('limit default and bounds', async () => {
  await withServer(async (port) => {
    for (let i = 0; i < 10; i++) {
      await req(port, 'POST', '/put', { id: 'i' + i, data: String(i), key: 'l' + i });
    }
    let r = await req(port, 'GET', '/since?n=0');
    assert.equal(r.json.changes.length, 10);
    r = await req(port, 'GET', '/since?n=7&limit=3');
    assert.equal(r.json.changes.length, 3);
    assert.equal(r.json.changes[0].n, 8);
    r = await req(port, 'GET', '/since?n=0&limit=0');
    assert.equal(r.status, 400);
    r = await req(port, 'GET', '/since?n=0&limit=1001');
    assert.equal(r.status, 400);
    r = await req(port, 'GET', '/since?n=abc');
    assert.equal(r.status, 400);
  });
});

test('wait returns when a change arrives', async () => {
  await withServer(async (port) => {
    const waitPromise = req(port, 'GET', '/since?n=0&limit=1&wait_ms=3000');
    await new Promise((r) => setTimeout(r, 200));
    await req(port, 'POST', '/put', { id: 'a', data: '1', key: 'wk' });
    const r = await waitPromise;
    assert.equal(r.status, 200);
    assert.equal(r.json.changes.length, 1);
    assert.equal(r.json.changes[0].n, 1);
  });
});

test('wait times out and answers 200 with empty changes', async () => {
  await withServer(async (port) => {
    const r = await req(port, 'GET', '/since?n=0&wait_ms=150');
    assert.equal(r.status, 200);
    assert.deepEqual(r.json, { changes: [], last: 0 });
  });
});

test('data survives restart in the same folder', async () => {
  const dataDir = tmpdir();
  let { server } = start({ port: 0, dataDir });
  await new Promise((r) => server.once('listening', r));
  const p1 = server.address().port;
  await req(p1, 'POST', '/put', { id: 'a', data: '1', key: 'k' });
  server.closeAllConnections();
  await new Promise((r) => server.close(r));
  server = start({ port: 0, dataDir }).server;
  await new Promise((r) => server.once('listening', r));
  const p2 = server.address().port;
  const r = await req(p2, 'GET', '/since?n=0');
  assert.equal(r.json.last, 1);
  assert.equal(r.json.changes[0].n, 1);
  server.closeAllConnections();
  await new Promise((rr) => server.close(rr));
  fs.rmSync(dataDir, { recursive: true, force: true });
});

test('disk full => 507, reads still work, writing resumes without restart', async () => {
  await withServer(async (port) => {
    const fsMod = require('node:fs');
    const orig = fsMod.write;
    fsMod.write = (fd, buf, off, len, pos, cb) => cb(Object.assign(new Error('x'), { code: 'ENOSPC' }));
    let r = await req(port, 'POST', '/put', { id: 'a', data: '1', key: 'df' });
    assert.equal(r.status, 507);
    const s = await req(port, 'GET', '/since?n=0');
    assert.equal(s.json.last, 0);
    fsMod.write = orig;
    const w = await req(port, 'POST', '/put', { id: 'b', data: '2', key: 'df2' });
    assert.equal(w.status, 200);
    assert.equal(w.json.n, 1);
  });
});
