// HTTP-level tests that need no real database: auth, routing, limits and the
// "database unreachable -> fast 503" path. A full end-to-end suite gated on
// RUN_PG_TESTS=1 lives in integration.test.ts.
import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import { createApp } from '../app.ts';

const app = createApp({ dbUrl: 'postgres://u:p@127.0.0.1:1/nodb', admin: 'admin' });
let base = '';

before(async () => {
  await new Promise<void>((r) => app.server.listen(0, '127.0.0.1', r));
  const addr = app.server.address();
  assert.ok(addr && typeof addr === 'object');
  base = `http://127.0.0.1:${addr.port}`;
});

after(async () => { await app.close(); });

async function call(method: string, path: string, opts: { user?: string; body?: unknown; headers?: Record<string, string> } = {}) {
  const headers: Record<string, string> = { ...(opts.headers ?? {}) };
  if (opts.user !== undefined) headers['x-user'] = opts.user;
  const init: RequestInit = { method, headers };
  if (opts.body !== undefined) init.body = typeof opts.body === 'string' ? opts.body : JSON.stringify(opts.body);
  return await fetch(base + path, init);
}

test('401 without or with an invalid X-User', async () => {
  assert.equal((await call('GET', '/me')).status, 401);
  assert.equal((await call('GET', '/me', { user: 'Bad User' })).status, 401);
  assert.equal((await call('GET', '/me', { user: 'UPPER' })).status, 401);
  assert.equal((await call('GET', '/me', { user: 'x'.repeat(41) })).status, 401);
});

test('unknown path 404, wrong method 405 — before any DB use', async () => {
  assert.equal((await call('GET', '/nope', { user: 'bob' })).status, 404);
  assert.equal((await call('GET', '/events/x/y', { user: 'bob' })).status, 404);
  assert.equal((await call('POST', '/grants', { user: 'bob' })).status, 405);
  assert.equal((await call('GET', '/users/bob', { user: 'bob' })).status, 405);
});

test('bad query parameters are 400 without touching the DB', async () => {
  assert.equal((await call('GET', '/events?limit=0', { user: 'bob' })).status, 400);
  assert.equal((await call('GET', '/events?limit=9999', { user: 'bob' })).status, 400);
  assert.equal((await call('GET', '/events?kind=nope', { user: 'bob' })).status, 400);
  assert.equal((await call('GET', '/events?after=zzz', { user: 'bob' })).status, 400);
});

test('PATCH without If-Match is 428 without touching the DB', async () => {
  assert.equal((await call('PATCH', '/events/evt_1', { user: 'bob', body: { note: 'x' } })).status, 428);
});

test('bad Idempotency-Key length is 400 without touching the DB', async () => {
  assert.equal((await call('POST', '/events', { user: 'bob', headers: { 'idempotency-key': '' }, body: {} })).status, 400);
  assert.equal((await call('POST', '/events', { user: 'bob', headers: { 'idempotency-key': 'k'.repeat(101) }, body: {} })).status, 400);
});

test('a body over 64 KiB is 413 without touching the DB', async () => {
  const big = JSON.stringify({ note: 'x'.repeat(70 * 1024) });
  const r = await call('PATCH', '/events/evt_1', { user: 'bob', headers: { 'if-match': '1' }, body: big });
  assert.equal(r.status, 413);
});

test('valid user but DB unreachable: 503 within 2 seconds', async () => {
  const t0 = Date.now();
  const r = await call('GET', '/me', { user: 'bob' });
  const ms = Date.now() - t0;
  assert.equal(r.status, 503);
  assert.ok(ms < 2000, `took ${ms}ms`);
  // and again right away (circuit breaker fast path)
  const t1 = Date.now();
  assert.equal((await call('GET', '/me', { user: 'bob' })).status, 503);
  assert.ok(Date.now() - t1 < 1000);
});
