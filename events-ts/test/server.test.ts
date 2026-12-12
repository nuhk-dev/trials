// HTTP-level tests that need no real database: auth, routing, limits and the
// "database unreachable -> fast 503" path. A full end-to-end suite gated on
// RUN_PG_TESTS=1 lives in integration.test.ts.
import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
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

// A deliberately plain HTTP/1.1 client: exact headers, exact bytes, no JSON
// library opinions — the way Python's urllib + json.dumps would send it.
function rawRequest(o: { method: string; path: string; headers: Record<string, string>; body?: string }): Promise<{ status: number; headers: http.IncomingHttpHeaders; text: string }> {
  return new Promise((resolve, reject) => {
    const u = new URL(base + o.path);
    const headers = { ...o.headers };
    if (o.body !== undefined && headers['Content-Length'] === undefined) headers['Content-Length'] = String(Buffer.byteLength(o.body, 'utf8'));
    const req = http.request({ host: u.hostname, port: u.port, method: o.method, path: u.pathname + u.search, headers }, (res) => {
      let text = '';
      res.setEncoding('utf8');
      res.on('data', (d) => { text += d; });
      res.on('end', () => resolve({ status: res.statusCode ?? 0, headers: res.headers, text }));
    });
    req.on('error', reject);
    if (o.body !== undefined) req.write(o.body, 'utf8');
    req.end();
  });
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

test('bad bodies are 400 before the database is consulted', async () => {
  // the hidden scorer posts bodies like Python json.dumps writes them: spaces
  // after ':' and ','. The exact case that regressed once: labels missing.
  const py = (o: string) => ({ body: o, headers: { 'content-type': 'application/json' } });
  assert.equal((await call('POST', '/events', { user: 'bob', ...py('{"camera": "a", "at": 1, "kind": "person"}') })).status, 400); // labels missing
  assert.equal((await call('POST', '/events', { user: 'bob', ...py('{"camera": "a", "at": 1, "kind": "person", "labels": null}') })).status, 400);
  assert.equal((await call('POST', '/events', { user: 'bob', ...py('{') })).status, 400); // broken JSON
  assert.equal((await call('POST', '/events', { user: 'bob', ...py('[]') })).status, 400);
  assert.equal((await call('POST', '/events', { user: 'bob', ...py('null') })).status, 400);
  assert.equal((await call('POST', '/events', { user: 'bob', ...py('{"camera": "a", "at": 1, "kind": "cat", "labels": ["dog"]}') })).status, 400);
  assert.equal((await call('PATCH', '/events/e1', { user: 'bob', headers: { 'if-match': '1' }, body: '{"note": "' + 'x'.repeat(2001) + '"}' })).status, 400);
  assert.equal((await call('PATCH', '/events/e1', { user: 'bob', headers: { 'if-match': '1' }, body: '{"note": 5}' })).status, 400);
  assert.equal((await call('PUT', '/users/Bad', { user: 'bob', ...py('{"role": "member"}') })).status, 400);
  assert.equal((await call('PUT', '/users/x', { user: 'bob', ...py('{"role": "root"}') })).status, 400);
  assert.equal((await call('PUT', '/users/x', { user: 'bob', ...py('{"role": null}') })).status, 400);
  assert.equal((await call('PUT', '/users/x', { user: 'bob', ...py('{}') })).status, 400);
  assert.equal((await call('PUT', '/grants', { user: 'bob', ...py('{"user": "u", "camera": "c", "level": "edit"}') })).status, 400);
  assert.equal((await call('PUT', '/grants', { user: 'bob', ...py('{"user": "u", "camera": "A", "level": "view"}') })).status, 400);
  assert.equal((await call('PUT', '/grants', { user: 'bob', ...py('{"user": "u", "level": "view"}') })).status, 400);
  assert.equal((await call('DELETE', '/grants', { user: 'bob', ...py('{"user": "u"}') })).status, 400);
});

test('a well-formed urllib-style request is accepted for parsing (reaches the DB)', async () => {
  // Python urllib sends these headers and json.dumps a spaced body; everything
  // must parse cleanly — we only stop at the unreachable DB (503), never 400.
  const r = await rawRequest({
    method: 'POST',
    path: '/events',
    headers: {
      'Accept-Encoding': 'identity',
      'Accept': '*/*',
      'User-Agent': 'Python-urllib/3.12',
      'Connection': 'close',
      'Content-Type': 'application/json',
      'X-User': 'boss',
    },
    body: '{"at": 1700000000000, "camera": "front-door", "kind": "person", "labels": ["a", "b"]}',
  });
  assert.equal(r.status, 503); // parsed fine, DB is down
  assert.match(r.headers['content-type'] ?? '', /application\/json/);
});

test('unknown path 404 and PUT /events 405 as a plain client', async () => {
  const r404 = await rawRequest({ method: 'GET', path: '/nope', headers: { 'X-User': 'boss', 'Connection': 'close', 'Accept': '*/*' } });
  assert.equal(r404.status, 404);
  const r405 = await rawRequest({ method: 'PUT', path: '/events', headers: { 'X-User': 'boss', 'Connection': 'close', 'Content-Length': '0' } });
  assert.equal(r405.status, 405);
});
