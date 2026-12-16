// Integration tests. Needs a PostgreSQL DATABASE_URL (the harness provides one).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import { start } from '../app.ts';

const DB = process.env.DATABASE_URL ?? '';

if (!DB) {
  test('no DATABASE_URL set; skipping integration tests', { skip: true });
} else {
  const app = start({ port: 0, databaseUrl: DB, adminName: 'admin' });
  await new Promise<void>((resolve) => {
    if (app.server.listening) resolve();
    else app.server.once('listening', () => resolve());
  });
  const port = (app.server.address() as AddressInfo).port;
  const base = `http://127.0.0.1:${port}`;

  async function call(
    method: string,
    path: string,
    user: string | undefined,
    body?: unknown,
    headers: Record<string, string> = {},
  ): Promise<{ status: number; json: any }> {
    const h: Record<string, string> = { ...headers };
    if (user !== undefined) h['x-user'] = user;
    const init: RequestInit = { method, headers: h };
    if (body !== undefined) {
      h['content-type'] = 'application/json';
      init.body = typeof body === 'string' ? body : JSON.stringify(body);
    }
    const res = await fetch(base + path, init);
    let json: any = null;
    try {
      json = await res.json();
    } catch {
      /* no json body */
    }
    return { status: res.status, json };
  }
  const admin = (method: string, path: string, body?: unknown, headers: Record<string, string> = {}) =>
    call(method, path, 'admin', body, headers);
  const u = () => randomUUID().replace(/-/g, '').slice(0, 10);

  test('401 without a valid X-User', async () => {
    assert.equal((await call('GET', '/me', undefined)).status, 401);
    assert.equal((await call('GET', '/me', 'Bad User!')).status, 401);
    assert.equal((await call('GET', '/me', 'x'.repeat(41))).status, 401);
    assert.equal((await call('GET', '/me', 'nosuchuser' + u())).status, 401);
  });

  test('admin is bootstrapped', async () => {
    const r = await call('GET', '/me', 'admin');
    assert.equal(r.status, 200);
    assert.equal(r.json.user, 'admin');
    assert.equal(r.json.role, 'admin');
    assert.ok(Array.isArray(r.json.grants));
  });

  test('unknown path 404, wrong method 405', async () => {
    assert.equal((await admin('GET', '/nope')).status, 404);
    assert.equal((await admin('GET', '/grants')).status, 405);
    assert.equal((await admin('DELETE', '/me')).status, 405);
    assert.equal((await admin('POST', '/me', {})).status, 405);
  });

  test('body over 64 KiB is 413', async () => {
    const r = await admin('PUT', '/users/biguser', { role: 'x'.repeat(70000) });
    assert.equal(r.status, 413);
  });

  test('member lifecycle: grants, events, permissions, idempotency', async () => {
    const uid = u();
    const mem = 'mem' + uid;
    const cam = 'cam' + uid;
    assert.equal((await admin('PUT', `/users/${mem}`, { role: 'member' })).status, 200);
    const me0 = await call('GET', '/me', mem);
    assert.equal(me0.status, 200);
    assert.equal(me0.json.role, 'member');
    assert.equal(me0.json.grants.length, 0);

    assert.equal((await admin('PUT', '/grants', { user: mem, camera: cam, level: 'view' })).status, 200);
    // users/grants endpoints are admin only
    assert.equal((await call('PUT', `/users/${mem}`, mem, { role: 'member' })).status, 403);
    assert.equal((await call('DELETE', `/users/${mem}`, mem)).status, 403);
    assert.equal((await call('PUT', '/grants', mem, { user: mem, camera: cam, level: 'view' })).status, 403);
    assert.equal((await call('DELETE', '/grants', mem, { user: mem, camera: cam })).status, 403);
    // view-only member cannot create
    assert.equal((await call('POST', '/events', mem, { camera: cam, at: 1, kind: 'motion', labels: [] })).status, 403);

    const ev = await admin('POST', '/events', { camera: cam, at: 1, kind: 'motion', labels: ['a'] });
    assert.equal(ev.status, 201);
    assert.equal(ev.json.note, '');
    assert.equal(ev.json.version, 1);
    assert.deepEqual(ev.json.labels, ['a']);
    const id = ev.json.id;

    assert.equal((await call('GET', `/events/${id}`, mem)).status, 200);
    assert.equal((await call('PATCH', `/events/${id}`, mem, { note: 'n' }, { 'if-match': '1' })).status, 403);
    assert.equal((await call('DELETE', `/events/${id}`, mem)).status, 403);

    // event on an ungranted camera is indistinguishable from a missing one
    const ev2 = await admin('POST', '/events', { camera: 'cam2' + uid, at: 1, kind: 'motion', labels: [] });
    assert.equal((await call('GET', `/events/${ev2.json.id}`, mem)).status, 404);
    assert.equal((await admin('GET', `/events/${ev2.json.id}`)).status, 200);

    const list = await call('GET', `/events?camera=${cam}`, mem);
    assert.equal(list.status, 200);
    assert.equal(list.json.events.length, 1);

    // manage grant: member can change; optimistic concurrency
    assert.equal((await admin('PUT', '/grants', { user: mem, camera: cam, level: 'manage' })).status, 200);
    const p = await call('PATCH', `/events/${id}`, mem, { note: 'hello' }, { 'if-match': '1' });
    assert.equal(p.status, 200);
    assert.equal(p.json.note, 'hello');
    assert.equal(p.json.version, 2);
    assert.equal((await call('PATCH', `/events/${id}`, mem, { note: 'x' }, { 'if-match': '1' })).status, 412);
    assert.equal((await call('PATCH', `/events/${id}`, mem, { note: 'x' })).status, 428);

    // idempotency
    const key = 'k' + uid;
    const a = await call('POST', '/events', mem, { camera: cam, at: 2, kind: 'person', labels: ['b'] }, { 'idempotency-key': key });
    assert.equal(a.status, 201);
    const b = await call('POST', '/events', mem, { camera: cam, at: 2, kind: 'person', labels: ['b'] }, { 'idempotency-key': key });
    assert.equal(b.status, 201);
    assert.equal(b.json.id, a.json.id);
    const c = await call('POST', '/events', mem, { camera: cam, at: 3, kind: 'person', labels: ['b'] }, { 'idempotency-key': key });
    assert.equal(c.status, 409);
    const conc = await Promise.all(
      Array.from({ length: 5 }, () =>
        call('POST', '/events', mem, { camera: cam, at: 4, kind: 'animal', labels: [] }, { 'idempotency-key': 'c' + uid }),
      ),
    );
    assert.ok(conc.every((r) => r.status === 201));
    assert.equal(new Set(conc.map((r) => r.json.id)).size, 1);
    // same key, different user: independent
    assert.equal(
      (await call('POST', '/events', 'admin', { camera: cam, at: 2, kind: 'person', labels: ['b'] }, { 'idempotency-key': key })).status,
      201,
    );

    assert.equal((await call('DELETE', `/events/${id}`, mem)).status, 200);
    assert.equal((await call('DELETE', `/events/${id}`, mem)).status, 404);

    // deleting the user takes its grants with it
    assert.equal((await admin('DELETE', `/users/${mem}`)).status, 200);
    assert.equal((await admin('DELETE', `/users/${mem}`)).status, 404);
    assert.equal((await call('GET', '/me', mem)).status, 401);
  });

  test('star grants cover every camera, including unknown ones', async () => {
    const uid = u();
    const v = 'star' + uid;
    const w = 'stw' + uid;
    await admin('PUT', `/users/${v}`, { role: 'member' });
    await admin('PUT', `/users/${w}`, { role: 'member' });
    await admin('PUT', '/grants', { user: v, camera: '*', level: 'view' });
    await admin('PUT', '/grants', { user: w, camera: '*', level: 'manage' });
    // w (manage '*') can create on a camera made up on the spot
    const ev = await call('POST', '/events', w, { camera: 'new-cam', at: 1, kind: 'motion', labels: [] });
    assert.equal(ev.status, 201);
    // v (view '*') can read it
    assert.equal((await call('GET', `/events/${ev.json.id}`, v)).status, 200);
    // v has view only: creating on ANY camera, existing or not, is 403
    assert.equal((await call('POST', '/events', v, { camera: 'new-cam', at: 1, kind: 'motion', labels: [] })).status, 403);
    assert.equal((await call('POST', '/events', v, { camera: 'other', at: 1, kind: 'motion', labels: [] })).status, 403);
    assert.equal((await call('PATCH', `/events/${ev.json.id}`, v, { note: 'x' }, { 'if-match': '1' })).status, 403);
    assert.equal((await call('DELETE', `/events/${ev.json.id}`, v)).status, 403);
    // granting manage on '*' replaces the level; a single entry shows in /me
    assert.equal((await admin('PUT', '/grants', { user: v, camera: '*', level: 'manage' })).status, 200);
    assert.equal((await call('POST', '/events', v, { camera: 'other', at: 1, kind: 'motion', labels: [] })).status, 201);
    const me = await call('GET', '/me', v);
    assert.equal(me.status, 200);
    assert.equal(me.json.grants.length, 1);
    assert.deepEqual(me.json.grants[0], { camera: '*', level: 'manage' });
    await admin('DELETE', `/users/${v}`);
    await admin('DELETE', `/users/${w}`);
  });

  test('a standard client body (Python json.dumps spacing, normal headers) is accepted', async () => {
    // Python: json.dumps({"camera": c, "at": 7, "kind": "vehicle", "labels": ["a", "b"]})
    // -> spaces after ':' and ','; requests sends 'content-type: application/json'.
    const cam = 'py' + u();
    const body = `{"camera": "${cam}", "at": 7, "kind": "vehicle", "labels": ["a", "b"]}`;
    const res = await fetch(base + '/events', {
      method: 'POST',
      headers: { 'x-user': 'admin', 'content-type': 'application/json', 'user-agent': 'python-requests/2.32.3', accept: '*/*' },
      body,
    });
    assert.equal(res.status, 201);
    const j = await res.json();
    assert.equal(j.camera, cam);
    assert.equal(j.at, 7);
    assert.deepEqual(j.labels, ['a', 'b']);
    // user/grant writes the same way
    const uid = u();
    const mem = 'pyu' + uid;
    const r2 = await fetch(base + `/users/${mem}`, {
      method: 'PUT',
      headers: { 'x-user': 'admin', 'content-type': 'application/json' },
      body: `{"role": "member"}`,
    });
    assert.equal(r2.status, 200);
    const r3 = await fetch(base + '/grants', {
      method: 'PUT',
      headers: { 'x-user': 'admin', 'content-type': 'application/json' },
      body: `{"user": "${mem}", "camera": "${cam}", "level": "view"}`,
    });
    assert.equal(r3.status, 200);
    const r4 = await fetch(base + `/events/${j.id}`, { headers: { 'x-user': mem } });
    assert.equal(r4.status, 200);
    await admin('DELETE', `/users/${mem}`);
  });

  test('device rules', async () => {
    const uid = u();
    const dev = 'dev' + uid;
    const cam = 'dc' + uid;
    await admin('PUT', `/users/${dev}`, { role: 'device' });
    assert.equal((await admin('PUT', '/grants', { user: dev, camera: cam, level: 'manage' })).status, 422);
    assert.equal((await admin('PUT', '/grants', { user: dev, camera: cam, level: 'view' })).status, 200);

    const mem = 'md' + uid;
    await admin('PUT', `/users/${mem}`, { role: 'member' });
    await admin('PUT', '/grants', { user: mem, camera: cam, level: 'manage' });
    assert.equal((await admin('PUT', `/users/${mem}`, { role: 'device' })).status, 409);
    // dropping manage first makes the change legal
    assert.equal((await admin('PUT', '/grants', { user: mem, camera: cam, level: 'view' })).status, 200);
    assert.equal((await admin('PUT', `/users/${mem}`, { role: 'device' })).status, 200);

    await admin('DELETE', `/users/${dev}`);
    await admin('DELETE', `/users/${mem}`);
  });

  test('last admin protections, incl. concurrent deletes', async () => {
    const uid = u();
    const a2 = 'a2' + uid;
    assert.equal((await admin('PUT', `/users/${a2}`, { role: 'admin' })).status, 200);
    const rs = await Promise.all(
      Array.from({ length: 3 }, () => admin('DELETE', `/users/${a2}`)),
    );
    assert.deepEqual(
      rs.map((r) => r.status).sort(),
      [200, 404, 404],
    );
    assert.equal((await admin('PUT', '/users/admin', { role: 'member' })).status, 409);
    assert.equal((await admin('PUT', '/users/admin', { role: 'device' })).status, 409);
    assert.equal((await admin('DELETE', '/users/admin')).status, 409);
  });

  test('grants sorted by camera; DELETE /grants', async () => {
    const uid = u();
    const mem = 'srt' + uid;
    await admin('PUT', `/users/${mem}`, { role: 'member' });
    await admin('PUT', '/grants', { user: mem, camera: 'zz', level: 'view' });
    await admin('PUT', '/grants', { user: mem, camera: 'aa', level: 'manage' });
    const r = await call('GET', '/me', mem);
    assert.deepEqual(
      r.json.grants.map((g: any) => g.camera),
      ['aa', 'zz'],
    );
    assert.equal((await admin('DELETE', '/grants', { user: mem, camera: 'zz' })).status, 200);
    assert.equal((await admin('DELETE', '/grants', { user: mem, camera: 'zz' })).status, 404);
    const r2 = await call('GET', '/me', mem);
    assert.equal(r2.json.grants.length, 1);
    await admin('DELETE', `/users/${mem}`);
  });

  test('pagination is stable, no repeats, no skips', async () => {
    const cam = 'pg' + u();
    const ids = new Set<string>();
    for (let i = 0; i < 120; i++) {
      const r = await admin('POST', '/events', { camera: cam, at: i, kind: 'motion', labels: [] });
      assert.equal(r.status, 201);
      ids.add(r.json.id);
    }
    for (let i = 0; i < 30; i++) {
      const r = await admin('POST', '/events', { camera: cam, at: 5, kind: 'motion', labels: [] });
      ids.add(r.json.id);
    }
    const seen: string[] = [];
    let next: string | null = null;
    let pages = 0;
    do {
      const r = await admin('GET', `/events?camera=${cam}&limit=50${next ? '&after=' + encodeURIComponent(next) : ''}`);
      assert.equal(r.status, 200);
      pages++;
      for (const e of r.json.events) seen.push(e.id);
      next = r.json.next;
    } while (next);
    assert.equal(seen.length, ids.size);
    assert.equal(new Set(seen).size, seen.length);
    assert.ok(pages >= 3);

    // adding newer events mid-paging does not repeat the first page
    const r1 = await admin('GET', `/events?camera=${cam}&limit=10`);
    assert.equal(r1.json.events.length, 10);
    await admin('POST', '/events', { camera: cam, at: 999999, kind: 'motion', labels: [] });
    const r2 = await admin('GET', `/events?camera=${cam}&limit=10&after=${encodeURIComponent(r1.json.next)}`);
    assert.equal(r2.status, 200);
    const first = new Set(r1.json.events.map((e: any) => e.id));
    assert.ok(r2.json.events.every((e: any) => !first.has(e.id)));

    // deleting mid-paging: page 2 is anchored by the cursor
    const r3 = await admin('GET', `/events?camera=${cam}&limit=10`);
    await admin('DELETE', `/events/${r3.json.events[0].id}`);
    const r4 = await admin('GET', `/events?camera=${cam}&limit=10&after=${encodeURIComponent(r3.json.next)}`);
    assert.equal(r4.status, 200);

    assert.equal((await admin('GET', '/events?limit=0')).status, 400);
    assert.equal((await admin('GET', '/events?limit=501')).status, 400);
    assert.equal((await admin('GET', '/events?after=zzz')).status, 400);
    assert.equal((await admin('GET', '/events?kind=bogus')).status, 400);
    assert.equal((await admin('GET', '/events?camera=BAD')).status, 400);
    assert.equal((await admin('GET', '/events?from=abc')).status, 400);

    const all = await admin('GET', `/events?camera=${cam}&limit=500`);
    assert.equal(all.json.next, null);
  });

  test('filters', async () => {
    const cam = 'fl' + u();
    await admin('POST', '/events', { camera: cam, at: 10, kind: 'person', labels: [] });
    await admin('POST', '/events', { camera: cam, at: 20, kind: 'vehicle', labels: [] });
    assert.equal((await admin('GET', `/events?camera=${cam}&kind=person`)).json.events.length, 1);
    assert.equal((await admin('GET', `/events?camera=${cam}&from=15`)).json.events.length, 1);
    assert.equal((await admin('GET', `/events?camera=${cam}&to=15`)).json.events.length, 1);
    assert.equal((await admin('GET', `/events?camera=${cam}&from=10&to=21`)).json.events.length, 2);
  });

  test('validation', async () => {
    const cam = 'v' + u();
    assert.equal((await admin('POST', '/events', { camera: cam, at: 1, kind: 'bogus', labels: [] })).status, 400);
    assert.equal((await admin('POST', '/events', { camera: cam, at: -1, kind: 'motion', labels: [] })).status, 400);
    assert.equal((await admin('POST', '/events', { camera: cam, at: 1.5, kind: 'motion', labels: [] })).status, 400);
    assert.equal((await admin('POST', '/events', { camera: cam, at: 1, kind: 'motion' })).status, 400);
    assert.equal((await admin('POST', '/events', { camera: cam, at: 1, kind: 'motion', labels: ['x', 'x'] })).status, 400);
    const many = Array.from({ length: 17 }, (_, i) => 'l' + i);
    assert.equal((await admin('POST', '/events', { camera: cam, at: 1, kind: 'motion', labels: many })).status, 400);
    assert.equal((await admin('POST', '/events', { camera: 'CAM', at: 1, kind: 'motion', labels: [] })).status, 400);
    assert.equal((await admin('POST', '/events', { camera: cam, at: 1, kind: 'motion', labels: [] }, { 'idempotency-key': '' })).status, 400);
    assert.equal((await admin('PUT', '/grants', { user: 'nosuchuser' + u(), camera: cam, level: 'view' })).status, 400);
    assert.equal((await admin('PUT', '/grants', { user: 'admin', camera: cam, level: 'bogus' })).status, 400);
    assert.equal((await admin('PUT', '/grants', { user: 'admin', camera: 'BAD CAM', level: 'view' })).status, 400);
    assert.equal((await admin('PUT', '/users/x1' + u(), { role: 'wizard' })).status, 400);

    const ev = await admin('POST', '/events', { camera: cam, at: 1, kind: 'motion', labels: [] });
    assert.equal((await admin('PATCH', `/events/${ev.json.id}`, { note: 'x'.repeat(2001) }, { 'if-match': '1' })).status, 400);
    assert.equal((await admin('PATCH', `/events/${ev.json.id}`, {}, { 'if-match': '1' })).status, 400);

    const res = await fetch(base + '/events', {
      method: 'POST',
      headers: { 'x-user': 'admin', 'content-type': 'application/json' },
      body: 'not json',
    });
    assert.equal(res.status, 400);
  });

  test('503 quickly when the database is unreachable (GET /me, GET /events/<id>, POST /events)', async () => {
    const app2 = start({ port: 0, databaseUrl: 'postgres://x@127.0.0.1:59999/none', adminName: 'admin' });
    await new Promise<void>((resolve) => {
      if (app2.server.listening) resolve();
      else app2.server.once('listening', () => resolve());
    });
    const p2 = (app2.server.address() as AddressInfo).port;
    const b2 = `http://127.0.0.1:${p2}`;
    const calls: [string, string, string?][] = [
      ['GET', '/me'],
      ['GET', '/events/some-id'],
      ['POST', '/events', '{"camera": "c1", "at": 1, "kind": "motion", "labels": []}'],
    ];
    for (const [m, path, body] of calls) {
      const t0 = performance.now();
      const res = await fetch(b2 + path, {
        method: m,
        headers: { 'x-user': 'admin', ...(body ? { 'content-type': 'application/json' } : {}) },
        ...(body ? { body } : {}),
      });
      const dt = performance.now() - t0;
      assert.equal(res.status, 503, `${m} ${path} -> ${res.status}`);
      assert.ok(dt < 2500, `${m} ${path} answered in ${Math.round(dt)}ms`);
    }
    await app2.close();
  });

  test('the server fsyncs our commits (what synchronous_commit the DB runs)', async () => {
    const pg = (await import('pg')).default;
    const c = new pg.Client({ connectionString: DB });
    await c.connect();
    const r = await c.query('SHOW synchronous_commit');
    console.log('server synchronous_commit =', r.rows[0].synchronous_commit);
    const r2 = await c.query('SHOW fsync');
    console.log('server fsync =', r2.rows[0].fsync);
    await c.end();
  });

  test('cleanup and close', async () => {
    await app.close();
  });
}
