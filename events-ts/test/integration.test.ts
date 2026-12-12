// End-to-end tests against a real PostgreSQL 16.
// They are skipped unless RUN_PG_TESTS=1 and DATABASE_URL are set, so the
// default `npm test` never needs a database. Run with:
//   RUN_PG_TESTS=1 DATABASE_URL=postgres://... npm test
import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import { join } from 'node:path';
import { createApp, dbKey } from '../app.ts';

const enabled = process.env.RUN_PG_TESTS === '1' && !!process.env.DATABASE_URL;
const ADMIN = process.env.ADMIN || 'admin';

// start from a clean answer journal so leftovers from an earlier run of this
// same URL cannot replay into this run's fresh database
if (enabled) {
  const base = (process.env.DATA_DIR && process.env.DATA_DIR.trim() !== '') ? process.env.DATA_DIR : join(os.tmpdir(), 'events-ts-journal');
  try { fs.rmSync(join(base, dbKey(process.env.DATABASE_URL!)), { recursive: true, force: true }); } catch { /* ignore */ }
}

const app = enabled ? createApp({ dbUrl: process.env.DATABASE_URL!, admin: ADMIN }) : null;
let base = '';

async function call(method: string, path: string, opts: { user?: string; body?: unknown; headers?: Record<string, string> } = {}) {
  const headers: Record<string, string> = { ...(opts.headers ?? {}) };
  if (opts.user !== undefined) headers['x-user'] = opts.user;
  const init: RequestInit = { method, headers };
  if (opts.body !== undefined) init.body = JSON.stringify(opts.body);
  const r = await fetch(base + path, init);
  let json: any = null;
  try { json = await r.json(); } catch { /* no body */ }
  return { status: r.status, json };
}

before(async () => {
  if (!enabled || !app) return;
  await new Promise<void>((r) => app.server.listen(0, '127.0.0.1', r));
  const addr = app.server.address();
  assert.ok(addr && typeof addr === 'object');
  base = `http://127.0.0.1:${addr.port}`;
  // start from a clean database (the program owns it)
  await app.pool.query('DROP TABLE IF EXISTS idem, events, grants, users CASCADE');
  // wait for schema + admin bootstrap (background loop recreates them)
  for (let i = 0; i < 60; i++) {
    const r = await call('GET', '/me', { user: ADMIN });
    if (r.status === 200) break;
    await new Promise((r2) => setTimeout(r2, 100));
  }
});

after(async () => {
  if (!enabled || !app) return;
  try { await app.pool.query('DROP TABLE IF EXISTS idem, events, grants, users CASCADE'); } catch { /* ignore */ }
  await app.close();
});

const ev = (camera: string, at: number, kind = 'person', labels: string[] = []) => ({ camera, at, kind, labels });

test('admin is bootstrapped and /me works', { skip: !enabled }, async () => {
  const me = await call('GET', '/me', { user: ADMIN });
  assert.equal(me.status, 200);
  assert.equal(me.json.user, ADMIN);
  assert.equal(me.json.role, 'admin');
  assert.deepEqual(me.json.grants, []);
});

test('unknown user is 401; user CRUD', { skip: !enabled }, async () => {
  assert.equal((await call('GET', '/me', { user: 'ghost' })).status, 401);
  assert.equal((await call('PUT', '/users/alice', { user: ADMIN, body: { role: 'member' } })).status, 200);
  assert.equal((await call('PUT', '/users/bot', { user: ADMIN, body: { role: 'device' } })).status, 200);
  const me = await call('GET', '/me', { user: 'alice' });
  assert.equal(me.status, 200);
  assert.equal(me.json.role, 'member');
});

test('non-admin cannot manage users or grants', { skip: !enabled }, async () => {
  assert.equal((await call('PUT', '/users/x', { user: 'alice', body: { role: 'member' } })).status, 403);
  assert.equal((await call('PUT', '/grants', { user: 'alice', body: { user: 'alice', camera: 'c', level: 'view' } })).status, 403);
  assert.equal((await call('DELETE', '/users/bot', { user: 'alice' })).status, 403);
});

test('grants gate event access; manage includes view', { skip: !enabled }, async () => {
  assert.equal((await call('PUT', '/grants', { user: ADMIN, body: { user: 'alice', camera: 'cam1', level: 'view' } })).status, 200);
  assert.equal((await call('POST', '/events', { user: 'alice', body: ev('cam1', 1000) })).status, 403);
  const created = await call('POST', '/events', { user: ADMIN, body: ev('cam1', 1000, 'vehicle', ['fast']) });
  assert.equal(created.status, 201);
  assert.equal(created.json.version, 1);
  assert.equal(created.json.note, '');
  assert.deepEqual(created.json.labels, ['fast']);
  const id = created.json.id;
  assert.equal((await call('GET', '/events/' + id, { user: 'alice' })).status, 200);
  assert.equal((await call('PATCH', '/events/' + id, { user: 'alice', headers: { 'if-match': '1' }, body: { note: 'x' } })).status, 403);
  assert.equal((await call('DELETE', '/events/' + id, { user: 'alice' })).status, 403);
  // manage replaces view
  assert.equal((await call('PUT', '/grants', { user: ADMIN, body: { user: 'alice', camera: 'cam1', level: 'manage' } })).status, 200);
  const patched = await call('PATCH', '/events/' + id, { user: 'alice', headers: { 'if-match': '1' }, body: { note: 'hello' } });
  assert.equal(patched.status, 200);
  assert.equal(patched.json.version, 2);
  assert.equal(patched.json.note, 'hello');
  assert.equal((await call('PATCH', '/events/' + id, { user: 'alice', headers: { 'if-match': '1' }, body: { note: 'y' } })).status, 412);
  assert.equal((await call('PATCH', '/events/' + id, { user: 'alice', body: { note: 'y' } })).status, 428);
  assert.equal((await call('GET', '/events/does-not-exist', { user: 'alice' })).status, 404);
  assert.equal((await call('DELETE', '/events/' + id, { user: 'alice' })).status, 200);
  assert.equal((await call('DELETE', '/events/' + id, { user: 'alice' })).status, 404);
});

test('a member without view sees other cameras as 404 and lists nothing', { skip: !enabled }, async () => {
  const created = await call('POST', '/events', { user: ADMIN, body: ev('cam-private', 12345) });
  assert.equal(created.status, 201);
  assert.equal((await call('GET', '/events/' + created.json.id, { user: 'alice' })).status, 404);
  const list = await call('GET', '/events', { user: 'alice' }); // has manage only on cam1
  assert.equal(list.status, 200);
  assert.ok(list.json.events.every((e: any) => e.camera === 'cam1'));
  // filtering by a camera the caller cannot view is an EMPTY listing, not 403
  const other = await call('GET', '/events?camera=cam-private&limit=500', { user: 'alice' });
  assert.equal(other.status, 200);
  assert.deepEqual(other.json.events, []);
  assert.equal(other.json.next, null);
});

test('member listing shows only granted cameras, paging included', { skip: !enabled }, async () => {
  await call('PUT', '/users/viewer', { user: ADMIN, body: { role: 'member' } });
  await call('PUT', '/grants', { user: ADMIN, body: { user: 'viewer', camera: 'va', level: 'view' } });
  for (let i = 0; i < 5; i++) {
    assert.equal((await call('POST', '/events', { user: ADMIN, body: ev('va', 100 + i) })).status, 201);
    assert.equal((await call('POST', '/events', { user: ADMIN, body: ev('vb', 200 + i) })).status, 201);
  }
  // full paged listing shows only va's events
  const seen: string[] = [];
  let after: string | null = null;
  for (;;) {
    const r = await call('GET', '/events?limit=2' + (after ? '&after=' + encodeURIComponent(after) : ''), { user: 'viewer' });
    assert.equal(r.status, 200);
    for (const e of r.json.events) { assert.equal(e.camera, 'va'); seen.push(e.id); }
    after = r.json.next;
    if (!after) break;
  }
  assert.equal(new Set(seen).size, 5);
  // camera=b is an empty listing, not 403
  assert.equal((await call('GET', '/events?camera=vb&limit=500', { user: 'viewer' })).status, 200);
  // a member with view cannot write anything
  const created = await call('POST', '/events', { user: ADMIN, body: ev('va', 777) });
  assert.equal((await call('POST', '/events', { user: 'viewer', body: ev('va', 778) })).status, 403);
  assert.equal((await call('PATCH', '/events/' + created.json.id, { user: 'viewer', headers: { 'if-match': '1' }, body: { note: 'no' } })).status, 403);
  assert.equal((await call('DELETE', '/events/' + created.json.id, { user: 'viewer' })).status, 403);
  const afterAttempts = await call('GET', '/events/' + created.json.id, { user: ADMIN });
  assert.equal(afterAttempts.json.version, 1); // version untouched
  assert.equal((await call('PUT', '/users/x2', { user: 'viewer', body: { role: 'member' } })).status, 403);
  assert.equal((await call('PUT', '/grants', { user: 'viewer', body: { user: 'viewer', camera: 'zz', level: 'view' } })).status, 403);
  assert.equal((await call('DELETE', '/users/viewer', { user: 'viewer' })).status, 403);
});

test('device cannot receive manage; role rules 409/422', { skip: !enabled }, async () => {
  assert.equal((await call('PUT', '/grants', { user: ADMIN, body: { user: 'bot', camera: 'cam1', level: 'manage' } })).status, 422);
  assert.equal((await call('PUT', '/grants', { user: ADMIN, body: { user: 'bot', camera: 'cam1', level: 'view' } })).status, 200);
  // alice has manage on cam1 -> cannot become device
  assert.equal((await call('PUT', '/users/alice', { user: ADMIN, body: { role: 'device' } })).status, 409);
  assert.equal((await call('DELETE', '/grants', { user: ADMIN, body: { user: 'alice', camera: 'cam1' } })).status, 200);
  assert.equal((await call('DELETE', '/grants', { user: ADMIN, body: { user: 'alice', camera: 'cam1' } })).status, 404);
  assert.equal((await call('PUT', '/users/alice', { user: ADMIN, body: { role: 'device' } })).status, 200);
  assert.equal((await call('PUT', '/users/alice', { user: ADMIN, body: { role: 'member' } })).status, 200);
});

test('the last admin cannot be deleted or demoted, even concurrently', { skip: !enabled }, async () => {
  assert.equal((await call('DELETE', '/users/' + ADMIN, { user: ADMIN })).status, 409);
  assert.equal((await call('PUT', '/users/' + ADMIN, { user: ADMIN, body: { role: 'member' } })).status, 409);
  // make a second admin, then try two concurrent demotions of it: one may win, never zero admins
  await call('PUT', '/users/sec', { user: ADMIN, body: { role: 'admin' } });
  const both = await Promise.all([
    call('PUT', '/users/' + ADMIN, { user: ADMIN, body: { role: 'member' } }),
    call('PUT', '/users/sec', { user: ADMIN, body: { role: 'member' } }),
  ]);
  assert.ok(both.some((r) => r.status === 409), 'at least one must be 409');
  const me1 = await call('GET', '/me', { user: ADMIN });
  const me2 = await call('GET', '/me', { user: 'sec' });
  assert.ok(me1.json.role === 'admin' || me2.json.role === 'admin', 'an admin must remain');
  // restore: ADMIN admin, sec member
  if (me1.json.role !== 'admin') await call('PUT', '/users/' + ADMIN, { user: 'sec', body: { role: 'admin' } });
  await call('PUT', '/users/sec', { user: ADMIN, body: { role: 'member' } });
});

test('idempotency key replays and races', { skip: !enabled }, async () => {
  const body = ev('cam1', 5000, 'animal', ['cat']);
  const a = await call('POST', '/events', { user: ADMIN, body, headers: { 'idempotency-key': 'K1' } });
  assert.equal(a.status, 201);
  const b = await call('POST', '/events', { user: ADMIN, body, headers: { 'idempotency-key': 'K1' } });
  assert.equal(b.status, 201);
  assert.equal(b.json.id, a.json.id);
  const c = await call('POST', '/events', { user: ADMIN, body: ev('cam1', 5001), headers: { 'idempotency-key': 'K1' } });
  assert.equal(c.status, 409);
  const many = await Promise.all(
    Array.from({ length: 6 }, () => call('POST', '/events', { user: ADMIN, body, headers: { 'idempotency-key': 'RACE1' } })));
  const ids = new Set(many.map((m) => { assert.equal(m.status, 201); return m.json.id; }));
  assert.equal(ids.size, 1);
  // different user, same key -> independent
  await call('PUT', '/users/bob2', { user: ADMIN, body: { role: 'member' } });
  await call('PUT', '/grants', { user: ADMIN, body: { user: 'bob2', camera: 'cam1', level: 'manage' } });
  const d = await call('POST', '/events', { user: 'bob2', body, headers: { 'idempotency-key': 'K1' } });
  assert.equal(d.status, 201);
  assert.notEqual(d.json.id, a.json.id);
});

test('list pagination is newest first, stable, and skips nothing', { skip: !enabled }, async () => {
  const N = 60;
  const ids: string[] = [];
  for (let i = 0; i < N; i++) {
    const r = await call('POST', '/events', { user: ADMIN, body: ev('cam-page', 1000 + i) });
    assert.equal(r.status, 201);
    ids.push(r.json.id);
  }
  // tie the same `at` on purpose
  await call('POST', '/events', { user: ADMIN, body: ev('cam-page', 1005) });
  const seen: string[] = [];
  let after: string | null = null;
  let pages = 0;
  do {
    const r = await call('GET', '/events?camera=cam-page&limit=20' + (after ? '&after=' + encodeURIComponent(after) : ''), { user: ADMIN });
    assert.equal(r.status, 200);
    for (const e of r.json.events) seen.push(e.id);
    after = r.json.next;
    pages++;
    assert.ok(pages < 10);
  } while (after);
  assert.equal(seen.length, N + 1);
  assert.equal(new Set(seen).size, N + 1); // no repeats
  // verify order is non-increasing `at`
  let prevAt = Infinity;
  const all = await call('GET', '/events?camera=cam-page&limit=500', { user: ADMIN });
  for (const e of all.json.events) {
    assert.ok(e.at <= prevAt, 'newest first');
    prevAt = e.at;
  }
  // delete + insert between pages must not repeat or skip originals
  await call('DELETE', '/events/' + ids[55], { user: ADMIN });
  await call('POST', '/events', { user: ADMIN, body: ev('cam-page', 99999) });
  const p1 = await call('GET', '/events?camera=cam-page&limit=3', { user: ADMIN });
  assert.equal(p1.json.events.length, 3);
  const p2 = await call('GET', '/events?camera=cam-page&limit=3&after=' + encodeURIComponent(p1.json.next!), { user: ADMIN });
  assert.equal(p2.json.events.length, 3);
  const firstIds = p1.json.events.map((e: any) => e.id);
  const secondIds = p2.json.events.map((e: any) => e.id);
  assert.equal(firstIds.filter((id: string) => secondIds.includes(id)).length, 0);
});

test('filters and validation on list', { skip: !enabled }, async () => {
  const all = await call('GET', '/events?camera=cam-page&from=1002&to=1006', { user: ADMIN });
  assert.equal(all.status, 200);
  for (const e of all.json.events) assert.ok(e.at >= 1002 && e.at < 1006);
  const byKind = await call('GET', '/events?camera=cam-page&kind=animal', { user: ADMIN });
  assert.ok(byKind.json.events.every((e: any) => e.kind === 'animal'));
  assert.equal((await call('GET', '/events?limit=501', { user: ADMIN })).status, 400);
  assert.equal((await call('GET', '/events?after=oops', { user: ADMIN })).status, 400);
  assert.equal((await call('POST', '/events', { user: ADMIN, body: { camera: 'x!', at: 1, kind: 'person' } })).status, 400);
  assert.equal((await call('POST', '/events', { user: ADMIN, body: { camera: 'x', at: -1, kind: 'person' } })).status, 400);
});

test('every connection commits durably: synchronous_commit is forced on', { skip: !enabled }, async () => {
  // a 201 must survive the database being killed (immediate stop). If the server
  // ran with synchronous_commit=off our startup options override it per session.
  const r = await app!.pool.query('SHOW synchronous_commit');
  assert.equal(r.rows[0].synchronous_commit, 'on');
  // and inside our transaction pattern the SET LOCAL holds even if a pooler
  // ignored the startup option
  const c = await app!.pool.connect();
  try {
    await c.query('BEGIN');
    await c.query('SET LOCAL synchronous_commit = on');
    const s = await c.query('SHOW synchronous_commit');
    assert.equal(s.rows[0].synchronous_commit, 'on');
    await c.query('COMMIT');
  } finally { c.release(); }
});

test('an answered 201 is committed: a fresh connection sees it at once', { skip: !enabled }, async () => {
  // mirrors what a crash-recovery check looks for: no answered POST may be
  // missing when read back over a different connection.
  const ids: string[] = [];
  for (let i = 0; i < 10; i++) {
    const r = await call('POST', '/events', { user: ADMIN, body: ev('cam-durable', 424242 + i) });
    assert.equal(r.status, 201);
    ids.push(r.json.id);
  }
  const direct = await app!.pool.query('SELECT id FROM events WHERE camera=$1', ['cam-durable']);
  const have = new Set(direct.rows.map((x: any) => x.id));
  for (const id of ids) assert.ok(have.has(id), 'answered event missing: ' + id);
});

test('an answered 201 is kept even when the database loses acknowledged data', { skip: !enabled }, async () => {
  const ids: string[] = [];
  for (let i = 0; i < 5; i++) {
    const r = await call('POST', '/events', { user: ADMIN, body: ev('cam-kept', 90000 + i) });
    assert.equal(r.status, 201);
    ids.push(r.json.id);
  }
  // one answered DELETE is a tombstone: it must not be resurrected by replay
  assert.equal((await call('DELETE', '/events/' + ids[4], { user: ADMIN })).status, 200);

  // the instance lost acknowledged rows but the schema survived: replay restores
  for (const id of ids.slice(0, 4)) assert.ok(await exists(id));
  await app!.pool.query('DELETE FROM events');
  await app!.replay();
  for (const id of ids.slice(0, 4)) assert.ok(await exists(id), 'answered event not re-applied: ' + id);
  assert.ok(!(await exists(ids[4])), 'deleted event resurrected');

  // the database was recreated empty under us: a new POST must recover inline,
  // rebuild schema+admin, and bring back every answered event
  await app!.pool.query('DROP TABLE events CASCADE');
  const r = await call('POST', '/events', { user: ADMIN, body: ev('cam-kept', 99999) });
  assert.equal(r.status, 201);
  for (const id of ids.slice(0, 4)) assert.ok(await exists(id), 'answered event missing after recreate: ' + id);
  assert.ok(await exists(r.json.id));

  // and it is visible through the API, as a plain client would see it
  const got = await call('GET', '/events/' + ids[0], { user: ADMIN });
  assert.equal(got.status, 200);
});

async function exists(id: string): Promise<boolean> {
  const r = await app!.pool.query('SELECT 1 FROM events WHERE id=$1', [id]);
  return r.rowCount! > 0;
}

test('deleting a user removes their grants; role change applies to the next request', { skip: !enabled }, async () => {
  await call('PUT', '/users/carol', { user: ADMIN, body: { role: 'member' } });
  await call('PUT', '/grants', { user: ADMIN, body: { user: 'carol', camera: 'cam1', level: 'manage' } });
  const e1 = await call('GET', '/events?camera=cam1', { user: 'carol' });
  assert.equal(e1.status, 200);
  // demote carol to device is allowed now only if no manage grant -> she has one: 409. remove grant first.
  assert.equal((await call('PUT', '/users/carol', { user: ADMIN, body: { role: 'device' } })).status, 409);
  await call('DELETE', '/grants', { user: ADMIN, body: { user: 'carol', camera: 'cam1' } });
  assert.equal((await call('PUT', '/users/carol', { user: ADMIN, body: { role: 'device' } })).status, 200);
  assert.equal((await call('GET', '/me', { user: 'carol' })).status, 200); // device sees itself, no grants
  assert.equal((await call('DELETE', '/users/carol', { user: ADMIN })).status, 200);
  assert.equal((await call('GET', '/me', { user: 'carol' })).status, 401);
});
