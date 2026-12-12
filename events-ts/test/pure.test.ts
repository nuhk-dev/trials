import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import { join } from 'node:path';
import {
  Journal,
  dbKey,
  parseXUser,
  canAccess,
  validateEventBody,
  validateRoleBody,
  validateGrantBody,
  validateDeleteGrantBody,
  validateNoteBody,
  canonicalHash,
  encodeCursor,
  decodeCursor,
  matchRoute,
  parseListParams,
} from '../app.ts';

test('parseXUser accepts valid names, rejects the rest', () => {
  assert.equal(parseXUser('bob'), 'bob');
  assert.equal(parseXUser('a-b-9'), 'a-b-9');
  assert.equal(parseXUser('x'.repeat(40)), 'x'.repeat(40));
  assert.equal(parseXUser(undefined), null);
  assert.equal(parseXUser(''), null);
  assert.equal(parseXUser('BOB'), null);
  assert.equal(parseXUser('bob!'), null);
  assert.equal(parseXUser('x'.repeat(41)), null);
  assert.equal(parseXUser(['bob', 'eve']), 'bob');
});

const g = (camera: string, level: 'view' | 'manage') => ({ camera, level });

test('canAccess matrix', () => {
  assert.equal(canAccess({ role: 'admin', grants: [] }, 'cam1', 'manage'), true);
  assert.equal(canAccess({ role: 'member', grants: [g('cam1', 'view')] }, 'cam1', 'view'), true);
  assert.equal(canAccess({ role: 'member', grants: [g('cam1', 'view')] }, 'cam1', 'manage'), false);
  assert.equal(canAccess({ role: 'member', grants: [g('cam1', 'manage')] }, 'cam1', 'view'), true);
  assert.equal(canAccess({ role: 'member', grants: [g('cam1', 'manage')] }, 'cam1', 'manage'), true);
  assert.equal(canAccess({ role: 'member', grants: [g('cam2', 'view')] }, 'cam1', 'view'), false);
  assert.equal(canAccess({ role: 'member', grants: [g('*', 'view')] }, 'anything', 'view'), true);
  assert.equal(canAccess({ role: 'member', grants: [g('*', 'view')] }, 'anything', 'manage'), false);
  assert.equal(canAccess({ role: 'member', grants: [g('*', 'manage')] }, 'anything', 'manage'), true);
  assert.equal(canAccess({ role: 'device', grants: [] }, 'cam1', 'view'), false);
});

test('validateEventBody accepts valid input', () => {
  const v = validateEventBody({ camera: 'front-door', at: 1700000000000, kind: 'person', labels: ['hi', 'there'] });
  assert.deepEqual(v, { camera: 'front-door', at: 1700000000000, kind: 'person', labels: ['hi', 'there'] });
  assert.equal(v.labels[0], 'hi'); // order kept
  const m = validateEventBody({ camera: 'a', at: 0, kind: 'motion', labels: [] });
  assert.deepEqual(m.labels, []); // empty labels allowed, but the key itself is required
});

test('validateEventBody rejects bad input with 400', () => {
  const bad: unknown[] = [
    null,
    [],
    'x',
    {},
    { camera: 'BAD', at: 0, kind: 'person' },
    { camera: 'ok', at: -1, kind: 'person' },
    { camera: 'ok', at: 1.5, kind: 'person' },
    { camera: 'ok', at: 1e20, kind: 'person' },
    { camera: 'ok', at: '5', kind: 'person' },
    { camera: 'ok', at: 0, kind: 'alien' },
    { camera: 'ok', at: 0, kind: 'person', labels: 'nope' },
    { camera: 'ok', at: 0, kind: 'person', labels: ['a', 'a'] },
    { camera: 'ok', at: 0, kind: 'person', labels: [''] },
    { camera: 'ok', at: 0, kind: 'person', labels: ['x'.repeat(41)] },
    { camera: 'ok', at: 0, kind: 'person', labels: Array.from({ length: 17 }, (_, i) => 'l' + i) },
  ];
  for (const b of bad) {
    assert.throws(() => validateEventBody(b), (e: any) => e.status === 400);
  }
});

test('validateRoleBody / grant / note', () => {
  assert.equal(validateRoleBody({ role: 'device' }), 'device');
  assert.throws(() => validateRoleBody({ role: 'root' }), (e: any) => e.status === 400);
  assert.deepEqual(validateGrantBody({ user: 'u1', camera: '*', level: 'manage' }), { user: 'u1', camera: '*', level: 'manage' });
  assert.throws(() => validateGrantBody({ user: 'u1', camera: 'c', level: 'all' }), (e: any) => e.status === 400);
  assert.throws(() => validateGrantBody({ user: 'u1' }), (e: any) => e.status === 400);
  assert.deepEqual(validateDeleteGrantBody({ user: 'u1', camera: 'c' }), { user: 'u1', camera: 'c' });
  assert.equal(validateNoteBody({ note: 'hi' }), 'hi');
  assert.equal(validateNoteBody({ note: '' }), '');
  assert.throws(() => validateNoteBody({ note: 'x'.repeat(2001) }), (e: any) => e.status === 400);
  assert.throws(() => validateNoteBody({}), (e: any) => e.status === 400);
});

test('canonicalHash is stable and order-sensitive for labels', () => {
  const a = canonicalHash({ camera: 'c', at: 1, kind: 'person', labels: ['a', 'b'] });
  assert.equal(a, canonicalHash({ camera: 'c', at: 1, kind: 'person', labels: ['a', 'b'] }));
  assert.notEqual(a, canonicalHash({ camera: 'c', at: 1, kind: 'person', labels: ['b', 'a'] }));
  assert.notEqual(a, canonicalHash({ camera: 'c', at: 2, kind: 'person', labels: ['a', 'b'] }));
});

test('cursor round-trips; garbage decodes to null', () => {
  const c = encodeCursor(1234567, 'evt_abc');
  assert.deepEqual(decodeCursor(c), { at: 1234567, id: 'evt_abc' });
  assert.deepEqual(decodeCursor(encodeCursor(0, 'x')), { at: 0, id: 'x' });
  assert.equal(decodeCursor('not base64 json!!'), null);
  assert.equal(decodeCursor(''), null);
  assert.equal(decodeCursor(Buffer.from('[1,2]').toString('base64url')), null); // id must be a string
  assert.equal(decodeCursor(Buffer.from('{"at":1}').toString('base64url')), null);
  assert.equal(decodeCursor(Buffer.from('[1,"a","b"]').toString('base64url')), null);
});

function hit(h: unknown): any {
  assert.equal((h as any).status, undefined, 'expected a route hit, got ' + JSON.stringify(h));
  assert.ok(typeof (h as any).handler === 'string', 'expected a handler, got ' + JSON.stringify(h));
  return h as any;
}
function miss(h: unknown): any {
  assert.equal((h as any).handler, undefined, 'expected a route miss, got ' + JSON.stringify(h));
  return h as any;
}

test('matchRoute: known paths, 405 on wrong method, 404 on unknown path', () => {
  assert.equal(hit(matchRoute('POST', '/events')).handler, 'postEvents');
  assert.equal(hit(matchRoute('GET', '/events')).handler, 'listEvents');
  assert.equal(hit(matchRoute('GET', '/events/abc')).handler, 'getEvent');
  assert.equal(hit(matchRoute('GET', '/events/abc')).params.id, 'abc');
  assert.equal(hit(matchRoute('PATCH', '/events/abc')).handler, 'patchEvent');
  assert.equal(hit(matchRoute('DELETE', '/events/abc')).handler, 'deleteEvent');
  assert.equal(hit(matchRoute('PUT', '/users/bob')).params.id, 'bob');
  assert.equal(hit(matchRoute('DELETE', '/users/bob')).handler, 'deleteUser');
  assert.equal(hit(matchRoute('PUT', '/grants')).handler, 'putGrant');
  assert.equal(hit(matchRoute('DELETE', '/grants')).handler, 'deleteGrant');
  assert.equal(hit(matchRoute('GET', '/me')).handler, 'me');
  assert.equal(miss(matchRoute('POST', '/me')).status, 405);
  assert.equal(miss(matchRoute('DELETE', '/me')).status, 405);
  assert.equal(miss(matchRoute('POST', '/grants')).status, 405);
  assert.equal(miss(matchRoute('GET', '/users/bob')).status, 405);
  assert.equal(miss(matchRoute('POST', '/events/x')).status, 405);
  assert.equal(miss(matchRoute('GET', '/')).status, 404);
  assert.equal(miss(matchRoute('GET', '/events/abc/def')).status, 404);
  assert.equal(miss(matchRoute('POST', '/nope')).status, 404);
});

test('parseListParams', () => {
  const d = parseListParams(new URLSearchParams(''));
  assert.deepEqual(d, { camera: null, kind: null, from: null, to: null, limit: 50, after: null });
  const c = parseListParams(new URLSearchParams('')); // empty values treated as absent
  assert.equal(c.camera, null);
  assert.equal(c.kind, null);
  assert.equal(c.limit, 50);
  const p = parseListParams(new URLSearchParams('camera=cam-1&kind=motion&from=5&to=9&limit=7'));
  assert.deepEqual(p, { camera: 'cam-1', kind: 'motion', from: 5, to: 9, limit: 7, after: null });
  const withAfter = parseListParams(new URLSearchParams('after=' + encodeURIComponent(encodeCursor(42, 'z'))));
  assert.deepEqual(withAfter.after, { at: 42, id: 'z' });
  for (const bad of ['limit=0', 'limit=501', 'limit=abc', 'limit=-1', 'kind=nope', 'camera=BAD', 'camera=a b', 'after=zzz', 'from=1.5', 'to=x', 'from=1&to=x']) {
    assert.throws(() => parseListParams(new URLSearchParams(bad)), (e: any) => e.status === 400, bad);
  }
});

// ---------- answer journal: an answered mutation must stay kept ----------

const rowOf = (id: string, over: Record<string, unknown> = {}) => ({
  id, camera: 'cam1', at: 1000, kind: 'person', labels: ['a'], note: '', version: 1, ...over,
});

test('journal: plan replays what the database lost and nothing it kept', () => {
  const j = new Journal('postgres://x/keep1', fs.mkdtempSync(join(os.tmpdir(), 'jt-')));
  j.record({ op: 'i', row: rowOf('e1') });
  j.record({ op: 'i', row: rowOf('e2') });
  let p = j.planReplay(new Set(['e1']));
  assert.deepEqual(p.insert.map((r) => r.id), ['e2']);
  assert.deepEqual(p.del, []);
  p = j.planReplay(new Set(['e1', 'e2']));
  assert.deepEqual(p.insert, []); // nothing lost, nothing replayed
  j.close();
});

test('journal: answered delete is a tombstone and re-applies if the row reappears', () => {
  const j = new Journal('postgres://x/keep2', fs.mkdtempSync(join(os.tmpdir(), 'jt-')));
  j.record({ op: 'i', row: rowOf('e1') });
  j.record({ op: 'd', id: 'e1' }); // patch->delete order must not resurrect
  assert.deepEqual(j.planReplay(new Set()).insert, []);
  assert.deepEqual(j.planReplay(new Set(['e1'])), { insert: [], del: ['e1'] }); // reappeared -> delete again
  j.close();
});

test('journal: survives the process; reload replays answered rows, corrupt tail ignored', () => {
  const dir = fs.mkdtempSync(join(os.tmpdir(), 'jt-'));
  const url = 'postgres://x/keep3';
  const j = new Journal(url, dir);
  j.record({ op: 'i', row: rowOf('e1') });
  j.record({ op: 'i', row: rowOf('e2', { note: 'n', version: 4 }) });
  j.record({ op: 'd', id: 'e3' });
  j.close();
  // simulate a truncated write from a crash: no trailing newline, broken JSON
  const f = fs.readdirSync(join(dir, dbKey(url))).find((x) => x.endsWith('.jsonl'))!;
  fs.appendFileSync(join(dir, dbKey(url), f), '{"op":"i","row":{"id":"e9"');
  const j2 = new Journal(url, dir);
  j2.loadDisk(60000);
  const p = j2.planReplay(new Set()); // database came back empty
  assert.deepEqual(p.insert.map((r) => r.id).sort(), ['e1', 'e2']);
  assert.equal(p.insert.find((r) => r.id === 'e2')!.note, 'n');
  assert.deepEqual(p.del, []);
  j2.close();
});

test('journal: stale files from another incarnation are not loaded', () => {
  const dir = fs.mkdtempSync(join(os.tmpdir(), 'jt-'));
  const url = 'postgres://x/keep4';
  const j = new Journal(url, dir);
  j.record({ op: 'i', row: rowOf('old') });
  j.close();
  const oldTime = new Date(Date.now() - 3600_000);
  for (const f of fs.readdirSync(join(dir, dbKey(url)))) {
    fs.utimesSync(join(dir, dbKey(url), f), oldTime, oldTime);
  }
  const j2 = new Journal(url, dir);
  j2.loadDisk(30 * 60 * 1000);
  assert.equal(j2.size(), 0);
  j2.close();
});
