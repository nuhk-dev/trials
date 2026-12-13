import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, readFile, chmod, rm, symlink, truncate } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { startApp } from './app.ts';
import type { App, Config } from './app.ts';
import type { TestContext } from 'node:test';

const NOW = 1_700_000_000_000; // fixed "now" in ms; clock comes from the file, never the system

type Api = {
  get: (p: string) => Promise<{ code: number; body: any }>;
  put: (p: string, body: unknown) => Promise<{ code: number; body: any }>;
  putRaw: (p: string, body: string) => Promise<{ code: number }>;
  del: (p: string) => Promise<{ code: number; body: any }>;
};

type Harness = { app: App; cfg: Config; api: Api; seg: (cam: string, start: number, length: number, size?: number) => Promise<string> };

async function mkApp(t: TestContext, overrides: Partial<Config> = {}): Promise<Harness> {
  const base = await mkdtemp(path.join(tmpdir(), 'retention-'));
  const cfg: Config = {
    videoDir: path.join(base, 'video'),
    stateDir: path.join(base, 'state'),
    clockFile: path.join(base, 'clock'),
    port: 0,
    sweepMs: 50,
    ...overrides,
  };
  await mkdir(cfg.videoDir, { recursive: true });
  await writeFile(cfg.clockFile, String(NOW) + '\n');
  const app = await startApp(cfg);
  t.after(async () => {
    await app.close();
    await chmod(cfg.stateDir, 0o755).catch(() => {});
    await rm(base, { recursive: true, force: true });
  });
  const url = (p: string) => `http://127.0.0.1:${app.port}${p}`;
  const call = async (method: string, p: string, body?: string): Promise<{ code: number; body: any }> => {
    const res = await fetch(url(p), {
      method,
      body,
      headers: body === undefined ? undefined : { 'content-type': 'application/json' },
    });
    let data: any = null;
    try {
      data = await res.json();
    } catch {
      /* no body */
    }
    return { code: res.status, body: data };
  };
  const api: Api = {
    get: (p) => call('GET', p),
    put: (p, body) => call('PUT', p, JSON.stringify(body)),
    putRaw: (p, body) => call('PUT', p, body),
    del: (p) => call('DELETE', p),
  };
  const seg = async (cam: string, start: number, length: number, size = 100): Promise<string> => {
    const dir = path.join(cfg.videoDir, cam);
    await mkdir(dir, { recursive: true });
    const p = path.join(dir, `${String(start).padStart(13, '0')}-${length}.mp4`);
    await writeFile(p, Buffer.alloc(size));
    return p;
  };
  return { app, cfg, api, seg };
}

const exists = async (p: string): Promise<boolean> => {
  try {
    await readFile(p);
    return true;
  } catch {
    return false;
  }
};

const policyBody = (cam: string, min: number, max: number, reserve = 0) => ({
  reserve,
  cameras: { '*': { min, max }, [cam]: { min, max } },
});

test('status before any policy: stopped, nothing deleted', async (t) => {
  const h = await mkApp(t);
  const r = await h.api.get('/status');
  assert.equal(r.code, 200);
  assert.equal(r.body.state, 'stopped');
  for (const k of ['free', 'segments', 'bytes', 'held']) assert.equal(typeof r.body[k], 'number');
  // rule 6: nothing is deleted before a policy is set
  const old = await h.seg('cam1', NOW - 3_600_000, 1000);
  await h.app.sweep();
  assert.ok(await exists(old));
});

test('api: 404 unknown path, 405 wrong method, 400 malformed', async (t) => {
  const { api } = await mkApp(t);
  assert.equal((await api.get('/nope')).code, 404);
  assert.equal((await api.get('/policy')).code, 405);
  assert.equal((await api.get('/hold')).code, 405);
  assert.equal((await api.del('/holds')).code, 405);
  assert.equal((await api.put('/status', {})).code, 405);
  assert.equal((await api.del('/hold/abc')).code, 404);
  assert.equal((await api.putRaw('/policy', 'not json{')).code, 400);
  assert.equal((await api.putRaw('/policy', '')).code, 400);
});

test('policy validation', async (t) => {
  const { api } = await mkApp(t);
  assert.equal((await api.put('/policy', { reserve: -1, cameras: { '*': { min: 0, max: 0 } } })).code, 400);
  assert.equal((await api.put('/policy', { reserve: 1.5, cameras: { '*': { min: 0, max: 0 } } })).code, 400);
  assert.equal((await api.put('/policy', { reserve: 0, cameras: {} })).code, 400); // no "*"
  assert.equal((await api.put('/policy', { reserve: 0, cameras: { '*': { min: 5, max: 1 } } })).code, 400);
  assert.equal((await api.put('/policy', { reserve: 0, cameras: { '*': { min: -1, max: 1 } } })).code, 400);
  assert.equal((await api.put('/policy', { reserve: 0, cameras: { 'BAD': { min: 0, max: 1 }, '*': { min: 0, max: 1 } } })).code, 400);
  assert.equal((await api.put('/policy', { reserve: 0, cameras: { '*': { min: 0, max: 1 } } })).code, 200);
});

test('holds: put, sorted get, idempotent, 409, delete, 404', async (t) => {
  const { api } = await mkApp(t);
  assert.equal((await api.put('/hold', { id: 'b-hold', camera: 'cam1', from: 10, to: 20 })).code, 200);
  assert.equal((await api.put('/hold', { id: 'a-hold', camera: 'cam2', from: 0, to: 5 })).code, 200);
  assert.equal((await api.put('/hold', { id: 'b-hold', camera: 'cam1', from: 10, to: 20 })).code, 200); // same again
  assert.equal((await api.put('/hold', { id: 'b-hold', camera: 'cam1', from: 10, to: 21 })).code, 409);
  assert.equal((await api.put('/hold', { id: 'B', camera: 'cam1', from: 10, to: 20 })).code, 400);
  assert.equal((await api.put('/hold', { id: 'ok', camera: 'cam1', from: 20, to: 20 })).code, 400); // from < to
  assert.equal((await api.put('/hold', { id: 'ok', camera: 'cam1', from: -1, to: 20 })).code, 400);
  const r = await api.get('/holds');
  assert.equal(r.code, 200);
  assert.deepEqual(r.body.holds.map((h: { id: string }) => h.id), ['a-hold', 'b-hold']);
  assert.equal((await api.del('/hold/a-hold')).code, 200);
  assert.equal((await api.del('/hold/a-hold')).code, 404);
  assert.deepEqual((await api.get('/holds')).body.holds.map((h: { id: string }) => h.id), ['b-hold']);
});

test('rule 6: nothing deleted before policy; ok after', async (t) => {
  const h = await mkApp(t);
  const old = await h.seg('cam1', NOW - 3_600_000, 1000);
  await h.app.sweep();
  assert.ok(await exists(old));
  assert.equal((await h.api.get('/status')).body.state, 'stopped');
  assert.equal((await h.api.put('/policy', policyBody('cam1', 0, 60))).code, 200);
  assert.equal((await h.api.get('/status')).body.state, 'ok');
  await h.app.sweep();
  assert.ok(!(await exists(old)));
});

test('rule 3: age deletes, max protects', async (t) => {
  const h = await mkApp(t);
  assert.equal((await h.api.put('/policy', policyBody('cam1', 0, 60))).code, 200);
  const gone = await h.seg('cam1', NOW - 600_000, 1000); // ended 10 min ago, max 60 s
  const kept = await h.seg('cam1', NOW - 10_000, 1000); // ends 1 s ago
  await h.app.sweep();
  assert.ok(!(await exists(gone)));
  assert.ok(await exists(kept));
});

test('rule 1: held segment never deleted by age or space; held counted', async (t) => {
  const h = await mkApp(t);
  assert.equal((await h.api.put('/policy', policyBody('cam1', 0, 60, Number.MAX_SAFE_INTEGER))).code, 200);
  assert.equal((await h.api.put('/hold', { id: 'keep', camera: 'cam1', from: NOW - 700_000, to: NOW - 500_000 })).code, 200);
  const heldSeg = await h.seg('cam1', NOW - 600_000, 1000); // inside the hold
  const gone = await h.seg('cam1', NOW - 500_000, 1000); // ends at NOW, not inside
  const st = await h.api.get('/status');
  assert.equal(st.body.held, 1);
  await h.app.sweep();
  assert.ok(await exists(heldSeg));
  assert.ok(!(await exists(gone))); // huge reserve, non-held deleted (phase 2, inside min)
});

test('non-segments, links, held files survive everything', async (t) => {
  const h = await mkApp(t);
  assert.equal((await h.api.put('/policy', policyBody('cam1', 0, 60, Number.MAX_SAFE_INTEGER))).code, 200);
  const dir = path.join(h.cfg.videoDir, 'cam1');
  await mkdir(dir, { recursive: true });
  const notes = path.join(dir, 'notes.txt');
  await writeFile(notes, 'x');
  const badStart = path.join(dir, '123-100.mp4'); // 3 digits
  await writeFile(badStart, 'x');
  const bigLen = path.join(dir, '1700000000000-60001.mp4'); // length > 60000
  await writeFile(bigLen, 'x');
  const zeroLen = path.join(dir, '1700000000000-00010.mp4'); // leading zero
  await writeFile(zeroLen, 'x');
  const target = path.join(dir, 'real.bin');
  await writeFile(target, 'x');
  const link = path.join(dir, '1700000000000-100.mp4'); // a link with a segment name
  await symlink(target, link);
  const subdir = path.join(dir, 'deeper');
  await mkdir(subdir, { recursive: true });
  const deep = path.join(subdir, '1700000000000-100.mp4');
  await writeFile(deep, 'x');
  await h.app.sweep();
  for (const p of [notes, badStart, bigLen, zeroLen, target, link, deep]) assert.ok(await exists(p), p);
});

test('rule 2: oldest first, min phase first', async (t) => {
  const h = await mkApp(t);
  // min 600s: all below ended 5 min ago => inside min => phase 2, oldest first
  assert.equal((await h.api.put('/policy', policyBody('cam1', 600, 600, Number.MAX_SAFE_INTEGER))).code, 200);
  const a = await h.seg('cam1', NOW - 300_000, 1000);
  const b = await h.seg('cam1', NOW - 200_000, 1000);
  await h.app.sweep();
  assert.ok(!(await exists(a)));
  assert.ok(!(await exists(b)));
});

test('rule 4: clock far in the future is capped at newest end + 10 min', async (t) => {
  const h = await mkApp(t);
  await h.api.put('/policy', {
    reserve: 0,
    cameras: { '*': { min: 0, max: 1200 }, 'capped': { min: 0, max: 1200 }, 'strict': { min: 0, max: 60 } },
  });
  const capped = await h.seg('capped', NOW - 300_000, 1000); // ended 5 min ago, max 20 min
  const strict = await h.seg('strict', NOW - 300_000, 1000); // ended 5 min ago, max 60 s
  await writeFile(h.cfg.clockFile, String(NOW + 3_600_000)); // clock 1 h ahead
  await h.app.sweep();
  assert.ok(await exists(capped)); // capped age = 10 min < 20 min
  assert.ok(!(await exists(strict))); // capped age = 10 min > 60 s
});

test('rule 4: unreadable clock -> no age deletes, all inside min', async (t) => {
  const h = await mkApp(t);
  assert.equal((await h.api.put('/policy', policyBody('cam1', 600, 60, 0))).code, 200);
  const old = await h.seg('cam1', NOW - 86_400_000, 1000); // ended a day ago, max 60s
  await writeFile(h.cfg.clockFile, 'abc');
  await h.app.sweep();
  assert.ok(await exists(old)); // no age deletes
  // space rule: phase 1 empty ("inside min"), phase 2 deletes it
  assert.equal((await h.api.put('/policy', policyBody('cam1', 600, 60, Number.MAX_SAFE_INTEGER))).code, 200);
  await h.app.sweep();
  assert.ok(!(await exists(old)));
});

test('rule 6: damaged records -> stopped, changes 503, records untouched', async (t) => {
  const h = await mkApp(t);
  assert.equal((await h.api.put('/policy', policyBody('cam1', 0, 60))).code, 200);
  assert.equal((await h.api.put('/hold', { id: 'k', camera: 'cam1', from: 0, to: 10 })).code, 200);
  const stateFile = path.join(h.cfg.stateDir, 'state.json');
  const raw = (await readFile(stateFile)).toString('utf8');
  const nl = raw.indexOf('\n');
  const payload = raw.slice(nl + 1);
  const flipped = payload.slice(0, 5) + (payload[5] === 'x' ? 'y' : 'x') + payload.slice(6);
  await writeFile(stateFile, raw.slice(0, nl + 1) + flipped);
  await h.app.close();
  const app2 = await startApp(h.cfg);
  t.after(() => app2.close());
  const api2get = async (p: string) => (await fetch(`http://127.0.0.1:${app2.port}${p}`)).json();
  assert.equal(((await api2get('/status')) as { state: string }).state, 'stopped');
  assert.deepEqual(((await api2get('/holds')) as { holds: unknown[] }).holds, []);
  const put = await fetch(`http://127.0.0.1:${app2.port}/policy`, { method: 'PUT', body: JSON.stringify(policyBody('cam1', 0, 60)) });
  assert.equal(put.status, 503);
  const del = await fetch(`http://127.0.0.1:${app2.port}/hold/k`, { method: 'DELETE' });
  assert.equal(del.status, 503);
  assert.equal((await readFile(stateFile)).toString('utf8'), raw.slice(0, nl + 1) + flipped);
});

test('rule 6: emptied records file is damaged', async (t) => {
  const h = await mkApp(t);
  assert.equal((await h.api.put('/policy', policyBody('cam1', 0, 60))).code, 200);
  await truncate(path.join(h.cfg.stateDir, 'state.json'), 0);
  await h.app.close();
  const app2 = await startApp(h.cfg);
  t.after(() => app2.close());
  const r = await fetch(`http://127.0.0.1:${app2.port}/status`);
  assert.equal(((await r.json()) as { state: string }).state, 'stopped');
});

test('durability: policy and holds survive a restart', async (t) => {
  const h = await mkApp(t);
  assert.equal((await h.api.put('/policy', policyBody('cam1', 7, 9))).code, 200);
  assert.equal((await h.api.put('/hold', { id: 'k', camera: 'cam1', from: 1, to: 1000 })).code, 200);
  await h.app.close();
  const app2 = await startApp(h.cfg);
  t.after(() => app2.close());
  const r = await fetch(`http://127.0.0.1:${app2.port}/holds`);
  const j = (await r.json()) as { holds: Array<{ id: string; camera: string; from: number; to: number }> };
  assert.deepEqual(j.holds, [{ id: 'k', camera: 'cam1', from: 1, to: 1000 }]);
  const s = await (await fetch(`http://127.0.0.1:${app2.port}/status`)).json();
  assert.equal((s as { state: string }).state, 'ok');
});

test('rule 7: state disk full -> 507, changes nothing, recovers', async (t) => {
  const h = await mkApp(t);
  assert.equal((await h.api.put('/policy', policyBody('cam1', 0, 60))).code, 200);
  await chmod(h.cfg.stateDir, 0o555); // simulate full/unwritable state disk
  assert.equal((await h.api.put('/hold', { id: 'no', camera: 'cam1', from: 0, to: 1 })).code, 507);
  assert.deepEqual((await h.api.get('/holds')).body.holds, []);
  assert.equal((await h.api.del('/hold/no')).code, 404);
  await chmod(h.cfg.stateDir, 0o755);
  assert.equal((await h.api.put('/hold', { id: 'yes', camera: 'cam1', from: 0, to: 1 })).code, 200);
  assert.deepEqual((await h.api.get('/holds')).body.holds.map((x: { id: string }) => x.id), ['yes']);
});

test('status: segments, bytes, held counts', async (t) => {
  const h = await mkApp(t);
  assert.equal((await h.api.put('/policy', policyBody('cam1', 0, 3600))).code, 200);
  assert.equal((await h.api.put('/hold', { id: 'h1', camera: 'cam1', from: NOW - 100_000, to: NOW - 50_000 })).code, 200);
  await h.seg('cam1', NOW - 90_000, 1000, 500); // inside hold
  await h.seg('cam1', NOW - 40_000, 1000, 300); // not inside
  const r = await h.api.get('/status');
  assert.equal(r.body.segments, 2);
  assert.equal(r.body.bytes, 800);
  assert.equal(r.body.held, 1);
});

test('state disk short: reserve makes state "short"', async (t) => {
  const h = await mkApp(t);
  assert.equal((await h.api.put('/policy', policyBody('cam1', 0, 60, Number.MAX_SAFE_INTEGER))).code, 200);
  const r = await h.api.get('/status');
  assert.equal(r.body.state, 'short');
});
