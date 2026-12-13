import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import net from 'node:net';

const APP = path.join(import.meta.dirname, '..', 'app.ts');
let nextPort = 21500;

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

interface Server {
  base: string;
  child: ChildProcess;
  dir: string;
}

async function start(dir: string): Promise<Server> {
  const port = nextPort++;
  const child = spawn(process.execPath, [APP], {
    env: { ...process.env, PORT: String(port), DATA_DIR: dir },
    stdio: 'ignore',
  });
  const base = `http://127.0.0.1:${port}`;
  const deadline = Date.now() + 9000;
  for (;;) {
    try {
      await fetch(base + '/lease?camera=__ping__');
      break;
    } catch {
      if (Date.now() > deadline) {
        child.kill('SIGKILL');
        throw new Error('server did not start in time');
      }
      await sleep(50);
    }
  }
  return { base, child, dir };
}

async function stop(s: Server): Promise<void> {
  s.child.kill('SIGKILL'); // the brief's kill -9
  await new Promise<void>((resolve) => s.child.once('exit', () => resolve()));
}

async function req(method: string, url: string, body?: unknown) {
  const res = await fetch(url, {
    method,
    headers: { 'content-type': 'application/json' },
    body:
      body === undefined
        ? undefined
        : typeof body === 'string'
          ? body
          : JSON.stringify(body),
  });
  const text = await res.text();
  let json: any = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    /* non-JSON body */
  }
  return { status: res.status, json };
}

const post = (s: Server, p: string, body?: unknown) => req('POST', s.base + p, body);
const get = (s: Server, p: string) => req('GET', s.base + p);

function tmp(): string {
  return mkdtempSync(path.join(tmpdir(), 'lease-test-'));
}

test('acquire, conflict, get, renew, release, write, token rises', async () => {
  const dir = tmp();
  const s = await start(dir);
  try {
    const a = await post(s, '/acquire', { camera: 'cam', holder: 'alice', ttl_ms: 600000 });
    assert.equal(a.status, 200);
    assert.equal(a.json.token, 1);

    const c = await post(s, '/acquire', { camera: 'cam', holder: 'bob', ttl_ms: 600000 });
    assert.equal(c.status, 409);
    assert.equal(c.json.holder, 'alice');

    const same = await post(s, '/acquire', { camera: 'cam', holder: 'alice', ttl_ms: 600000 });
    assert.equal(same.status, 409, 'same holder re-acquiring is also 409');

    const g = await get(s, '/lease?camera=cam');
    assert.equal(g.status, 200);
    assert.deepEqual(g.json, { holder: 'alice', token: 1 });

    const r = await post(s, '/renew', { camera: 'cam', holder: 'alice', token: 1, ttl_ms: 600000 });
    assert.equal(r.status, 200);

    const rOld = await post(s, '/renew', { camera: 'cam', holder: 'alice', token: 999, ttl_ms: 600000 });
    assert.equal(rOld.status, 409);
    const rWho = await post(s, '/renew', { camera: 'cam', holder: 'bob', token: 1, ttl_ms: 600000 });
    assert.equal(rWho.status, 409);

    const w = await post(s, '/write', { camera: 'cam', token: 1, seq: 7 });
    assert.equal(w.status, 200);

    const rel = await post(s, '/release', { camera: 'cam', holder: 'alice', token: 1 });
    assert.equal(rel.status, 200);
    const rel2 = await post(s, '/release', { camera: 'cam', holder: 'alice', token: 1 });
    assert.equal(rel2.status, 409);

    const g404 = await get(s, '/lease?camera=cam');
    assert.equal(g404.status, 404);

    // tokens only ever rise for the life of the folder
    const a2 = await post(s, '/acquire', { camera: 'cam', holder: 'bob', ttl_ms: 600000 });
    assert.equal(a2.status, 200);
    assert.equal(a2.json.token, 2);

    // old token is no longer the newest ever issued
    const wOld = await post(s, '/write', { camera: 'cam', token: 1, seq: 8 });
    assert.equal(wOld.status, 409);
    const wNew = await post(s, '/write', { camera: 'cam', token: 2, seq: 9 });
    assert.equal(wNew.status, 200);
  } finally {
    await stop(s);
    rmSync(dir, { recursive: true, force: true });
  }
});

test('exactly one winner among simultaneous acquires', async () => {
  const dir = tmp();
  const s = await start(dir);
  try {
    const results = await Promise.all(
      Array.from({ length: 24 }, (_, i) =>
        post(s, '/acquire', { camera: 'race', holder: 'h' + i, ttl_ms: 600000 }),
      ),
    );
    const wins = results.filter((r) => r.status === 200);
    const loses = results.filter((r) => r.status === 409);
    assert.equal(wins.length, 1);
    assert.equal(loses.length, 23);
    const g = await get(s, '/lease?camera=race');
    assert.equal(g.status, 200);
    // every loser names the winner as the holder
    for (const l of loses) assert.equal(l.json.holder, g.json.holder);
  } finally {
    await stop(s);
    rmSync(dir, { recursive: true, force: true });
  }
});

test('lease ends by the clock', async () => {
  const dir = tmp();
  const s = await start(dir);
  try {
    const a = await post(s, '/acquire', { camera: 'cam', holder: 'alice', ttl_ms: 60 });
    assert.equal(a.status, 200);
    await sleep(100);
    const g = await get(s, '/lease?camera=cam');
    assert.equal(g.status, 404, 'expired lease is not held');
    const r = await post(s, '/renew', { camera: 'cam', holder: 'alice', token: 1, ttl_ms: 600000 });
    assert.equal(r.status, 409, 'cannot renew an expired lease');
    const b = await post(s, '/acquire', { camera: 'cam', holder: 'bob', ttl_ms: 600000 });
    assert.equal(b.status, 200, 'free after expiry');
    assert.equal(b.json.token, 2, 'tokens keep rising');
  } finally {
    await stop(s);
    rmSync(dir, { recursive: true, force: true });
  }
});

test('survives kill -9: 200s are kept, expiry is by wall clock', async () => {
  const dir = tmp();
  let s = await start(dir);
  try {
    const a = await post(s, '/acquire', { camera: 'cam', holder: 'alice', ttl_ms: 600000 });
    assert.equal(a.status, 200);
    await stop(s); // kill -9

    s = await start(dir); // same folder, new port
    const g = await get(s, '/lease?camera=cam');
    assert.equal(g.status, 200);
    assert.deepEqual(g.json, { holder: 'alice', token: 1 }, 'nothing answered 200 is lost');
    const c = await post(s, '/acquire', { camera: 'cam', holder: 'bob', ttl_ms: 600000 });
    assert.equal(c.status, 409);
  } finally {
    await stop(s);
    rmSync(dir, { recursive: true, force: true });
  }
});

test('restart never lengthens a lease (ends at its absolute time)', async () => {
  const dir = tmp();
  let s = await start(dir);
  try {
    const t0 = Date.now();
    const a = await post(s, '/acquire', { camera: 'cam', holder: 'alice', ttl_ms: 1500 });
    assert.equal(a.status, 200);
    await stop(s);
    await sleep(300); // "down" time eats the lease like any clock would
    s = await start(dir);

    const g1 = await get(s, '/lease?camera=cam');
    assert.equal(g1.status, 200, 'not shortened: still live right after restart');
    await sleep(Math.max(0, t0 + 1550 - Date.now()));
    const g2 = await get(s, '/lease?camera=cam');
    assert.equal(g2.status, 404, 'not lengthened: ends at its absolute time');
  } finally {
    await stop(s);
    rmSync(dir, { recursive: true, force: true });
  }
});

test('tokens rise across restarts', async () => {
  const dir = tmp();
  let s = await start(dir);
  try {
    const a1 = await post(s, '/acquire', { camera: 'cam', holder: 'alice', ttl_ms: 600000 });
    assert.equal(a1.status, 200);
    await post(s, '/release', { camera: 'cam', holder: 'alice', token: 1 });
    await stop(s);
    s = await start(dir);
    const a2 = await post(s, '/acquire', { camera: 'cam', holder: 'bob', ttl_ms: 600000 });
    assert.equal(a2.status, 200);
    assert.equal(a2.json.token, 2);
    // /write after restart: token 2 is newest ever, token 1 is not
    assert.equal((await post(s, '/write', { camera: 'cam', token: 2, seq: 1 })).status, 200);
    assert.equal((await post(s, '/write', { camera: 'cam', token: 1, seq: 2 })).status, 409);
  } finally {
    await stop(s);
    rmSync(dir, { recursive: true, force: true });
  }
});

test('validation: 400s', async () => {
  const dir = tmp();
  const s = await start(dir);
  try {
    const bad: unknown[] = [
      { camera: '', holder: 'a', ttl_ms: 60 },
      { camera: 'x'.repeat(201), holder: 'a', ttl_ms: 60 },
      { camera: 'cam', holder: '', ttl_ms: 60 },
      { camera: 'cam', holder: 'y'.repeat(201), ttl_ms: 60 },
      { camera: 'cam', holder: 5, ttl_ms: 60 },
      { camera: 'cam', holder: 'a', ttl_ms: 0 },
      { camera: 'cam', holder: 'a', ttl_ms: 86400001 },
      { camera: 'cam', holder: 'a', ttl_ms: 1.5 },
      { camera: 'cam', holder: 'a', ttl_ms: '60' },
      { camera: 'cam', holder: 'a' },
      { camera: 'cam', ttl_ms: 60 },
      { holder: 'a', ttl_ms: 60 },
      'not json',
      '"just a string"',
      '[1,2]',
      'null',
    ];
    for (const b of bad) {
      const r = await post(s, '/acquire', b);
      assert.equal(r.status, 400, `expected 400 for ${JSON.stringify(b)}`);
    }
    const badRenew = [
      { camera: 'cam', holder: 'a', token: 0, ttl_ms: 60 },
      { camera: 'cam', holder: 'a', token: 1.5, ttl_ms: 60 },
      { camera: 'cam', holder: 'a', token: 1, ttl_ms: 0 },
    ];
    for (const b of badRenew) {
      assert.equal((await post(s, '/renew', b)).status, 400);
    }
    assert.equal((await post(s, '/release', { camera: 'cam', holder: 'a', token: 0 })).status, 400);
    assert.equal((await post(s, '/write', { camera: 'cam', token: 0 })).status, 400);
    assert.equal((await post(s, '/write', { token: 1 })).status, 400);
    assert.equal((await get(s, '/lease')).status, 400, 'missing camera param');
    assert.equal((await get(s, '/lease?camera=')).status, 400, 'empty camera param');
  } finally {
    await stop(s);
    rmSync(dir, { recursive: true, force: true });
  }
});

test('routing: 404 and 405', async () => {
  const dir = tmp();
  const s = await start(dir);
  try {
    assert.equal((await get(s, '/nope')).status, 404);
    assert.equal((await post(s, '/nope', {})).status, 404);
    assert.equal((await get(s, '/')).status, 404);
    assert.equal((await get(s, '/acquire')).status, 405);
    assert.equal((await get(s, '/lease?camera=cam')).status, 404); // GET is the right method: 404 = free
    assert.equal((await post(s, '/lease', {})).status, 405);
    assert.equal((await get(s, '/write')).status, 405);
    assert.equal((await post(s, '/lease?camera=cam', {})).status, 405);
  } finally {
    await stop(s);
    rmSync(dir, { recursive: true, force: true });
  }
});

test('body over 64 KiB is 413, exactly 64 KiB is not', async () => {
  const dir = tmp();
  const s = await start(dir);
  try {
    const small = JSON.stringify({ camera: 'cam', token: 1 }) + ' '.repeat(65536 - JSON.stringify({ camera: 'cam', token: 1 }).length);
    assert.equal(small.length, 65536);
    const ok = await post(s, '/write', small);
    assert.notEqual(ok.status, 413, 'exactly 64 KiB is allowed');
    assert.equal(ok.status, 409, 'unknown camera token is 409');

    const big = small + 'x';
    const over = await post(s, '/write', big);
    assert.equal(over.status, 413);
  } finally {
    await stop(s);
    rmSync(dir, { recursive: true, force: true });
  }
});

test('answers other clients while one is slow or silent', async () => {
  const dir = tmp();
  const s = await start(dir);
  try {
    const sock = net.connect(Number(new URL(s.base).port), '127.0.0.1');
    await new Promise<void>((resolve, reject) => {
      sock.once('connect', resolve);
      sock.once('error', reject);
    });
    sock.write('POST /acquire HTTP/1.1\r\nhost: x\r\ncontent-type: application/json\r\ncontent-length: 100\r\n\r\n{"cam');
    // say nothing more; the server must stay responsive
    const a = await post(s, '/acquire', { camera: 'cam', holder: 'alice', ttl_ms: 600000 });
    assert.equal(a.status, 200);
    sock.destroy();
  } finally {
    await stop(s);
    rmSync(dir, { recursive: true, force: true });
  }
});

test('sustained acquires are quick (10+/s floor)', async () => {
  const dir = tmp();
  const s = await start(dir);
  try {
    const t0 = Date.now();
    for (let i = 0; i < 30; i++) {
      const r = await post(s, '/acquire', { camera: 'cam' + i, holder: 'h', ttl_ms: 600000 });
      assert.equal(r.status, 200);
    }
    const dt = Date.now() - t0;
    assert.ok(dt < 3000, `30 acquires took ${dt}ms`);
  } finally {
    await stop(s);
    rmSync(dir, { recursive: true, force: true });
  }
});
