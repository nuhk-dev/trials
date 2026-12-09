import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import net from 'node:net';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const APP = fileURLToPath(new URL('./app.ts', import.meta.url));

type Handle = {
  port: number;
  dir: string;
  url: string;
  child: ChildProcess;
  getStderr: () => string;
};

function freePort(): Promise<number> {
  return new Promise<number>((resolve, reject) => {
    const s = net.createServer();
    s.once('error', reject);
    s.listen(0, '127.0.0.1', () => {
      const p = (s.address() as net.AddressInfo).port;
      s.close(() => resolve(p));
    });
  });
}

async function start(dataDir?: string): Promise<Handle> {
  const dir = dataDir ?? (await fsp.mkdtemp(path.join(os.tmpdir(), 'lease-test-')));
  let lastErr = 'server did not report listening within 10s';
  for (let attempt = 0; attempt < 3; attempt++) {
    const port = await freePort();
    const child = spawn(process.execPath, [APP], {
      env: { ...process.env, PORT: String(port), DATA_DIR: dir },
      stdio: 'pipe',
    });
    let stderr = '';
    child.stderr!.on('data', (c: Buffer) => {
      stderr += String(c);
    });
    const ready = await new Promise<boolean>((resolve) => {
      let buf = '';
      let done = false;
      const finish = (v: boolean): void => {
        if (!done) {
          done = true;
          clearTimeout(t);
          resolve(v);
        }
      };
      const t = setTimeout(() => finish(false), 10_000);
      child.stdout!.on('data', (c: Buffer) => {
        buf += String(c);
        if (buf.includes('listening')) finish(true);
      });
      child.once('exit', () => finish(false));
    });
    if (ready) return { port, dir, url: `http://127.0.0.1:${port}`, child, getStderr: () => stderr };
    lastErr = `server exited before listening; stderr: ${stderr}`;
    try {
      child.kill('SIGKILL');
    } catch {
      // already gone
    }
  }
  throw new Error(lastErr);
}

async function stop(h: Handle, sig: 'SIGTERM' | 'SIGKILL' = 'SIGTERM'): Promise<void> {
  if (h.child.exitCode === null && h.child.signalCode === null) {
    h.child.kill(sig);
    await new Promise<void>((resolve) => h.child.once('exit', () => resolve()));
  }
}

async function cleanup(h: Handle): Promise<void> {
  await stop(h);
  await fsp.rm(h.dir, { recursive: true, force: true });
}

async function call(
  h: Handle,
  method: string,
  p: string,
  body?: unknown,
): Promise<{ status: number; json: any }> {
  const res = await fetch(h.url + p, {
    method,
    body: body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body),
    headers: body === undefined ? {} : { 'content-type': 'application/json' },
  });
  const text = await res.text();
  let json: any = null;
  try {
    json = text.length > 0 ? JSON.parse(text) : null;
  } catch {
    json = text;
  }
  return { status: res.status, json };
}

const sleep = (ms: number): Promise<void> => new Promise<void>((r) => setTimeout(r, ms));

test('acquire, lease lookup, conflict', async () => {
  const h = await start();
  try {
    const a = await call(h, 'POST', '/acquire', { camera: 'cam1', holder: 'me', ttl_ms: 60_000 });
    assert.equal(a.status, 200);
    assert.equal(a.json.token, 1);

    const b = await call(h, 'POST', '/acquire', { camera: 'cam1', holder: 'other', ttl_ms: 60_000 });
    assert.equal(b.status, 409);
    assert.equal(b.json.holder, 'me');

    const same = await call(h, 'POST', '/acquire', { camera: 'cam1', holder: 'me', ttl_ms: 60_000 });
    assert.equal(same.status, 409);

    const g = await call(h, 'GET', '/lease?camera=cam1');
    assert.equal(g.status, 200);
    assert.deepEqual(g.json, { holder: 'me', token: 1 });

    const g2 = await call(h, 'GET', '/lease?camera=nobody');
    assert.equal(g2.status, 404);
  } finally {
    await cleanup(h);
  }
});

test('renew, release, tokens only rise, write fence', async () => {
  const h = await start();
  try {
    const a = await call(h, 'POST', '/acquire', { camera: 'c', holder: 'h1', ttl_ms: 60_000 });
    assert.equal(a.status, 200);

    const badTok = await call(h, 'POST', '/renew', { camera: 'c', holder: 'h1', token: 9, ttl_ms: 1000 });
    assert.equal(badTok.status, 409);
    const badHolder = await call(h, 'POST', '/renew', { camera: 'c', holder: 'h2', token: 1, ttl_ms: 1000 });
    assert.equal(badHolder.status, 409);

    const ok = await call(h, 'POST', '/renew', { camera: 'c', holder: 'h1', token: 1, ttl_ms: 60_000 });
    assert.equal(ok.status, 200);

    const w1 = await call(h, 'POST', '/write', { camera: 'c', token: 1, seq: 7 });
    assert.equal(w1.status, 200);

    const relBad = await call(h, 'POST', '/release', { camera: 'c', holder: 'h1', token: 5 });
    assert.equal(relBad.status, 409);
    const rel = await call(h, 'POST', '/release', { camera: 'c', holder: 'h1', token: 1 });
    assert.equal(rel.status, 200);

    const gone = await call(h, 'GET', '/lease?camera=c');
    assert.equal(gone.status, 404);
    const renewAfterRelease = await call(h, 'POST', '/renew', { camera: 'c', holder: 'h1', token: 1, ttl_ms: 1000 });
    assert.equal(renewAfterRelease.status, 409);
    const releaseAgain = await call(h, 'POST', '/release', { camera: 'c', holder: 'h1', token: 1 });
    assert.equal(releaseAgain.status, 409);

    const a2 = await call(h, 'POST', '/acquire', { camera: 'c', holder: 'h2', ttl_ms: 60_000 });
    assert.equal(a2.status, 200);
    assert.equal(a2.json.token, 2);

    const wOld = await call(h, 'POST', '/write', { camera: 'c', token: 1, seq: 1 });
    assert.equal(wOld.status, 409);
    const wNew = await call(h, 'POST', '/write', { camera: 'c', token: 2, seq: 2 });
    assert.equal(wNew.status, 200);

    const wUnknown = await call(h, 'POST', '/write', { camera: 'never-seen', token: 1, seq: 1 });
    assert.equal(wUnknown.status, 409);
  } finally {
    await cleanup(h);
  }
});

test('lease ends at its time by the clock', async () => {
  const h = await start();
  try {
    const a = await call(h, 'POST', '/acquire', { camera: 'c', holder: 'me', ttl_ms: 120 });
    assert.equal(a.status, 200);
    const g = await call(h, 'GET', '/lease?camera=c');
    assert.equal(g.status, 200);
    await sleep(250);
    const g2 = await call(h, 'GET', '/lease?camera=c');
    assert.equal(g2.status, 404);
    const renew = await call(h, 'POST', '/renew', { camera: 'c', holder: 'me', token: 1, ttl_ms: 60_000 });
    assert.equal(renew.status, 409);
    const release = await call(h, 'POST', '/release', { camera: 'c', holder: 'me', token: 1 });
    assert.equal(release.status, 409);
    const reacquire = await call(h, 'POST', '/acquire', { camera: 'c', holder: 'me', ttl_ms: 60_000 });
    assert.equal(reacquire.status, 200);
    assert.equal(reacquire.json.token, 2);
  } finally {
    await cleanup(h);
  }
});

test('validation of fields and bodies', async () => {
  const h = await start();
  try {
    const bad: unknown[] = [
      {},
      { camera: 'c', holder: 'h' },
      { camera: 'c', ttl_ms: 1000 },
      { holder: 'h', ttl_ms: 1000 },
      { camera: '', holder: 'h', ttl_ms: 1000 },
      { camera: 'x'.repeat(201), holder: 'h', ttl_ms: 1000 },
      { camera: 'c', holder: '', ttl_ms: 1000 },
      { camera: 'c', holder: 'x'.repeat(201), ttl_ms: 1000 },
      { camera: 'c', holder: 'h', ttl_ms: 0 },
      { camera: 'c', holder: 'h', ttl_ms: 86_400_001 },
      { camera: 'c', holder: 'h', ttl_ms: 1.5 },
      { camera: 'c', holder: 'h', ttl_ms: -5 },
      { camera: 'c', holder: 'h', ttl_ms: '1000' },
      { camera: 5, holder: 'h', ttl_ms: 1000 },
      { camera: 'c', holder: 7, ttl_ms: 1000 },
      'nope',
      '[]',
      'null',
      '"str"',
      '42',
    ];
    for (const body of bad) {
      const r = await call(h, 'POST', '/acquire', body);
      assert.equal(r.status, 400, `expected 400 for ${JSON.stringify(body)}`);
    }

    const badRenew: unknown[] = [
      { camera: 'c', holder: 'h', ttl_ms: 1000 },
      { camera: 'c', holder: 'h', token: 0, ttl_ms: 1000 },
      { camera: 'c', holder: 'h', token: 1.5, ttl_ms: 1000 },
      { camera: 'c', holder: 'h', token: '3', ttl_ms: 1000 },
      { camera: 'c', holder: 'h', token: -1, ttl_ms: 1000 },
      { camera: 'c', holder: 'h', token: 1 },
    ];
    for (const body of badRenew) {
      const r = await call(h, 'POST', '/renew', body);
      assert.equal(r.status, 400, `expected 400 for ${JSON.stringify(body)}`);
    }

    const badWrite: unknown[] = [{ camera: 'c' }, { token: 1 }, { camera: 'c', token: 0 }, { camera: 'c', token: 2.5 }];
    for (const body of badWrite) {
      const r = await call(h, 'POST', '/write', body);
      assert.equal(r.status, 400, `expected 400 for ${JSON.stringify(body)}`);
    }

    const emptyCam = await call(h, 'GET', '/lease?camera=');
    assert.equal(emptyCam.status, 400);
    const noCam = await call(h, 'GET', '/lease');
    assert.equal(noCam.status, 400);
    const longCam = await call(h, 'GET', `/lease?camera=${'x'.repeat(201)}`);
    assert.equal(longCam.status, 400);

    // valid boundaries
    const ok1 = await call(h, 'POST', '/acquire', { camera: 'b1', holder: 'h', ttl_ms: 1 });
    assert.equal(ok1.status, 200);
    const ok2 = await call(h, 'POST', '/acquire', { camera: 'b2', holder: 'h', ttl_ms: 86_400_000 });
    assert.equal(ok2.status, 200);
    const ok3 = await call(h, 'POST', '/acquire', { camera: 'x'.repeat(200), holder: 'h', ttl_ms: 5 });
    assert.equal(ok3.status, 200);
  } finally {
    await cleanup(h);
  }
});

test('unknown paths 404, wrong methods 405', async () => {
  const h = await start();
  try {
    assert.equal((await call(h, 'GET', '/nope')).status, 404);
    assert.equal((await call(h, 'POST', '/nope', { a: 1 })).status, 404);
    assert.equal((await call(h, 'GET', '/')).status, 404);
    assert.equal((await call(h, 'GET', '/acquire')).status, 405);
    assert.equal((await call(h, 'GET', '/renew')).status, 405);
    assert.equal((await call(h, 'GET', '/release')).status, 405);
    assert.equal((await call(h, 'GET', '/write')).status, 405);
    assert.equal((await call(h, 'POST', '/lease?camera=c', {})).status, 405);
    assert.equal((await call(h, 'PUT', '/acquire', { camera: 'c', holder: 'h', ttl_ms: 1 })).status, 405);
  } finally {
    await cleanup(h);
  }
});

test('body over 64 KiB gets 413', async () => {
  const h = await start();
  try {
    const big = JSON.stringify({ camera: 'c', holder: 'h', ttl_ms: 60_000, pad: 'a'.repeat(70_000) });
    const r = await call(h, 'POST', '/acquire', big);
    assert.equal(r.status, 413);

    // exactly 64 KiB is allowed (not > 64 KiB)
    const base = JSON.stringify({ camera: 'c64', holder: 'h', ttl_ms: 60_000, pad: '' });
    const pad = 65_536 - base.length;
    const exact = JSON.stringify({ camera: 'c64', holder: 'h', ttl_ms: 60_000, pad: 'a'.repeat(pad) });
    assert.equal(Buffer.byteLength(exact), 65_536);
    const ok = await call(h, 'POST', '/acquire', exact);
    assert.equal(ok.status, 200);
  } finally {
    await cleanup(h);
  }
});

test('restart: nothing acknowledged is lost, expiry is not lengthened or shortened, tokens only rise', async () => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'lease-test-'));
  let h = await start(dir);
  try {
    const a1 = await call(h, 'POST', '/acquire', { camera: 'held', holder: 'alice', ttl_ms: 60_000 });
    assert.equal(a1.status, 200);
    const a2 = await call(h, 'POST', '/acquire', { camera: 'freed', holder: 'bob', ttl_ms: 60_000 });
    assert.equal(a2.status, 200);
    const rel = await call(h, 'POST', '/release', { camera: 'freed', holder: 'bob', token: 1 });
    assert.equal(rel.status, 200);
    const a3 = await call(h, 'POST', '/acquire', { camera: 'dying', holder: 'carol', ttl_ms: 1500 });
    assert.equal(a3.status, 200);

    await sleep(300);
    await stop(h, 'SIGKILL');

    h = await start(dir);
    const g = await call(h, 'GET', '/lease?camera=held');
    assert.equal(g.status, 200);
    assert.deepEqual(g.json, { holder: 'alice', token: 1 });
    const w = await call(h, 'POST', '/write', { camera: 'held', token: 1, seq: 1 });
    assert.equal(w.status, 200);

    const again = await call(h, 'POST', '/acquire', { camera: 'freed', holder: 'bob', ttl_ms: 60_000 });
    assert.equal(again.status, 200);
    assert.equal(again.json.token, 2); // tokens only rise, across restarts

    const stillAlive = await call(h, 'GET', '/lease?camera=dying');
    assert.equal(stillAlive.status, 200); // restart did not shorten it
    await sleep(1400); // 300 + 1400 > 1500: wall clock alone ends the lease
    const nowDead = await call(h, 'GET', '/lease?camera=dying');
    assert.equal(nowDead.status, 404); // restart did not lengthen it
  } finally {
    await stop(h, 'SIGKILL');
    await fsp.rm(dir, { recursive: true, force: true });
  }
});

test('exactly one winner among simultaneous acquires', async () => {
  const h = await start();
  try {
    const N = 25;
    const rs = await Promise.all(
      Array.from({ length: N }, (_, i) => call(h, 'POST', '/acquire', { camera: 'hot', holder: `w${i}`, ttl_ms: 60_000 })),
    );
    const wins = rs.filter((r) => r.status === 200);
    assert.equal(wins.length, 1);
    const losers = rs.filter((r) => r.status === 409);
    assert.equal(losers.length, N - 1);
    const g = await call(h, 'GET', '/lease?camera=hot');
    assert.equal(g.status, 200);
    assert.equal(g.json.token, 1);
    for (const l of losers) assert.equal(l.json.holder, g.json.holder);
  } finally {
    await cleanup(h);
  }
});

test('slow and silent clients do not block other clients', async () => {
  const h = await start();
  const socks: net.Socket[] = [];
  try {
    const s1 = net.connect(h.port, '127.0.0.1'); // silent
    socks.push(s1);
    const s2 = net.connect(h.port, '127.0.0.1'); // half a body, then silent
    socks.push(s2);
    await new Promise<void>((resolve) => s2.once('connect', () => resolve()));
    s2.write('POST /acquire HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 1000000\r\n\r\n{"part');

    const a = await call(h, 'POST', '/acquire', { camera: 'c', holder: 'me', ttl_ms: 60_000 });
    assert.equal(a.status, 200);
    const b = await call(h, 'POST', '/acquire', { camera: 'c2', holder: 'me', ttl_ms: 60_000 });
    assert.equal(b.status, 200);
    const g = await call(h, 'GET', '/lease?camera=c');
    assert.equal(g.status, 200);
  } finally {
    for (const s of socks) s.destroy();
    await cleanup(h);
  }
});
