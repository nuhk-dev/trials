// Tests for the lease service. Uses Node's built-in test runner + assertion
// library, so there are no external dependencies. Each test starts a real
// server on a random port backed by a throwaway $DATA_DIR, then drives it over
// HTTP.

import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createServer } from './app.ts';

type ServerCtx = { port: number; dataDir: string; server: http.Server };

function request(
  port: number,
  method: string,
  p: string,
  data: string | null
): Promise<{ status: number; body: unknown; raw: string }> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { host: '127.0.0.1', port, method, path: p },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => {
          const raw = Buffer.concat(chunks).toString('utf8');
          let body: unknown = null;
          if (raw) {
            try {
              body = JSON.parse(raw);
            } catch {
              body = raw;
            }
          }
          resolve({ status: res.statusCode, body, raw });
        });
      }
    );
    req.on('error', reject);
    if (data !== null) {
      req.setHeader('Content-Type', 'application/json');
      req.write(data);
    }
    req.end();
  });
}

function post(
  port: number,
  p: string,
  body: unknown
): Promise<{ status: number; body: any; raw: string }> {
  return request(port, 'POST', p, JSON.stringify(body));
}
function get(
  port: number,
  p: string
): Promise<{ status: number; body: any; raw: string }> {
  return request(port, 'GET', p, null);
}

async function startServer(): Promise<ServerCtx> {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'lease-'));
  process.env.DATA_DIR = dataDir;
  const server = createServer();
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  return { port: server.address().port, dataDir, server };
}

async function withServer(fn: (s: ServerCtx) => Promise<void>): Promise<void> {
  const s = await startServer();
  try {
    await fn(s);
  } finally {
    await new Promise<void>((resolve) => s.server.close(() => resolve()));
  }
}

test('acquire when free returns a token >= 1', async () => {
  await withServer(async ({ port }) => {
    const r = await post(port, '/acquire', { camera: 'cam', holder: 'h', ttl_ms: 5000 });
    assert.equal(r.status, 200);
    assert.ok(Number.isInteger(r.body.token) && r.body.token >= 1);
  });
});

test('acquire when held returns 409 with the current holder, even for the same holder', async () => {
  await withServer(async ({ port }) => {
    await post(port, '/acquire', { camera: 'cam', holder: 'alice', ttl_ms: 5000 });
    const bob = await post(port, '/acquire', { camera: 'cam', holder: 'bob', ttl_ms: 5000 });
    assert.equal(bob.status, 409);
    assert.equal(bob.body.holder, 'alice');
    const again = await post(port, '/acquire', { camera: 'cam', holder: 'alice', ttl_ms: 5000 });
    assert.equal(again.status, 409);
    assert.equal(again.body.holder, 'alice');
  });
});

test('a camera tokens only ever rise, across release and re-acquire', async () => {
  await withServer(async ({ port }) => {
    const a = await post(port, '/acquire', { camera: 'cam', holder: 'h', ttl_ms: 5000 });
    await post(port, '/release', { camera: 'cam', holder: 'h', token: a.body.token });
    const b = await post(port, '/acquire', { camera: 'cam', holder: 'h2', ttl_ms: 5000 });
    assert.ok(b.body.token > a.body.token);
  });
});

test('of many simultaneous acquires exactly one wins', async () => {
  await withServer(async ({ port }) => {
    const N = 25;
    const results = await Promise.all(
      Array.from({ length: N }, () =>
        post(port, '/acquire', { camera: 'contention', holder: 'x', ttl_ms: 5000 })
      )
    );
    const won = results.filter((r) => r.status === 200);
    const lost = results.filter((r) => r.status === 409);
    assert.equal(won.length, 1);
    assert.equal(lost.length, N - 1);
    for (const l of lost) assert.equal(l.body.holder, 'x');
  });
});

test('renew is 200 only for the current unexpired lease', async () => {
  await withServer(async ({ port }) => {
    const a = await post(port, '/acquire', { camera: 'cam', holder: 'h', ttl_ms: 5000 });
    const ok = await post(port, '/renew', {
      camera: 'cam',
      holder: 'h',
      token: a.body.token,
      ttl_ms: 9000,
    });
    assert.equal(ok.status, 200);
    const wrongHolder = await post(port, '/renew', {
      camera: 'cam',
      holder: 'other',
      token: a.body.token,
      ttl_ms: 9000,
    });
    assert.equal(wrongHolder.status, 409);
    const wrongToken = await post(port, '/renew', {
      camera: 'cam',
      holder: 'h',
      token: a.body.token + 1,
      ttl_ms: 9000,
    });
    assert.equal(wrongToken.status, 409);
  });
});

test('release frees the camera, and is 409 otherwise', async () => {
  await withServer(async ({ port }) => {
    const a = await post(port, '/acquire', { camera: 'cam', holder: 'h', ttl_ms: 5000 });
    const rel = await post(port, '/release', { camera: 'cam', holder: 'h', token: a.body.token });
    assert.equal(rel.status, 200);
    const after = await get(port, '/lease?camera=cam');
    assert.equal(after.status, 404);
    const rel2 = await post(port, '/release', { camera: 'cam', holder: 'h', token: a.body.token });
    assert.equal(rel2.status, 409);
  });
});

test('GET /lease returns the holder+token when held, 404 otherwise', async () => {
  await withServer(async ({ port }) => {
    const a = await post(port, '/acquire', { camera: 'cam', holder: 'h', ttl_ms: 5000 });
    const l = await get(port, '/lease?camera=cam');
    assert.equal(l.status, 200);
    assert.equal(l.body.holder, 'h');
    assert.equal(l.body.token, a.body.token);
    const missing = await get(port, '/lease?camera=nope');
    assert.equal(missing.status, 404);
  });
});

test('write is 200 only for the newest token ever issued', async () => {
  await withServer(async ({ port }) => {
    const a = await post(port, '/acquire', { camera: 'cam', holder: 'h', ttl_ms: 5000 });
    const c = await post(port, '/renew', {
      camera: 'cam',
      holder: 'h',
      token: a.body.token,
      ttl_ms: 5000,
    });
    assert.equal(c.status, 200); // renew keeps the same token
    await post(port, '/release', { camera: 'cam', holder: 'h', token: a.body.token });
    const b = await post(port, '/acquire', { camera: 'cam', holder: 'h2', ttl_ms: 5000 }); // higher token
    const newest = await post(port, '/write', { camera: 'cam', token: b.body.token });
    assert.equal(newest.status, 200);
    const older = await post(port, '/write', { camera: 'cam', token: a.body.token });
    assert.equal(older.status, 409);
    const unknownCam = await post(port, '/write', { camera: 'ghost', token: 1 });
    assert.equal(unknownCam.status, 409);
  });
});

test('lease expiry follows the clock', async () => {
  await withServer(async ({ port }) => {
    await post(port, '/acquire', { camera: 'cam', holder: 'h', ttl_ms: 40 });
    const soon = await get(port, '/lease?camera=cam');
    assert.equal(soon.status, 200);
    await new Promise((r) => setTimeout(r, 90));
    const gone = await get(port, '/lease?camera=cam');
    assert.equal(gone.status, 404);
    const fresh = await post(port, '/acquire', { camera: 'cam', holder: 'h2', ttl_ms: 5000 });
    assert.equal(fresh.status, 200);
  });
});

test('state survives a restart on the same folder', async () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'lease-'));
  process.env.DATA_DIR = dataDir;
  const s1 = createServer();
  await new Promise<void>((resolve) => s1.listen(0, '127.0.0.1', () => resolve()));
  const p1 = s1.address().port;
  const a = await post(p1, '/acquire', { camera: 'cam', holder: 'h', ttl_ms: 60000 });
  const token = a.body.token;
  await new Promise<void>((resolve) => s1.close(() => resolve()));

  const s2 = createServer();
  await new Promise<void>((resolve) => s2.listen(0, '127.0.0.1', () => resolve()));
  const p2 = s2.address().port;
  try {
    const held = await get(p2, '/lease?camera=cam');
    assert.equal(held.status, 200);
    assert.equal(held.body.token, token);
    assert.equal(held.body.holder, 'h');
    const taken = await post(p2, '/acquire', { camera: 'cam', holder: 'h2', ttl_ms: 60000 });
    assert.equal(taken.status, 409);
    const w = await post(p2, '/write', { camera: 'cam', token });
    assert.equal(w.status, 200);
  } finally {
    await new Promise<void>((resolve) => s2.close(() => resolve()));
  }
});

test('bad input is 400; unknown path 404; wrong method 405; oversized body 413', async () => {
  await withServer(async ({ port }) => {
    // 400s: missing / wrong-type / out-of-range fields
    assert.equal((await post(port, '/acquire', { holder: 'h', ttl_ms: 10 })).status, 400); // no camera
    assert.equal((await post(port, '/acquire', { camera: '', holder: 'h', ttl_ms: 10 })).status, 400); // empty camera
    assert.equal((await post(port, '/acquire', { camera: 'c', holder: 'h', ttl_ms: 0 })).status, 400); // ttl too low
    assert.equal((await post(port, '/acquire', { camera: 'c', holder: 'h', ttl_ms: 86400001 })).status, 400); // ttl too high
    assert.equal((await post(port, '/acquire', { camera: 'c', holder: 'h', ttl_ms: 1.5 })).status, 400); // not whole
    assert.equal((await post(port, '/acquire', { camera: 'c', holder: 'h', ttl_ms: '10' })).status, 400); // wrong type
    assert.equal((await post(port, '/renew', { camera: 'c', holder: 'h', token: 0, ttl_ms: 10 })).status, 400); // token < 1
    assert.equal((await post(port, '/renew', { camera: 'c', holder: 'h', token: 1 })).status, 400); // missing ttl
    assert.equal((await post(port, '/release', { camera: 'c', holder: 'h' })).status, 400); // missing token
    assert.equal((await post(port, '/release', { camera: 'c', holder: 'h', token: '3' })).status, 400); // token wrong type
    assert.equal((await request(port, 'POST', '/acquire', '{nope')).status, 400); // invalid json
    assert.equal((await request(port, 'POST', '/acquire', '[1,2,3]')).status, 400); // array body

    // extra fields are ignored -> success
    assert.equal((await post(port, '/acquire', { camera: 'c', holder: 'h', ttl_ms: 10, extra: 'x' })).status, 200);

    // valid acquire/release round-trip
    const a = await post(port, '/acquire', { camera: 'cam', holder: 'h', ttl_ms: 5000 });
    assert.equal(a.status, 200);
    // release with valid input but a camera that is not held -> 409
    assert.equal((await post(port, '/release', { camera: 'free', holder: 'h', token: 1 })).status, 409);

    // 404 / 405
    assert.equal((await get(port, '/nope')).status, 404);
    assert.equal((await get(port, '/acquire')).status, 405); // known path, wrong method
    assert.equal((await post(port, '/lease', {})).status, 405);

    // 413
    const big = JSON.stringify({ camera: 'c', holder: 'h', ttl_ms: 10, pad: 'x'.repeat(70_000) });
    assert.equal((await request(port, 'POST', '/acquire', big)).status, 413);

    // camera longer than 200 chars is 400; exactly 200 is fine
    assert.equal((await post(port, '/acquire', { camera: 'x'.repeat(201), holder: 'h', ttl_ms: 10 })).status, 400);
    assert.equal((await post(port, '/acquire', { camera: 'x'.repeat(200), holder: 'h', ttl_ms: 10 })).status, 200);
  });
});

test('GET /lease with an empty or missing camera is 400', async () => {
  await withServer(async ({ port }) => {
    assert.equal((await get(port, '/lease')).status, 400);
    assert.equal((await get(port, '/lease?camera=')).status, 400);
  });
});
