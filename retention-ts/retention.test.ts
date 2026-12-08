import test, { after } from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { Server } from 'node:http';
import { createServer, runTick } from './app.ts';

const servers: Server[] = [];

function tmpDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'ret-'));
}

async function withEnv(fn: () => Promise<void>): Promise<void> {
  const video = tmpDir();
  const state = tmpDir();
  const clock = path.join(tmpDir(), 'clock');
  fs.writeFileSync(clock, String(Date.now()));
  const snap: Record<string, string | undefined> = {};
  for (const k of ['VIDEO_DIR', 'STATE_DIR', 'CLOCK_FILE']) {
    snap[k] = process.env[k];
    process.env[k] = k === 'CLOCK_FILE' ? clock : k === 'VIDEO_DIR' ? video : state;
  }
  try {
    await fn();
  } finally {
    for (const k of ['VIDEO_DIR', 'STATE_DIR', 'CLOCK_FILE']) {
      if (snap[k] === undefined) delete process.env[k];
      else process.env[k] = snap[k];
    }
    for (const d of [video, state]) fs.rmSync(d, { recursive: true, force: true });
  }
}

function seg(video: string, cam: string, start: number, length: number, content = 'x'): void {
  fs.mkdirSync(path.join(video, cam), { recursive: true });
  fs.writeFileSync(path.join(video, cam, `${start}-${length}.mp4`), content);
}

async function startServer(): Promise<number> {
  const server = createServer();
  await new Promise<void>((res) => server.listen(0, '127.0.0.1', res));
  servers.push(server);
  const port = (server.address() as { port: number }).port;
  return port;
}

async function req(port: number, method: string, p: string, body?: unknown): Promise<{ status: number; json: any }> {
  const res = await fetch(`http://127.0.0.1:${port}${p}`, {
    method,
    headers: body === undefined ? undefined : { 'content-type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  let json: any = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = text;
  }
  return { status: res.status, json };
}

after(async () => {
  for (const s of servers) {
    await new Promise<void>((res) => s.close(() => res()));
  }
});

test('policy put returns 200 and status shows ok', async () => {
  await withEnv(async () => {
    const port = await startServer();
    const put = await req(port, 'PUT', '/policy', { reserve: 100, cameras: { '*': { min: 0, max: 600 } } });
    assert.equal(put.status, 200);
    assert.deepEqual(put.json, {});
    const st = await req(port, 'GET', '/status');
    assert.equal(st.status, 200);
    assert.equal(st.json.state, 'ok');
    assert.equal(typeof st.json.free, 'number');
    assert.equal(typeof st.json.segments, 'number');
    assert.equal(typeof st.json.bytes, 'number');
    assert.equal(typeof st.json.held, 'number');
  });
});

test('policy validation', async () => {
  await withEnv(async () => {
    const port = await startServer();
    assert.equal(
      (await req(port, 'PUT', '/policy', { cameras: { '*': { min: 0, max: 1 } } })).status,
      400
    );
    assert.equal(
      (await req(port, 'PUT', '/policy', { reserve: -1, cameras: { '*': { min: 0, max: 1 } } })).status,
      400
    );
    assert.equal(
      (await req(port, 'PUT', '/policy', { reserve: 1, cameras: { '*': { min: 5, max: 1 } } })).status,
      400
    );
    assert.equal(
      (await req(port, 'PUT', '/policy', { reserve: 1, cameras: { a: { min: 0, max: 1 } } })).status,
      400
    );
    assert.equal((await req(port, 'PUT', '/policy', 'nope' as unknown)).status, 400);
  });
});

test('hold put / 409 / delete / get', async () => {
  await withEnv(async () => {
    const port = await startServer();
    await req(port, 'PUT', '/policy', { reserve: 0, cameras: { '*': { min: 0, max: 600 } } });
    const h = { id: 'abc', camera: 'cam1', from: 100, to: 200 };
    assert.equal((await req(port, 'PUT', '/hold', h)).status, 200);
    assert.equal((await req(port, 'PUT', '/hold', { ...h, camera: 'cam2' })).status, 409);
    assert.equal((await req(port, 'PUT', '/hold', h)).status, 200);
    const list = await req(port, 'GET', '/holds');
    assert.equal(list.status, 200);
    assert.deepEqual(list.json.holds, [h]);
    assert.equal((await req(port, 'DELETE', '/hold/abc')).status, 200);
    assert.equal((await req(port, 'DELETE', '/hold/abc')).status, 404);
    assert.equal((await req(port, 'GET', '/holds')).json.holds.length, 0);
  });
});

test('holds sorted by id', async () => {
  await withEnv(async () => {
    const port = await startServer();
    await req(port, 'PUT', '/policy', { reserve: 0, cameras: { '*': { min: 0, max: 600 } } });
    await req(port, 'PUT', '/hold', { id: 'z', camera: 'c', from: 1, to: 2 });
    await req(port, 'PUT', '/hold', { id: 'a', camera: 'c', from: 1, to: 2 });
    await req(port, 'PUT', '/hold', { id: 'm', camera: 'c', from: 1, to: 2 });
    const list = await req(port, 'GET', '/holds');
    assert.deepEqual(list.json.holds.map((h: any) => h.id), ['a', 'm', 'z']);
  });
});

test('malformed and routing', async () => {
  await withEnv(async () => {
    const port = await startServer();
    assert.equal((await req(port, 'PUT', '/policy', 'nope' as unknown)).status, 400);
    assert.equal((await req(port, 'GET', '/nope')).status, 404);
    assert.equal((await req(port, 'GET', '/policy')).status, 405);
    assert.equal((await req(port, 'GET', '/hold')).status, 405);
    assert.equal((await req(port, 'PUT', '/holds')).status, 405);
    assert.equal((await req(port, 'POST', '/status')).status, 405);
  });
});

test('status shape and short state', async () => {
  await withEnv(async () => {
    const port = await startServer();
    await req(port, 'PUT', '/policy', { reserve: 5, cameras: { '*': { min: 0, max: 600 } } });
    const st = await req(port, 'GET', '/status');
    assert.equal(st.status, 200);
    assert.deepEqual(Object.keys(st.json).sort(), ['bytes', 'free', 'held', 'segments', 'state']);
    assert.equal(st.json.state, 'short');
  });
});

test('age deletes expired non-held, keeps held', async () => {
  await withEnv(async () => {
    const video = process.env.VIDEO_DIR!;
    const now = Date.now();
    seg(video, 'cam1', now - 3600000, 1000); // expired, held
    seg(video, 'cam2', now - 3600000, 1000); // expired, not held

    const port = await startServer();
    await req(port, 'PUT', '/policy', { reserve: 0, cameras: { '*': { min: 0, max: 60 } } });
    await req(port, 'PUT', '/hold', { id: 'h', camera: 'cam1', from: now - 3700000, to: now - 3500000 });
    await runTick();

    const cam1 = fs.readdirSync(path.join(video, 'cam1')).sort();
    const cam2 = fs.readdirSync(path.join(video, 'cam2'));
    assert.equal(cam1.length, 1, 'cam1: held segment kept');
    assert.ok(cam1.includes(`${now - 3600000}-1000.mp4`), 'held cam1 segment kept');
    assert.equal(cam2.length, 0, 'cam2 expired non-held segment deleted');
  });
});

test('only real segments are deleted; non-segments and deep files survive', async () => {
  await withEnv(async () => {
    const video = process.env.VIDEO_DIR!;
    const now = Date.now();
    // A real, expired segment (not held) -> must be deleted by the age rule.
    seg(video, 'cam1', now - 3600000, 1000);
    // Non-segments in the camera dir that must never be touched:
    fs.writeFileSync(path.join(video, 'cam1', 'temp-file'), 'x');
    fs.writeFileSync(path.join(video, 'cam1', 'weird name'), 'x');
    fs.symlinkSync(path.join(video, 'cam1', 'temp-file'), path.join(video, 'cam1', 'link.mp4'));
    fs.writeFileSync(path.join(video, 'cam1', 'not-a-segment'), 'x');
    // A file one level deeper that merely looks like a segment: must survive (not descended).
    fs.mkdirSync(path.join(video, 'cam1', 'sub'), { recursive: true });
    seg(video, 'cam1/sub', now - 3600000, 1000);

    const port = await startServer();
    await req(port, 'PUT', '/policy', { reserve: 0, cameras: { '*': { min: 0, max: 60 } } });
    await runTick();

    const files = fs.readdirSync(path.join(video, 'cam1')).sort();
    assert.ok(!files.includes(`${now - 3600000}-1000.mp4`), 'real expired segment deleted');
    assert.ok(files.includes('temp-file'), 'temp file kept');
    assert.ok(files.includes('weird name'), 'weird name kept');
    assert.ok(files.includes('link.mp4'), 'symlink survives');
    assert.ok(files.includes('not-a-segment'), 'plain file kept');
    const deep = fs.readdirSync(path.join(video, 'cam1', 'sub'));
    assert.ok(deep.includes(`${now - 3600000}-1000.mp4`), 'deeper segment not descended/deleted');
  });
});

test('space frees oldest non-held first', async () => {
  await withEnv(async () => {
    const video = process.env.VIDEO_DIR!;
    const now = Date.now();
    seg(video, 'cam1', now - 5000, 100); // A oldest, held
    seg(video, 'cam1', now - 4000, 100); // B
    seg(video, 'cam1', now - 3000, 100); // C

    const freeStart = () => {
      const st = (fs as unknown as { statfsSync(p: string): Record<string, unknown> }).statfsSync(video);
      if (typeof st.bavail === 'number' && typeof st.blocksize === 'number') return st.bavail * st.blocksize;
      if (typeof st.f_bavail === 'number' && typeof st.f_bsize === 'number') return st.f_bavail * st.f_bsize;
      return 0;
    };

    const port = await startServer();
    await req(port, 'PUT', '/policy', { reserve: freeStart() + 1, cameras: { '*': { min: 0, max: 60000 } } });
    await req(port, 'PUT', '/hold', { id: 'ha', camera: 'cam1', from: now - 5050, to: now - 4950 });
    await runTick();

    const files = fs.readdirSync(path.join(video, 'cam1')).sort();
    assert.ok(files.includes(`${now - 5000}-100.mp4`), 'held oldest A kept');
    assert.ok(!files.includes(`${now - 4000}-100.mp4`), 'oldest non-held B deleted to free space');
    assert.ok(files.includes(`${now - 3000}-100.mp4`), 'C not needed, kept');
  });
});