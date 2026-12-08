import test from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createServer } from './app.ts';

function tmpDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'ret-'));
}

let envKeys: string[] = [];

async function withEnv(fn: () => Promise<void>): Promise<void> {
  const video = tmpDir();
  const state = tmpDir();
  const clock = path.join(tmpDir(), 'clock');
  const now = Date.now();
  fs.writeFileSync(clock, String(now));
  const snap: Record<string, string | undefined> = {};
  for (const k of ['VIDEO_DIR', 'STATE_DIR', 'CLOCK_FILE']) {
    snap[k] = process.env[k];
    process.env[k] = k === 'CLOCK_FILE' ? clock : (k === 'VIDEO_DIR' ? video : state);
  }
  envKeys = Object.keys(snap);
  try {
    await fn();
  } finally {
    for (const k of envKeys) {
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
  const port = (server.address() as { port: number }).port;
  return port;
}

async function req(
  port: number,
  method: string,
  p: string,
  body?: unknown
): Promise<{ status: number; json: any }> {
  const res = await fetch(`http://127.0.0.1:${port}${p}`, {
    method,
    headers: body ? { 'content-type': 'application/json' } : undefined,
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

test('policy put returns 200 and status reflects it', async () => {
  await withEnv(async () => {
    const port = await startServer();
    const put = await req(port, 'PUT', '/policy', {
      reserve: 100,
      cameras: { '*': { min: 0, max: 600 } },
    });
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
    assert.equal((await req(port, 'PUT', '/policy', { cameras: { '*': { min: 0, max: 1 } } })).status, 400);
    assert.equal((await req(port, 'PUT', '/policy', { reserve: -1, cameras: { '*': { min: 0, max: 1 } } })).status, 400);
    assert.equal((await req(port, 'PUT', '/policy', { reserve: 1, cameras: { '*': { min: 5, max: 1 } } })).status, 400);
    assert.equal((await req(port, 'PUT', '/policy', { reserve: 1, cameras: { 'a': { min: 0, max: 1 } } })).status, 400);
    assert.equal((await req(port, 'PUT', '/policy', 'not json' as unknown)).status, 400);
  });
});

test('hold put/delete/get', async () => {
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

test('deletion removes old, keeps protected, never deletes non-segments', async () => {
  await withEnv(async () => {
    const video = process.env.VIDEO_DIR!;
    const now = Date.now();
    seg(video, 'cam1', now - 5000, 100); // A oldest
    seg(video, 'cam1', now - 4000, 100); // B
    seg(video, 'cam1', now - 3000, 100); // C (protected)
    seg(video, 'cam1', now - 10, 100); // fresh, recent
    // a temp file and a symlink: must never be deleted
    fs.writeFileSync(path.join(video, 'cam1', 'temp-file'), 'x');
    fs.writeFileSync(path.join(video, 'cam1', 'weird name'), 'x');
    fs.symlinkSync(path.join(video, 'cam1', 'temp-file'), path.join(video, 'cam1', 'link.mp4'));

    const port = await startServer();
    await req(port, 'PUT', '/policy', { reserve: 1e18, cameras: { '*': { min: 0, max: 60000 } } });
    await req(port, 'PUT', '/hold', { id: 'h1', camera: 'cam1', from: now - 3100, to: now - 2900 });
    // wait for the tick loop to run
    await new Promise((r) => setTimeout(r, 400));

    const files = fs.readdirSync(path.join(video, 'cam1')).sort();
    // A (now-5000) and B (now-4000) deleted; C (now-3000) protected; fresh kept; temp/link/weird kept
    assert.ok(!files.includes(`${now - 5000}-100.mp4`), 'A should be gone');
    assert.ok(!files.includes(`${now - 4000}-100.mp4`), 'B should be gone');
    assert.ok(files.includes(`${now - 3000}-100.mp4`), 'C should be kept (protected)');
    assert.ok(files.includes(`${now - 10}-100.mp4`), 'fresh should be kept');
    assert.ok(files.includes('temp-file'), 'temp file kept');
    assert.ok(files.includes('weird name'), 'weird name kept');
    assert.ok(!files.includes('link.mp4'), 'symlink never followed/deleted as segment');
  });
});
