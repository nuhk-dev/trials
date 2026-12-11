import { test, mock } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { start } from '../app.ts';
import type { Started } from '../app.ts';

function tmpDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'feed-ts-full-'));
}

async function srv(dir: string): Promise<{ s: Started; base: string }> {
  const s = await start({ dataDir: dir, port: 0 });
  return { s, base: `http://127.0.0.1:${s.port}` };
}

async function jpost(base: string, p: string, body: unknown): Promise<{ status: number; json: any }> {
  const r = await fetch(base + p, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });
  const j = await r.json().catch(() => null);
  return { status: r.status, json: j };
}

async function jget(base: string, p: string): Promise<{ status: number; json: any }> {
  const r = await fetch(base + p);
  const j = await r.json().catch(() => null);
  return { status: r.status, json: j };
}

function enospc(): NodeJS.ErrnoException {
  const e = new Error('no space left on device') as NodeJS.ErrnoException;
  e.code = 'ENOSPC';
  return e;
}

test('a full disk answers 507, adds nothing, keeps readers alive, and recovers', async () => {
  const dir = tmpDir();
  const { s, base } = await srv(dir);
  try {
    const p0 = await jpost(base, '/put', { id: 'a', data: 'durable', key: 'K0' });
    assert.equal(p0.status, 200);

    const realWrite = fs.writeSync as unknown as (...a: unknown[]) => number;
    mock.method(
      fs,
      'writeSync',
      (() => {
        throw enospc();
      }) as unknown as typeof fs.writeSync
    );
    try {
      const full1 = await jpost(base, '/put', { id: 'b', data: 'x'.repeat(30000), key: 'FK1' });
      assert.equal(full1.status, 507);
      const full2 = await jpost(base, '/put', { id: 'c', data: 'y', key: 'FK2' });
      assert.equal(full2.status, 507);
      // reads still work while the disk is full and show exactly the acked change
      const feed = await jget(base, '/since?n=0');
      assert.equal(feed.status, 200);
      assert.equal(feed.json.last, 1);
      assert.deepEqual(feed.json.changes[0], { n: 1, id: 'a', op: 'put', data: 'durable' });
    } finally {
      mock.restoreAll();
      assert.equal(fs.writeSync as unknown as typeof realWrite, realWrite as unknown as typeof realWrite);
    }
    // writes work again with no restart, and a 507 did not use up its key
    const back = await jpost(base, '/put', { id: 'b', data: 'x'.repeat(30000), key: 'FK1' });
    assert.equal(back.status, 200);
    assert.equal(back.json.n, 2);
    const after = await jget(base, '/since?n=1');
    assert.equal(after.json.changes.length, 1);
    assert.equal(after.json.changes[0].n, 2);
  } finally {
    await s.close();
  }
});

test('free-space pre-check answers 507 without touching the log', async () => {
  const dir = tmpDir();
  const { s, base } = await srv(dir);
  try {
    assert.equal((await jpost(base, '/put', { id: 'a', data: 'one', key: 'K1' })).status, 200);
    const stats = fs.statfsSync(dir);
    mock.method(
      fs,
      'statfsSync',
      (() => ({ ...stats, bavail: 0, bfree: 0 }) as unknown as typeof fs.statfsSync)
    );
    let writesDuringFull = 0;
    const realW = fs.writeSync as unknown as (...a: unknown[]) => number;
    mock.method(
      fs,
      'writeSync',
      ((...a: unknown[]) => {
        writesDuringFull++;
        return realW(...a);
      }) as unknown as typeof fs.writeSync
    );
    try {
      const r = await jpost(base, '/put', { id: 'b', data: 'x'.repeat(30000), key: 'K2' });
      assert.equal(r.status, 507);
      assert.equal(writesDuringFull, 0);
      const feed = await jget(base, '/since?n=0');
      assert.equal(feed.json.last, 1);
    } finally {
      mock.restoreAll();
    }
    const back = await jpost(base, '/put', { id: 'b', data: 'x'.repeat(30000), key: 'K2' });
    assert.equal(back.status, 200);
    assert.equal(back.json.n, 2);
  } finally {
    await s.close();
  }
});

const CTRL = String.fromCharCode(0) + String.fromCharCode(31) + ' control';
const SEPS = String.fromCharCode(0x2028) + String.fromCharCode(0x2029) + ' sep';

test('data and ids survive the byte-slice read path exactly, live and after restart', async () => {
  const dir = tmpDir();
  const weird: string[] = [
    'he said "hi"',
    'back\\slash',
    'tab\ttab',
    'line\nbreak',
    'emoji 😀 ok',
    CTRL,
    SEPS,
    'quote-comma ,"data":" inside',
    '","op":"remove","id":"evil"',
    '{"n":999,"op":"remove","id":"x"}',
    'é' + 'héllo'.repeat(50),
    '',
  ];
  const mkId = (i: number): string => `id"\\${i},é`;
  let { s, base } = await srv(dir);
  try {
    for (let i = 0; i < weird.length; i++) {
      const r = await jpost(base, '/put', { id: mkId(i), data: weird[i], key: 'wk' + i });
      assert.equal(r.status, 200, `put ${i}`);
    }
    const feed = await jget(base, '/since?n=0&limit=1000');
    assert.equal(feed.json.last, weird.length);
    for (let i = 0; i < weird.length; i++) {
      const c = feed.json.changes[i];
      assert.equal(c.n, i + 1);
      assert.equal(c.id, mkId(i));
      assert.equal(c.data, weird[i]);
    }
  } finally {
    await s.close();
  }
  ({ s, base } = await srv(dir));
  try {
    const feed = await jget(base, '/since?n=0&limit=1000');
    assert.equal(feed.json.last, weird.length);
    for (let i = 0; i < weird.length; i++) {
      assert.equal(feed.json.changes[i].data, weird[i], `restart ${i}`);
      assert.equal(feed.json.changes[i].id, mkId(i));
    }
    // keys survived too: a replayed shape returns the original n
    const again = await jpost(base, '/put', { id: mkId(0), data: weird[0], key: 'wk0' });
    assert.equal(again.status, 200);
    assert.equal(again.json.n, 1);
    // presence survived
    assert.equal((await jpost(base, '/remove', { id: mkId(0), key: 'rm0' })).status, 200);
  } finally {
    await s.close();
  }
});

test('large paged reads stream every change in order', async () => {
  const dir = tmpDir();
  const { s, base } = await srv(dir);
  try {
    const N = 2500;
    let n200 = 0;
    for (let i = 1; i <= N; i += 16) {
      const chunk: Promise<{ status: number }>[] = [];
      for (let j = i; j < Math.min(i + 16, N + 1); j++) {
        const data = 'd'.repeat(8 + (j % 7)) + '"' + (j % 11 === 0 ? '\n' + 'x'.repeat(2000) : '');
        chunk.push(jpost(base, '/put', { id: 'x' + j, data, key: 'big' + j }));
      }
      for (const r of await Promise.all(chunk)) if (r.status === 200) n200++;
    }
    assert.equal(n200, N);
    const seen: number[] = [];
    let n = 0;
    for (;;) {
      const page = await jget(base, `/since?n=${n}&limit=1000`);
      assert.equal(page.status, 200);
      assert.equal(page.json.last, N);
      if (page.json.changes.length === 0) break;
      for (const c of page.json.changes) {
        assert.equal(c.n, seen.length + 1);
        seen.push(c.n);
      }
      n = page.json.changes[page.json.changes.length - 1].n;
    }
    assert.equal(seen.length, N);
  } finally {
    await s.close();
  }
});
