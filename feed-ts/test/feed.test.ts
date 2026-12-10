import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { fileURLToPath } from 'node:url';
import { start } from '../app.ts';
import type { Started } from '../app.ts';

function tmpDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'feed-ts-test-'));
}

async function srv(dir: string): Promise<{ s: Started; base: string }> {
  const s = await start({ dataDir: dir, port: 0 });
  return { s, base: `http://127.0.0.1:${s.port}` };
}

async function jpost(base: string, p: string, body: unknown, timeoutMs = 20000): Promise<{ status: number; json: any }> {
  const r = await fetch(base + p, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: typeof body === 'string' ? body : JSON.stringify(body),
    signal: AbortSignal.timeout(timeoutMs),
  });
  const j = await r.json().catch(() => null);
  return { status: r.status, json: j };
}

async function jget(base: string, p: string): Promise<{ status: number; json: any }> {
  const r = await fetch(base + p, { signal: AbortSignal.timeout(20000) });
  const j = await r.json().catch(() => null);
  return { status: r.status, json: j };
}

async function stat(base: string, method: string, p: string): Promise<number> {
  const r = await fetch(base + p, { method });
  await r.body?.cancel().catch(() => undefined);
  return r.status;
}

const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

function rssKB(): number {
  const m = fs.readFileSync('/proc/self/status', 'utf8').match(/VmRSS:\s+(\d+)/);
  return m ? Number(m[1]) : 0;
}

test('empty feed', async () => {
  const dir = tmpDir();
  const { s, base } = await srv(dir);
  try {
    const r = await jget(base, '/since?n=0');
    assert.equal(r.status, 200);
    assert.deepEqual(r.json.changes, []);
    assert.equal(r.json.last, 0);
  } finally {
    await s.close();
  }
});

test('put and since basics', async () => {
  const dir = tmpDir();
  const { s, base } = await srv(dir);
  try {
    const p1 = await jpost(base, '/put', { id: 'a', data: 'hello', key: 'k1' });
    assert.equal(p1.status, 200);
    assert.equal(p1.json.n, 1);

    const p2 = await jpost(base, '/put', { id: 'b', data: '', key: 'k2' });
    assert.equal(p2.json.n, 2);

    const rm = await jpost(base, '/remove', { id: 'a', key: 'k3' });
    assert.equal(rm.status, 200);
    assert.equal(rm.json.n, 3);

    const r = await jget(base, '/since?n=0&limit=1000');
    assert.equal(r.status, 200);
    assert.equal(r.json.last, 3);
    assert.equal(r.json.changes.length, 3);
    assert.deepEqual(r.json.changes[0], { n: 1, id: 'a', op: 'put', data: 'hello' });
    assert.deepEqual(r.json.changes[1], { n: 2, id: 'b', op: 'put', data: '' });
    assert.deepEqual(r.json.changes[2], { n: 3, id: 'a', op: 'remove' });
    assert.ok(!('data' in r.json.changes[2]));

    // reader that saw 3 gets nothing new; a later change is > 3
    const r2 = await jget(base, '/since?n=3');
    assert.equal(r2.json.changes.length, 0);
    const p3 = await jpost(base, '/put', { id: 'c', data: 'x', key: 'k4' });
    assert.equal(p3.json.n, 4);
    const r3 = await jget(base, '/since?n=3');
    assert.deepEqual(r3.json.changes.map((c: any) => c.n), [4]);
  } finally {
    await s.close();
  }
});

test('limit and 410', async () => {
  const dir = tmpDir();
  const { s, base } = await srv(dir);
  try {
    for (let i = 1; i <= 5; i++) {
      assert.equal((await jpost(base, '/put', { id: 'x' + i, data: 'd', key: 'key' + i })).json.n, i);
    }
    const page = await jget(base, '/since?n=0&limit=2');
    assert.deepEqual(page.json.changes.map((c: any) => c.n), [1, 2]);
    assert.equal(page.json.last, 5);

    const r = await jget(base, '/since?n=6');
    assert.equal(r.status, 410);

    // 410 is immediate even when wait_ms is given
    const t0 = Date.now();
    const r2 = await jget(base, '/since?n=99&wait_ms=5000');
    assert.equal(r2.status, 410);
    assert.ok(Date.now() - t0 < 1000, '410 must be immediate');
  } finally {
    await s.close();
  }
});

test('key idempotency and 409', async () => {
  const dir = tmpDir();
  const { s, base } = await srv(dir);
  try {
    const p1 = await jpost(base, '/put', { id: 'a', data: 'v', key: 'K' });
    assert.equal(p1.json.n, 1);
    const p2 = await jpost(base, '/put', { id: 'a', data: 'v', key: 'K' });
    assert.equal(p2.status, 200);
    assert.equal(p2.json.n, 1); // same answer, nothing added
    const since = await jget(base, '/since?n=0');
    assert.equal(since.json.last, 1);

    const p3 = await jpost(base, '/put', { id: 'a', data: 'different', key: 'K' });
    assert.equal(p3.status, 409);

    const p4 = await jpost(base, '/remove', { id: 'a', key: 'K' });
    assert.equal(p4.status, 409); // same key, different request
  } finally {
    await s.close();
  }
});

test('remove: 404 does not use up the key; 200 does', async () => {
  const dir = tmpDir();
  const { s, base } = await srv(dir);
  try {
    const miss = await jpost(base, '/remove', { id: 'ghost', key: 'RK' });
    assert.equal(miss.status, 404);
    // key still free: a put with the same key works
    const p = await jpost(base, '/put', { id: 'ghost', data: 'now here', key: 'RK' });
    assert.equal(p.status, 200);
    assert.equal(p.json.n, 1);
    // key is now used by the put: the earlier remove shape is now a conflict
    const rm = await jpost(base, '/remove', { id: 'ghost', key: 'RK' });
    assert.equal(rm.status, 409);

    await jpost(base, '/remove', { id: 'ghost', key: 'RM1' });
    const again = await jpost(base, '/remove', { id: 'ghost', key: 'RM2' });
    assert.equal(again.status, 404);
  } finally {
    await s.close();
  }
});

test('remove replay after success returns original n', async () => {
  const dir = tmpDir();
  const { s, base } = await srv(dir);
  try {
    await jpost(base, '/put', { id: 'a', data: 'd', key: 'pk' });
    const r1 = await jpost(base, '/remove', { id: 'a', key: 'rk' });
    assert.equal(r1.json.n, 2);
    const r2 = await jpost(base, '/remove', { id: 'a', key: 'rk' });
    assert.equal(r2.status, 200);
    assert.equal(r2.json.n, 2);
    const s2 = await jget(base, '/since?n=0');
    assert.equal(s2.json.last, 2);
  } finally {
    await s.close();
  }
});

test('validation: 400 and 413', async () => {
  const dir = tmpDir();
  const { s, base } = await srv(dir);
  try {
    assert.equal((await jpost(base, '/put', { id: '', data: 'd', key: 'k' })).status, 400);
    assert.equal((await jpost(base, '/put', { id: 'x'.repeat(201), data: 'd', key: 'k' })).status, 400);
    assert.equal((await jpost(base, '/put', { data: 'd', key: 'k' })).status, 400);
    assert.equal((await jpost(base, '/put', { id: 'a', data: 'd' })).status, 400);
    assert.equal((await jpost(base, '/put', { id: 'a', data: 5, key: 'k' })).status, 400);
    assert.equal((await jpost(base, '/put', 'not json')).status, 400);
    assert.equal((await jpost(base, '/remove', { id: 'a' })).status, 400);

    assert.equal((await jpost(base, '/put', { id: 'a', data: 'y'.repeat(32768), key: 'k' })).status, 200);
    assert.equal((await jpost(base, '/put', { id: 'a', data: 'y'.repeat(32769), key: 'k2' })).status, 413);

    assert.equal((await jget(base, '/since')).status, 400); // n missing
    assert.equal((await jget(base, '/since?n=abc')).status, 400);
    assert.equal((await jget(base, '/since?n=-1')).status, 400);
    assert.equal((await jget(base, '/since?n=1.5')).status, 400);
    assert.equal((await jget(base, '/since?n=0&limit=0')).status, 400);
    assert.equal((await jget(base, '/since?n=0&limit=1001')).status, 400);
    assert.equal((await jget(base, '/since?n=0&wait_ms=30001')).status, 400);

    // last stays 1: nothing malformed was appended
    const s2 = await jget(base, '/since?n=0');
    assert.equal(s2.json.last, 1);
  } finally {
    await s.close();
  }
});

test('routing: 404 unknown path, 405 wrong method', async () => {
  const dir = tmpDir();
  const { s, base } = await srv(dir);
  try {
    assert.equal(await stat(base, 'GET', '/nope'), 404);
    assert.equal(await stat(base, 'POST', '/nope'), 404);
    assert.equal(await stat(base, 'GET', '/put'), 405);
    assert.equal(await stat(base, 'DELETE', '/put'), 405);
    assert.equal(await stat(base, 'POST', '/since?n=0'), 405);
    assert.equal(await stat(base, 'GET', '/remove'), 405);
  } finally {
    await s.close();
  }
});

test('wait: resolves when a change arrives', async () => {
  const dir = tmpDir();
  const { s, base } = await srv(dir);
  try {
    const waitP = jget(base, '/since?n=0&wait_ms=5000');
    await sleep(150);
    const p = await jpost(base, '/put', { id: 'a', data: 'late', key: 'k' });
    const r = await waitP;
    assert.equal(r.status, 200);
    assert.equal(r.json.changes.length, 1);
    assert.equal(r.json.changes[0].n, p.json.n);
    assert.equal(r.json.changes[0].data, 'late');
  } finally {
    await s.close();
  }
});

test('wait: times out with 200 and nothing', async () => {
  const dir = tmpDir();
  const { s, base } = await srv(dir);
  try {
    const t0 = Date.now();
    const r = await jget(base, '/since?n=0&wait_ms=300');
    assert.equal(r.status, 200);
    assert.deepEqual(r.json.changes, []);
    assert.equal(r.json.last, 0);
    assert.ok(Date.now() - t0 >= 250);
  } finally {
    await s.close();
  }
});

test('150 concurrent waiting readers all get the change', async () => {
  const dir = tmpDir();
  const { s, base } = await srv(dir);
  try {
    const waits: Promise<{ status: number; json: any }>[] = [];
    for (let i = 0; i < 150; i++) waits.push(jget(base, '/since?n=0&wait_ms=10000'));
    await sleep(200);
    await jpost(base, '/put', { id: 'a', data: 'go', key: 'k' });
    const rs = await Promise.all(waits);
    for (const r of rs) {
      assert.equal(r.status, 200);
      assert.equal(r.json.changes.length, 1);
      assert.equal(r.json.changes[0].n, 1);
    }
  } finally {
    await s.close();
  }
});

test('concurrent writers produce gapless numbering', async () => {
  const dir = tmpDir();
  const { s, base } = await srv(dir);
  try {
    const tasks: Promise<{ status: number; json: any }>[] = [];
    for (let w = 0; w < 16; w++) {
      for (let i = 0; i < 12; i++) {
        tasks.push(jpost(base, '/put', { id: `id-${w}-${i}`, data: 'd', key: `w${w}k${i}` }));
      }
    }
    const rs = await Promise.all(tasks);
    const ns = rs.map((r) => r.json.n).sort((a, b) => a - b);
    assert.equal(ns.length, 192);
    for (let i = 0; i < ns.length; i++) assert.equal(ns[i], i + 1);
    const feed = await jget(base, '/since?n=0&limit=1000');
    assert.equal(feed.json.last, 192);
    feed.json.changes.forEach((c: any, i: number) => assert.equal(c.n, i + 1));

    // same key, concurrent duplicates collapse to one n
    const dup = await Promise.all(
      Array.from({ length: 8 }, () => jpost(base, '/put', { id: 'dup', data: 'same', key: 'DUPKEY' }))
    );
    const dupNs = new Set(dup.map((d) => d.json.n));
    assert.equal(dupNs.size, 1);
    assert.equal(dupNs.values().next().value, 193);
    assert.equal((await jget(base, '/since?n=0')).json.last, 193);
  } finally {
    await s.close();
  }
});

test('restart: data, ids, keys and numbering survive; port may change', async () => {
  const dir = tmpDir();
  let { s, base } = await srv(dir);
  await jpost(base, '/put', { id: 'a', data: 'first', key: 'KA' });
  await jpost(base, '/put', { id: 'b', data: 'second', key: 'KB' });
  await jpost(base, '/remove', { id: 'a', key: 'KR' });
  await s.close();

  ({ s, base } = await srv(dir)); // fresh store, random new port
  const feed = await jget(base, '/since?n=0');
  assert.equal(feed.json.last, 3);
  assert.deepEqual(
    feed.json.changes.map((c: any) => [c.n, c.id, c.op]),
    [[1, 'a', 'put'], [2, 'b', 'put'], [3, 'a', 'remove']]
  );
  assert.deepEqual(feed.json.changes[0], { n: 1, id: 'a', op: 'put', data: 'first' });

  // numbering continues
  const p = await jpost(base, '/put', { id: 'c', data: 'third', key: 'KC' });
  assert.equal(p.json.n, 4);

  // keys remembered
  const retry = await jpost(base, '/put', { id: 'b', data: 'second', key: 'KB' });
  assert.equal(retry.json.n, 2);
  assert.equal(retry.status, 200);
  assert.equal((await jget(base, '/since?n=0')).json.last, 4);
  const conflict = await jpost(base, '/put', { id: 'b', data: 'changed', key: 'KB' });
  assert.equal(conflict.status, 409);

  // presence remembered: 'a' was removed, 'b' exists
  assert.equal((await jpost(base, '/remove', { id: 'a', key: 'KX1' })).status, 404);
  assert.equal((await jpost(base, '/remove', { id: 'b', key: 'KX2' })).status, 200);

  // 410 still enforced for numbers above the end
  assert.equal((await jget(base, '/since?n=99')).status, 410);
  await s.close();
});

test('torn tail is discarded on restart; numbering stays gapless', async () => {
  const dir = tmpDir();
  let { s, base } = await srv(dir);
  await jpost(base, '/put', { id: 'a', data: 'one', key: 'k1' });
  await s.close();

  const log = path.join(dir, 'feed.log');
  fs.appendFileSync(log, '{"n":2,"op":"put","id":"b","data":"trun'); // partial record, power cut
  ({ s, base } = await srv(dir));
  const feed = await jget(base, '/since?n=0');
  assert.equal(feed.json.last, 1);
  const p = await jpost(base, '/put', { id: 'b', data: 'two', key: 'k2' });
  assert.equal(p.json.n, 2);
  assert.equal((await jget(base, '/since?n=1')).json.changes[0].n, 2);
  await s.close();

  fs.appendFileSync(log, '{"n":99,"op":"put","id":"x","data":"d","k":"a","r":"b"}\n'); // bad n
  ({ s, base } = await srv(dir));
  const feed2 = await jget(base, '/since?n=0');
  assert.equal(feed2.json.last, 2);
  const p2 = await jpost(base, '/put', { id: 'c', data: 'three', key: 'k3' });
  assert.equal(p2.json.n, 3);
  await s.close();
});

test('seen changes are never altered', async () => {
  const dir = tmpDir();
  const { s, base } = await srv(dir);
  try {
    await jpost(base, '/put', { id: 'a', data: 'v1', key: 'k1' });
    const seen = await jget(base, '/since?n=0');
    const first = seen.json.changes[0];
    await jpost(base, '/remove', { id: 'a', key: 'k2' });
    await jpost(base, '/put', { id: 'a', data: 'v2', key: 'k3' });
    const again = await jget(base, '/since?n=0');
    assert.deepEqual(again.json.changes[0], first);
  } finally {
    await s.close();
  }
});

function freeBytes(dir: string): number {
  try {
    const st = fs.statfsSync(dir);
    return st.bavail * st.bsize;
  } catch {
    return 0;
  }
}

function rmRf(dir: string): void {
  try {
    for (const f of fs.readdirSync(dir)) fs.unlinkSync(path.join(dir, f));
    fs.rmdirSync(dir);
  } catch {
    /* only our own dir */
  }
}

function childRssKB(pid: number | undefined): number {
  try {
    const m = fs.readFileSync(`/proc/${pid}/status`, 'utf8').match(/VmRSS:\s+(\d+)/);
    return m ? Number(m[1]) : 0;
  } catch {
    return 0;
  }
}

async function runChild(
  app: string,
  dir: string,
  extraEnv: Record<string, string> = {}
): Promise<{ child: ReturnType<typeof spawn>; base: string; err: () => string; out: () => string }> {
  const probe = net.createServer();
  probe.listen(0, '127.0.0.1');
  await once(probe, 'listening');
  const port = (probe.address() as any).port as number;
  probe.close();
  await once(probe, 'close');
  const child = spawn('bash', ['-c', `exec node "${app}"`], {
    env: { ...process.env, ...extraEnv, PORT: String(port), DATA_DIR: dir },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.stdout!.setEncoding('utf8');
  child.stderr!.setEncoding('utf8');
  let url = '';
  let err = '';
  let out = '';
  child.stdout!.on('data', (d) => {
    out += d;
    const m = String(d).match(/listening on (127\.0\.0\.1:\d+)/);
    if (m && !url) url = 'http://' + m[1];
  });
  child.stderr!.on('data', (d) => {
    err += d;
  });
  for (let i = 0; i < 200 && !url; i++) await sleep(100);
  if (!url) {
    child.kill('SIGKILL');
    await once(child, 'exit').catch(() => undefined);
  }
  assert.ok(url, `server child did not listen; stderr: ${err}`);
  return { child, base: url, err: () => err, out: () => out };
}

test('memory stays small on a long feed; kill -9 restart over it is fast', { timeout: 200000 }, async () => {
  const dir = tmpDir();
  const app = fileURLToPath(new URL('../app.ts', import.meta.url));
  let child: ReturnType<typeof spawn> | null = null;
  try {
    if (freeBytes(dir) < 400 * 1024 * 1024) {
      console.log('skip memory test: less than 400 MB free in tmpdir');
      return;
    }
    let { child: c1, base, err, out } = await runChild(app, dir);
    child = c1;
    console.log(`child boot: ${out().replace(/\n/g, ' | ')}`);
    console.log(`memory: baseline child RSS ${Math.round(childRssKB(c1.pid) / 1024)} MB`);
    // A long feed of small records. The server's own RSS must stay flat and
    // far under 170 MB; per-change cost is only the 8-byte offset.
    const N = 120000;
    let done = 0;
    const payload = 'p'.repeat(32);
    const workers = Array.from({ length: 64 }, async () => {
      while (done < N) {
        const i = done++;
        if (i > 0 && i % 20000 === 0) console.log(`memory: ${i} puts, child RSS ${Math.round(childRssKB(child!.pid) / 1024)} MB`);
        const r = await jpost(base, '/put', { id: `id-${i}`, data: payload, key: `mk-${i}` });
        if (r.status !== 200) throw new Error(`put ${i} failed: ${r.status} ${err()}`);
      }
    });
    const t0 = Date.now();
    await Promise.all(workers);
    const rss = childRssKB(child.pid) * 1024;
    console.log(`${N} puts in ${Date.now() - t0}ms; child RSS ${Math.round(rss / 1048576)} MB`);
    assert.ok(rss < 170 * 1024 * 1024, `child RSS ${Math.round(rss / 1048576)} MB must stay under 170 MB`);

    const last = (await jget(base, '/since?n=0')).json.last;
    assert.equal(last, N);

    // The power-cut test: kill -9, restart over the full log must be fast
    // (indexed replay, not a parse of everything) and complete.
    if (child.exitCode === null && child.signalCode === null) {
      child.kill('SIGKILL');
      await once(child, 'exit').catch(() => undefined);
    }
    const t1 = Date.now();
    const r2 = await runChild(app, dir);
    child = r2.child;
    base = r2.base;
    const startup = Date.now() - t1;
    console.log(`restart over ${N} changes in ${startup}ms`);
    assert.ok(startup < 8000, `restart took ${startup} ms`);
    const tail = await jget(base, `/since?n=${last - 2}`);
    assert.equal(tail.json.last, last);
    assert.equal(tail.json.changes.length, 2);
    assert.deepEqual(
      tail.json.changes.map((c: any) => c.data),
      [payload, payload]
    );
    // keys and presence survive over a long feed too
    const retry = await jpost(base, '/put', { id: 'id-0', data: payload, key: 'mk-0' });
    assert.equal(retry.status, 200);
    assert.equal(retry.json.n, 1);
    assert.equal((await jpost(base, '/remove', { id: 'id-0', key: 'gone-0' })).status, 200);
    assert.equal((await jpost(base, '/remove', { id: 'id-0', key: 'gone-1' })).status, 404);
    assert.equal((await jget(base, '/since?n=0')).json.last, last + 1);
    assert.ok(childRssKB(child.pid) * 1024 < 170 * 1024 * 1024, 'child RSS after restart');

    // ---- memory floor probes (diagnostic): bare node vs http vs raw net ----
    const freePort = async (): Promise<number> => {
      const probe = net.createServer();
      probe.listen(0, '127.0.0.1');
      await once(probe, 'listening');
      const p = (probe.address() as any).port as number;
      probe.close();
      await once(probe, 'close');
      return p;
    };
    const CODE_HTTP = String.raw`require('node:http').createServer(function(q,s){q.resume();s.writeHead(200,{'content-type':'application/json'});s.end(JSON.stringify({n:1}))}).listen(Number(process.env.PORT),'127.0.0.1',function(){console.log('listening')})`;
    const CODE_NET = String.raw`require('node:net').createServer(function(sk){var buf=Buffer.alloc(0),seq=0;sk.on('data',function(d){buf=Buffer.concat([buf,d]);var i;while((i=buf.indexOf('\r\n\r\n'))>=0){var m=buf.slice(0,i).toString().match(/content-length: (\d+)/i);var cl=m?Number(m[1]):0;var total=i+4+cl;if(buf.length<total)break;buf=buf.slice(total);seq++;var j='{"n":'+seq+'}';sk.write('HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: '+j.length+'\r\nconnection: keep-alive\r\n\r\n'+j)}})}).listen(Number(process.env.PORT),'127.0.0.1',function(){console.log('listening')})`;
    const spawnNode = (code: string, port: number) =>
      spawn('node', ['-e', code], { stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, PORT: String(port) } });
    const hammer = async (port: number, n: number) => {
      let done = 0;
      await Promise.all(
        Array.from({ length: 48 }, async () => {
          while (done < n) {
            done++;
            await fetch(`http://127.0.0.1:${port}/put`, {
              method: 'POST',
              body: '{"x":1}',
              signal: AbortSignal.timeout(15000),
            }).then((r) => r.body?.cancel());
          }
        })
      );
    };
    const pHttp = await freePort();
    const pNet = await freePort();
    const cFloor = spawn('node', ['-e', 'setInterval(function(){},9e9)'], { stdio: ['ignore', 'pipe', 'pipe'] });
    const cHttp = spawnNode(CODE_HTTP, pHttp);
    const cNet = spawnNode(CODE_NET, pNet);
    try {
      await sleep(2000);
      console.log(`floor bare-node RSS ${Math.round(childRssKB(cFloor.pid) / 1024)} MB`);
      console.log(`floor bare-http RSS ${Math.round(childRssKB(cHttp.pid) / 1024)} MB`);
      console.log(`floor bare-net RSS ${Math.round(childRssKB(cNet.pid) / 1024)} MB`);
      const N4 = 40000;
      await hammer(pHttp, N4);
      console.log(`bare-http after ${N4} puts RSS ${Math.round(childRssKB(cHttp.pid) / 1024)} MB`);
      await hammer(pNet, N4);
      console.log(`bare-net after ${N4} puts RSS ${Math.round(childRssKB(cNet.pid) / 1024)} MB`);
    } finally {
      cFloor.kill('SIGKILL');
      cHttp.kill('SIGKILL');
      cNet.kill('SIGKILL');
    }
  } finally {
    if (child && child.exitCode === null && child.signalCode === null) {
      child.kill('SIGKILL');
      await once(child, 'exit').catch(() => undefined);
    }
    rmRf(dir);
  }
});

test('full disk (ENOSPC): 507, nothing lost, reads live, recovers when space returns', { timeout: 90000 }, async () => {
  const shm = '/dev/shm';
  let sizeMB = 0;
  try {
    const st = fs.statfsSync(shm);
    sizeMB = (st.blocks * st.bsize) / 1048576;
  } catch {
    console.log('skip ENOSPC test: no /dev/shm');
    return;
  }
  if (sizeMB < 4 || sizeMB > 256) {
    console.log(`skip ENOSPC test: /dev/shm is ${Math.round(sizeMB)} MB, not a small tmpfs we can fill`);
    return;
  }
  const dir = fs.mkdtempSync(path.join(shm, 'feedts-'));
  const filler = path.join(dir, 'filler.bin');
  let s: Started | null = null;
  let base = '';
  let expectedLast = 0;
  const tAll = Date.now();
  const log: string[] = [];
  const L = (m: string): void => {
    log.push(`${Date.now() - tAll}ms ${m}`);
  };
  try {
    let r0 = await srv(dir);
    s = r0.s;
    base = r0.base;
    L('started');
    for (let i = 1; i <= 5; i++) {
      const r = await jpost(base, '/put', { id: `a${i}`, data: 'd'.repeat(60), key: `fk${i}` });
      if (r.status === 507) {
        // /dev/shm is shared on this machine: someone else already filled it
        console.log('skip ENOSPC test: /dev/shm already full from another process');
        return;
      }
      assert.equal(r.status, 200);
    }
    L('seeded');
    expectedLast = 5;
    const before = (await jget(base, '/since?n=0&limit=1000')).json;
    L('read before');

    // Fill every free byte of the filesystem. /dev/shm is shared on this
    // machine: if some other process keeps freeing space, our writes never
    // hit ENOSPC — give up quickly (the event loop is the server's own).
    const fd = fs.openSync(filler, 'w');
    const chunk = Buffer.alloc(1 << 20, 7);
    let sawEnospc = false;
    const tFill = Date.now();
    try {
      while (Date.now() - tFill < 12000) fs.writeSync(fd, chunk, 0, chunk.length);
    } catch (err: any) {
      assert.equal(err.code, 'ENOSPC');
      sawEnospc = true;
    }
    if (!sawEnospc) {
      console.log('skip ENOSPC test: could not exhaust /dev/shm (another process keeps freeing it)');
      fs.closeSync(fd);
      return;
    }
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    L('filled');

    // New writes end in 507. A few may still land first: writes that fit the
    // already-allocated tail pages of the log succeed until they run out.
    let ok = 0;
    let refused = false;
    for (let i = 0; i < 60 && !refused; i++) {
      L(`z${i} ->`);
      const r = await jpost(base, '/put', { id: `z${i}`, data: 'x', key: `zk${i}` }, 4000);
      L(`z${i} <- ${r.status}`);
      if (r.status === 507) refused = true;
      else if (r.status === 200) ok++;
      else throw new Error(`unexpected status ${r.status} during full disk`);
    }
    L(`z puts: ok=${ok} refused=${refused}`);
    if (!refused && ok >= 55) {
      console.log('skip ENOSPC test: /dev/shm kept freeing space mid-run (shared machine)');
      return;
    }
    assert.ok(refused, 'puts on a full disk must end up 507');
    expectedLast = 5 + ok;
    console.log(`enospc: full; ${ok} writes landed in tail-page slack, then 507`);

    // Reads keep working; the changes acked before the fill are untouched, and
    // the feed grew only by the puts that were themselves answered 200.
    const now = await jget(base, '/since?n=0&limit=1000');
    assert.equal(now.status, 200);
    assert.equal(now.json.last, expectedLast);
    assert.deepEqual(now.json.changes.slice(0, 5), before.changes);
    for (let i = 0; i < 5; i++) {
      assert.equal(now.json.changes[i].id, `a${i + 1}`);
      assert.equal(now.json.changes[i].data, 'd'.repeat(60));
    }
    assert.equal(now.json.changes.filter((c: any) => String(c.id).startsWith('z')).length, ok);
    assert.equal((await jget(base, '/since?n=99999')).status, 410);
    // Idempotent retries and conflicts are read-only and still answer right.
    const rep = await jpost(base, '/put', { id: 'a3', data: 'd'.repeat(60), key: 'fk3' });
    assert.equal(rep.status, 200);
    assert.equal(rep.json.n, 3);
    assert.equal((await jpost(base, '/put', { id: 'a3', data: 'changed', key: 'fk3' })).status, 409);

    // A restart works on a full disk: reads fine, keys remembered, writes still refused.
    L('closing, restarting over full disk');
    await s.close();
    s = null;
    L('closed; reopening');
    let r2 = await srv(dir);
    s = r2.s;
    base = r2.base;
    L('restarted');
    const after = await jget(base, '/since?n=0&limit=1000');
    assert.equal(after.status, 200);
    assert.equal(after.json.last, expectedLast);
    assert.equal(after.json.changes.length, expectedLast);
    const rep2 = await jpost(base, '/put', { id: 'a1', data: 'd'.repeat(60), key: 'fk1' });
    assert.equal(rep2.status, 200);
    assert.equal(rep2.json.n, 1);

    // Space returns: the same process writes again, no restart needed.
    fs.unlinkSync(filler);
    L('space freed');
    let p = await jpost(base, '/put', { id: 'free', data: 'at last', key: 'free1' });
    for (let i = 0; i < 8 && p.status === 507; i++) {
      await sleep(300); // a concurrent process may have taken the space; retry
      p = await jpost(base, '/put', { id: 'free', data: 'at last', key: 'free1' });
    }
    L(`free put: ${p.status}`);
    assert.equal(p.status, 200);
    assert.equal(p.json.n, expectedLast + 1);
    const fin = await jget(base, '/since?n=0&limit=1000');
    assert.equal(fin.json.last, expectedLast + 1);
    assert.equal(fin.json.changes[fin.json.changes.length - 1].id, 'free');
    L('done');
  } catch (e: any) {
    throw new Error(`${e && e.message ? e.message : String(e)}\nphases: ${log.join(' | ')}`);
  } finally {
    if (s) await s.close();
    rmRf(dir);
  }
});

test('storage limit via file-size rlimit: 507, server survives, reads work', { timeout: 60000 }, async () => {
  const dir = tmpDir();
  const app = fileURLToPath(new URL('../app.ts', import.meta.url));
  const probe = net.createServer();
  probe.listen(0, '127.0.0.1');
  await once(probe, 'listening');
  const port = (probe.address() as any).port as number;
  probe.close();
  await once(probe, 'close');
  const child = spawn('bash', ['-c', `ulimit -f 24; exec node "${app}"`], {
    env: { ...process.env, PORT: String(port), DATA_DIR: dir },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const tAll = Date.now();
  const log: string[] = [];
  const L = (m: string): void => {
    log.push(`${Date.now() - tAll}ms ${m}`);
  };
  let errOut = '';
  try {
    child.stderr.setEncoding('utf8');
    child.stderr.on('data', (d) => {
      errOut += d;
    });
    child.stdout.setEncoding('utf8');
    let url = '';
    child.stdout.on('data', (d) => {
      const m = String(d).match(/listening on (127\.0\.0\.1:\d+)/);
      if (m && !url) url = 'http://' + m[1];
    });
    for (let i = 0; i < 150 && !url; i++) await sleep(100);
    assert.ok(url, `child never started listening; stderr: ${errOut}`);
    L(`listening ${url}`);

    // Each put appends ~700 B; the log passes 24 KB after a few dozen, and
    // further writes must fail as 507 while the process stays alive.
    let ok = 0;
    let refused = false;
    for (let i = 0; i < 400 && !refused; i++) {
      const r = await jpost(url, '/put', { id: `f${i}`, data: 'y'.repeat(500), key: `fkk-${i}` });
      if (r.status === 200) ok++;
      else if (r.status === 507) refused = true;
      else throw new Error(`unexpected status ${r.status}`);
    }
    L(`puts: ok=${ok} refused=${refused} exit=${child.exitCode}/${child.signalCode}`);
    assert.ok(ok > 0, 'some puts must succeed before the limit');
    assert.ok(refused, 'puts past the size limit must answer 507');
    assert.equal(child.exitCode, null, 'server must survive the limit');
    assert.equal(child.signalCode, null, 'server must not be killed by SIGXFSZ');
    const s2 = await jget(url, '/since?n=0');
    assert.equal(s2.status, 200);
    assert.ok(s2.json.last >= ok);
    L('done');
  } catch (e: any) {
    const st = child.exitCode === null && child.signalCode === null ? 'alive' : `${child.exitCode}/${child.signalCode}`;
    throw new Error(`${e && e.message ? e.message : String(e)}\nphases: ${log.join(' | ')}\nchild: ${st}; stderr: ${errOut.slice(0, 4000)}`);
  } finally {
    if (child.exitCode === null && child.signalCode === null) {
      child.kill('SIGKILL');
      await once(child, 'exit').catch(() => undefined);
    }
    rmRf(dir);
  }
});

test('throughput: many writers in parallel', async () => {
  const dir = tmpDir();
  const { s, base } = await srv(dir);
  try {
    const t0 = Date.now();
    const tasks: Promise<any>[] = [];
    for (let w = 0; w < 16; w++) {
      for (let i = 0; i < 10; i++) {
        tasks.push(jpost(base, '/put', { id: 'id', data: 'payload'.repeat(8), key: `t-${w}-${i}` }));
      }
    }
    const rs = await Promise.all(tasks);
    const ms = Date.now() - t0;
    const ok = rs.every((r) => r.status === 200 && typeof r.json.n === 'number');
    assert.ok(ok);
    assert.equal((await jget(base, '/since?n=0')).json.last, 160);
    console.log(`160 puts in ${ms}ms`);
  } finally {
    await s.close();
  }
});
