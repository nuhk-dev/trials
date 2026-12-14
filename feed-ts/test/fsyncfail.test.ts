// The fsync-failure (disk-full / dead-disk) path, exercised through the
// FEED_TEST_FSYNC_FAIL seam: every fsync whose boundary reaches the set size fails.
// Checks the hard rules: 507 adds NOTHING (no partial/dead records in keys.bin, the
// key is not consumed, the feed and last are unchanged), a concurrent same-key race
// during the failure answers 507 to all (no 200 for rolled-back bytes), writing
// works again when the disk recovers without a restart, and readers only ever saw
// durable records.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startApp, type App } from "../app.ts";

const KEY_HDR = 29;

// walk keys.bin; returns the n of every complete record, and a problem string when
// the log has dead weight (n not strictly 1..k) — a rolled-back record must leave
// no trace
function scanLog(path: string): { ns: number[]; bad: string | null } {
  const b = readFileSync(path);
  const ns: number[] = [];
  let i = 0;
  while (i + KEY_HDR <= b.length) {
    const n = b.readUInt32LE(i);
    const idLen = b.readUInt16LE(i + 5);
    const keyLen = b.readUInt16LE(i + 7);
    const dataLen = b.readUInt32LE(i + 9);
    const total = KEY_HDR + idLen + keyLen + dataLen;
    if (i + total > b.length) return { ns, bad: "torn tail record present" };
    ns.push(n);
    i += total;
  }
  if (i !== b.length) return { ns, bad: "trailing garbage" };
  for (let k = 0; k < ns.length; k++) {
    if (ns[k] !== k + 1) return { ns, bad: `record ${k}: n=${ns[k]}, want ${k + 1} (dead/duplicate record)` };
  }
  return { ns, bad: null };
}

async function withServer(dir: string, fn: (app: App) => Promise<void>): Promise<void> {
  const app = await startApp(0, dir);
  try {
    await fn(app);
  } finally {
    await app.close();
  }
}

function put(url: string, id: string, data: string, key: string): Promise<Response> {
  return fetch(`${url}/put`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ id, data, key }),
  });
}

test("fsync failure: 507 adds nothing, key not consumed, writes resume", async () => {
  const dir = mkdtempSync(join(tmpdir(), "feedfsync-"));
  try {
    await withServer(dir, async (app) => {
      const url = `http://127.0.0.1:${app.port}`;
      // healthy write
      const r1 = await put(url, "a", "one", "k1");
      assert.equal(r1.status, 200);
      assert.equal((await r1.json() as { n: number }).n, 1);

      // disk dies: the next fsync (and all after) fail
      process.env.FEED_TEST_FSYNC_FAIL = "1";
      const r2 = await put(url, "b", "two", "k2");
      assert.equal(r2.status, 507);
      const r3 = await put(url, "c", "three", "k2"); // same key, dead disk: free, also 507
      assert.equal(r3.status, 507);

      // the feed did not move, and the log has no trace of the 507'd records
      const s1 = (await (await fetch(`${url}/since?n=0&limit=1000`)).json()) as {
        changes: { n: number }[];
        last: number;
      };
      assert.equal(s1.last, 1);
      assert.equal(s1.changes.length, 1);
      // n above the last durable number is 410 at once (the 507'd record is not "the feed")
      assert.equal((await (await fetch(`${url}/since?n=2`)).status), 410);

      // disk recovers: the 507'd key is NOT consumed; it lands as the next n
      delete process.env.FEED_TEST_FSYNC_FAIL;
      const r4 = await put(url, "b", "two", "k2");
      assert.equal(r4.status, 200);
      assert.equal((await r4.json() as { n: number }).n, 2);

      const s2 = (await (await fetch(`${url}/since?n=0&limit=1000`)).json()) as {
        changes: { n: number; id: string; data: string }[];
        last: number;
      };
      assert.equal(s2.last, 2);
      assert.deepEqual(s2.changes.map((c) => [c.n, c.id]), [
        [1, "a"],
        [2, "b"],
      ]);
    });

    // no dead records on disk
    const { ns, bad } = scanLog(join(dir, "keys.bin"));
    assert.equal(bad, null, bad ?? "");
    assert.deepEqual(ns, [1, 2]);

    // restart on the same folder: state intact, key table intact
    await withServer(dir, async (app) => {
      const url = `http://127.0.0.1:${app.port}`;
      const j = (await (await fetch(`${url}/since?n=0`)).json()) as { changes: unknown[]; last: number };
      assert.equal(j.last, 2);
      const retry = await put(url, "a", "one", "k1");
      assert.equal(retry.status, 200);
      assert.equal((await retry.json() as { n: number }).n, 1);
    });
  } finally {
    delete process.env.FEED_TEST_FSYNC_FAIL;
    rmSync(dir, { recursive: true, force: true });
  }
});

test("fsync failure during a same-key race: 507 to all, feed stays empty", async () => {
  const dir = mkdtempSync(join(tmpdir(), "feedfsync2-"));
  try {
    process.env.FEED_TEST_FSYNC_FAIL = "1"; // dies from the first fsync
    await withServer(dir, async (app) => {
      const url = `http://127.0.0.1:${app.port}`;
      const rs = await Promise.all(Array.from({ length: 20 }, () => put(url, "race", "v", "samekey")));
      for (const r of rs) assert.equal(r.status, 507); // no 200 for bytes that never reached disk
      const j = (await (await fetch(`${url}/since?n=0`)).json()) as { changes: unknown[]; last: number };
      assert.equal(j.last, 0);
      assert.equal(j.changes.length, 0);
      // the key was never consumed: after recovery it lands exactly once
      delete process.env.FEED_TEST_FSYNC_FAIL;
      const ok = await put(url, "race", "v", "samekey");
      assert.equal(ok.status, 200);
      assert.equal((await ok.json() as { n: number }).n, 1);
    });
    const { ns, bad } = scanLog(join(dir, "keys.bin"));
    assert.equal(bad, null, bad ?? "");
    assert.deepEqual(ns, [1]);
  } finally {
    delete process.env.FEED_TEST_FSYNC_FAIL;
    rmSync(dir, { recursive: true, force: true });
  }
});

test("mid-fsync appends are invisible to readers until durable", async () => {
  // FEED_TEST_FSYNC_FAIL=<big size> fails only fsyncs that reach that boundary, so
  // the FIRST round (small) succeeds; appends piled up behind it roll back. Readers
  // must never have seen the rolled-back records.
  const dir = mkdtempSync(join(tmpdir(), "feedfsync3-"));
  try {
    await withServer(dir, async (app) => {
      const url = `http://127.0.0.1:${app.port}`;
      const r1 = await put(url, "a", "one", "k1");
      assert.equal(r1.status, 200); // durable
      process.env.FEED_TEST_FSYNC_FAIL = "500"; // fails fsyncs once the file reaches 500 B (record 2 lands at ~967)
      const big = "z".repeat(900);
      const r2 = await put(url, "b", big, "k2"); // fsync boundary passes 1000: fails
      assert.equal(r2.status, 507);
      const j = (await (await fetch(`${url}/since?n=0&limit=1000`)).json()) as {
        changes: { n: number; id: string }[];
        last: number;
      };
      assert.equal(j.last, 1); // record 2 never became visible
      assert.deepEqual(j.changes.map((c) => [c.n, c.id]), [[1, "a"]]);
    });
    const { ns, bad } = scanLog(join(dir, "keys.bin"));
    assert.equal(bad, null, bad ?? "");
    assert.deepEqual(ns, [1]);
  } finally {
    delete process.env.FEED_TEST_FSYNC_FAIL;
    rmSync(dir, { recursive: true, force: true });
  }
});
