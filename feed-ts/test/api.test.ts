import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startApp, type App } from "../app.ts";

let base = 0;
async function fresh(): Promise<{ app: App; url: string; dir: string; get: (p: string) => Promise<Response>; post: (p: string, o: unknown) => Promise<Response>; raw: (method: string, p: string, body?: string) => Promise<Response> }> {
  const dir = mkdtempSync(join(tmpdir(), "feedtest-"));
  const app = await startApp(0, dir);
  const url = `http://127.0.0.1:${app.port}`;
  base++;
  return {
    app,
    url,
    dir,
    get: (p: string) => fetch(url + p),
    post: (p: string, o: unknown) =>
      fetch(url + p, { method: "POST", headers: { "content-type": "application/json" }, body: typeof o === "string" ? o : JSON.stringify(o) }),
    raw: (method: string, p: string, body?: string) => fetch(url + p, { method, body }),
  };
}

function cleanup(t: { after: (fn: () => void) => void }, h: { app: App; dir: string }): void {
  t.after(() => {
    void h.app.close();
    rmSync(h.dir, { recursive: true, force: true });
  });
}

test("put, since, numbering, last", async () => {
  const h = await fresh();
  cleanup(test, h);
  const r1 = await h.post("/put", { id: "a", data: "hello", key: "k1" });
  assert.equal(r1.status, 200);
  assert.deepEqual(await r1.json() as any, { n: 1 });
  const r2 = await h.post("/put", { id: "b", data: "", key: "k2" });
  assert.deepEqual(await r2.json() as any, { n: 2 });

  const s = await (await h.get("/since?n=0")).json() as any;
  assert.equal(s.last, 2);
  assert.equal(s.changes.length, 2);
  assert.deepEqual(s.changes[0], { n: 1, id: "a", op: "put", data: "hello" });
  assert.deepEqual(s.changes[1], { n: 2, id: "b", op: "put", data: "" });

  const s2 = await (await h.get("/since?n=2")).json() as any;
  assert.deepEqual(s2, { changes: [], last: 2 });
});

test("empty feed", async () => {
  const h = await fresh();
  cleanup(test, h);
  const s = await (await h.get("/since?n=0")).json() as any;
  assert.deepEqual(s, { changes: [], last: 0 });
});

test("remove: op, no data, 404, id not live", async () => {
  const h = await fresh();
  cleanup(test, h);
  await h.post("/put", { id: "x", data: "d", key: "kp" });
  const rm = await h.post("/remove", { id: "x", key: "kr" });
  assert.equal(rm.status, 200);
  assert.deepEqual(await rm.json() as any, { n: 2 });
  const s = await (await h.get("/since?n=0")).json() as any;
  assert.deepEqual(s.changes[1], { n: 2, id: "x", op: "remove" });
  assert.ok(!("data" in s.changes[1]));
  // removing again: id not live
  const rm2 = await h.post("/remove", { id: "x", key: "kr9" });
  assert.equal(rm2.status, 404);
  const s2 = await (await h.get("/since?n=0")).json() as any;
  assert.equal(s2.last, 2);
});

test("404 remove does not use up the key", async () => {
  const h = await fresh();
  cleanup(test, h);
  const r = await h.post("/remove", { id: "ghost", key: "kk" });
  assert.equal(r.status, 404);
  await h.post("/put", { id: "ghost", data: "v", key: "kput" });
  const r2 = await h.post("/remove", { id: "ghost", key: "kk" });
  assert.equal(r2.status, 200);
  assert.deepEqual(await r2.json() as any, { n: 2 });
  // key now consumed: same key, same request returns the first answer's n
  const r3 = await h.post("/remove", { id: "ghost", key: "kk" });
  assert.equal(r3.status, 200);
  assert.deepEqual(await r3.json() as any, { n: 2 });
});

test("key idempotency and 409", async () => {
  const h = await fresh();
  cleanup(test, h);
  const a = await (await h.post("/put", { id: "a", data: "v", key: "K" })).json() as any;
  assert.deepEqual(a, { n: 1 });
  const b = await (await h.post("/put", { id: "a", data: "v", key: "K" })).json() as any;
  assert.deepEqual(b, { n: 1 }); // same answer, adds nothing
  const s = await (await h.get("/since?n=0")).json() as any;
  assert.equal(s.last, 1);
  const c = await h.post("/put", { id: "a", data: "other", key: "K" });
  assert.equal(c.status, 409);
  const d = await h.post("/put", { id: "zzz", data: "v", key: "K" });
  assert.equal(d.status, 409);
  const e = await h.post("/remove", { id: "a", key: "K" });
  assert.equal(e.status, 409); // remove is a different request for key K
  const s2 = await (await h.get("/since?n=0")).json() as any;
  assert.equal(s2.last, 1);
});

test("since: limit, 410, param validation", async () => {
  const h = await fresh();
  cleanup(test, h);
  for (let i = 1; i <= 5; i++) await h.post("/put", { id: "i" + i, data: "d", key: "k" + i });
  const s = await (await h.get("/since?n=0&limit=2")).json() as any;
  assert.equal(s.changes.length, 2);
  assert.equal(s.last, 5);
  const s2 = await (await h.get("/since?n=4&limit=1000")).json() as any;
  assert.equal(s2.changes.length, 1);
  assert.equal(s2.changes[0].n, 5);

  const bad = await h.get("/since?n=6");
  assert.equal(bad.status, 410);

  assert.equal((await h.get("/since")).status, 400); // n required
  assert.equal((await h.get("/since?n=-1")).status, 400);
  assert.equal((await h.get("/since?n=x")).status, 400);
  assert.equal((await h.get("/since?n=1.5")).status, 400);
  assert.equal((await h.get("/since?n=0&limit=0")).status, 400);
  assert.equal((await h.get("/since?n=0&limit=1001")).status, 400);
  assert.equal((await h.get("/since?n=0&limit=abc")).status, 400);
  assert.equal((await h.get("/since?n=0&wait_ms=30001")).status, 400);
  assert.equal((await h.get("/since?n=0&wait_ms=30000")).status, 200);
});

test("put/remove validation: 400 and 413", async () => {
  const h = await fresh();
  cleanup(test, h);
  assert.equal((await h.post("/put", { id: "", data: "d", key: "k" })).status, 400);
  assert.equal((await h.post("/put", { id: "a", data: "d" })).status, 400); // no key
  assert.equal((await h.post("/put", { id: "a", key: "k" })).status, 400); // no data
  assert.equal((await h.post("/put", { id: "x".repeat(201), data: "d", key: "k" })).status, 400);
  assert.equal((await h.post("/put", { id: "a", data: "d", key: "x".repeat(201) })).status, 400);
  assert.equal((await h.post("/put", { id: 5, data: "d", key: "k" })).status, 400);
  assert.equal((await h.post("/put", "not json")).status, 400);
  assert.equal((await h.post("/put", [1, 2])).status, 400);
  assert.equal((await h.post("/put", { id: "a", data: "y".repeat(32769), key: "k" })).status, 413);
  assert.equal((await h.post("/put", { id: "a", data: "y".repeat(32768), key: "k" })).status, 200);
  assert.equal((await h.post("/remove", { id: "a" })).status, 400);
  const s = await (await h.get("/since?n=0")).json() as any;
  assert.equal(s.last, 1); // only the one 200 landed
});

test("routing: 404 unknown, 405 wrong method", async () => {
  const h = await fresh();
  cleanup(test, h);
  assert.equal((await h.get("/nope")).status, 404);
  assert.equal((await h.post("/nope", {})).status, 404);
  assert.equal((await h.get("/put")).status, 405);
  assert.equal((await h.get("/remove")).status, 405);
  assert.equal((await h.raw("POST", "/since")).status, 405);
  assert.equal((await h.raw("DELETE", "/put")).status, 405);
  assert.equal((await h.raw("PUT", "/since?n=0")).status, 405);
});

test("long poll: waits, wakes on put, times out", async () => {
  const h = await fresh();
  cleanup(test, h);
  await h.post("/put", { id: "a", data: "v", key: "k1" });

  const t0 = Date.now();
  const p = h.get("/since?n=1&wait_ms=5000");
  await new Promise((r) => setTimeout(r, 150));
  setTimeout(() => void h.post("/put", { id: "b", data: "v", key: "k2" }), 50);
  const s = await (await p).json() as any;
  const dt = Date.now() - t0;
  assert.ok(dt < 3000, "should wake early, took " + dt + "ms");
  assert.equal(s.changes.length, 1);
  assert.equal(s.changes[0].n, 2);

  const t1 = Date.now();
  const s2 = await (await h.get("/since?n=2&wait_ms=300")).json() as any;
  const dt2 = Date.now() - t1;
  assert.ok(dt2 >= 250, "should wait near the timeout, took " + dt2 + "ms");
  assert.deepEqual(s2, { changes: [], last: 2 });
});

test("many concurrent readers, 150 long polls", async () => {
  const h = await fresh();
  cleanup(test, h);
  await h.post("/put", { id: "a", data: "v", key: "k0" });
  const readers: Promise<Response>[] = [];
  for (let i = 0; i < 150; i++) readers.push(h.get("/since?n=1&wait_ms=4000"));
  setTimeout(() => void h.post("/put", { id: "b", data: "v", key: "k1" }), 30);
  const results = await Promise.all(readers.map(async (r) => await (await r).json() as any));
  assert.equal(results.filter((s) => s.changes.length === 1 && s.changes[0].n === 2).length, 150);
});

test("concurrent writers with 16 writers", async () => {
  const h = await fresh();
  cleanup(test, h);
  const N = 400;
  const writes: Promise<Response>[] = [];
  for (let i = 0; i < N; i++) {
    writes.push(h.post("/put", { id: "id" + (i % 7), data: "d" + i, key: "key" + i }));
  }
  const ns: number[] = [];
  for (const w of writes) {
    const r = await w;
    assert.equal(r.status, 200);
    ns.push((await r.json() as any).n);
  }
  const sorted = ns.slice().sort((a, b) => a - b);
  for (let i = 0; i < N; i++) assert.equal(sorted[i], i + 1); // no gaps, no reuse
  const s = await (await h.get("/since?n=0&limit=1000")).json() as any;
  assert.equal(s.last, N);
  assert.equal(new Set(s.changes.map((c: { n: number }) => c.n)).size, N);
});

test("same key in a race is answered once", async () => {
  const h = await fresh();
  cleanup(test, h);
  const rs = await Promise.all(
    Array.from({ length: 20 }, () => h.post("/put", { id: "race", data: "v", key: "samekey" })),
  );
  const ns = new Set<number>();
  for (const r of rs) {
    assert.equal(r.status, 200);
    ns.add((await r.json() as any).n);
  }
  assert.equal(ns.size, 1);
  const s = await (await h.get("/since?n=0")).json() as any;
  assert.equal(s.last, 1);
});

test("unicode data survives", async () => {
  const h = await fresh();
  cleanup(test, h);
  const weird = "emoji 🎉 line\nbreak tab\t quote\" back\\ nul\u0000 nulE";
  await h.post("/put", { id: "uí😀", data: weird, key: "k😀" });
  const s = await (await h.get("/since?n=0")).json() as any;
  assert.deepEqual(s.changes[0], { n: 1, id: "uí😀", op: "put", data: weird });
  // retry with the NUL-laden key
  const r = await h.post("/put", { id: "uí😀", data: weird, key: "k😀" });
  assert.equal(r.status, 200);
  assert.deepEqual(await r.json() as any, { n: 1 });
});
