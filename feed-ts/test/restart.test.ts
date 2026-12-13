// Spawns the real entry point (node app.ts) as a child, kills it without warning
// (like a power cut), restarts it on the same folder and checks durability.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { mkdtempSync, rmSync, readFileSync, writeFileSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const APP = join(dirname(fileURLToPath(import.meta.url)), "..", "app.ts");

class Server {
  dir: string;
  port: number;
  child: ChildProcess | null = null;
  constructor(dir: string, port: number) {
    this.dir = dir;
    this.port = port;
  }
  get url(): string {
    return `http://127.0.0.1:${this.port}`;
  }
  async start(): Promise<void> {
    this.child = spawn(process.execPath, [APP], {
      env: { ...process.env, PORT: String(this.port), DATA_DIR: this.dir },
      stdio: ["ignore", "pipe", "pipe"],
    });
    const deadline = Date.now() + 10000;
    for (;;) {
      try {
        const r = await fetch(this.url + "/since?n=0", { signal: AbortSignal.timeout(1000) });
        if (r.status === 200) return;
      } catch {
        /* not up yet */
      }
      if (Date.now() > deadline) throw new Error("server did not come up");
      await new Promise((r) => setTimeout(r, 100));
    }
  }
  async post(p: string, o: unknown): Promise<Response> {
    return fetch(this.url + p, { method: "POST", body: JSON.stringify(o) });
  }
  async get(p: string): Promise<Response> {
    return fetch(this.url + p);
  }
  killNow(): void {
    this.child?.kill("SIGKILL"); // like the power being cut
    this.child = null;
  }
  cleanup(): void {
    this.killNow();
    rmSync(this.dir, { recursive: true, force: true });
  }
}

async function postOk(s: Server, o: unknown): Promise<number> {
  const r = await s.post("/put", o);
  assert.equal(r.status, 200);
  return (await r.json() as any).n;
}

test("survives SIGKILL: numbering, keys, live ids, reader monotonicity", async () => {
  const dir = mkdtempSync(join(tmpdir(), "feedkill-"));
  const s = new Server(dir, 39111);
  try {
    await s.start();
    assert.equal(await postOk(s, { id: "a", data: "one", key: "K1" }), 1);
    assert.equal(await postOk(s, { id: "b", data: "two", key: "K2" }), 2);
    assert.equal((await s.post("/remove", { id: "a", key: "K3" })).status, 200);
    s.killNow();

    await s.start(); // same folder, fresh process
    const s1 = await (await s.get("/since?n=0")).json() as any;
    assert.equal(s1.last, 3);
    assert.deepEqual(s1.changes[0], { n: 1, id: "a", op: "put", data: "one" });
    assert.deepEqual(s1.changes[2], { n: 3, id: "a", op: "remove" });

    // keys survive restarts
    const retry = await s.post("/put", { id: "a", data: "one", key: "K1" });
    assert.equal(retry.status, 200);
    assert.deepEqual(await retry.json() as any, { n: 1 });
    const clash = await s.post("/put", { id: "a", data: "changed", key: "K1" });
    assert.equal(clash.status, 409);

    // live set rebuilt: "a" was removed, "b" is live
    assert.equal((await s.post("/remove", { id: "a", key: "K4" })).status, 404);
    const rmB = await s.post("/remove", { id: "b", key: "K5" });
    assert.equal(rmB.status, 200);

    // numbering continues with no gaps
    assert.equal(await postOk(s, { id: "c", data: "x", key: "K6" }), 5);

    // 410 across restart
    assert.equal((await s.get("/since?n=6")).status, 410);
  } finally {
    s.cleanup();
  }
});

test("torn last record is dropped, numbers keep going", async () => {
  const dir = mkdtempSync(join(tmpdir(), "feedtorn-"));
  const s = new Server(dir, 39112);
  try {
    await s.start();
    assert.equal(await postOk(s, { id: "a", data: "one", key: "K1" }), 1);
    s.killNow();
    // simulate a half-written record: append garbage to every file, then restart
    for (const [f, junk] of [
      ["feed.log", '{"n":2,"id":"a","op":"put","data":"trun'],
      ["keys.bin", Buffer.from([1, 2, 3, 4, 5]).toString("latin1")],
      ["live.bin", Buffer.from([9, 9]).toString("latin1")],
    ] as const) {
      writeFileSync(join(dir, f), Buffer.concat([readFileSync(join(dir, f)), Buffer.from(junk, "latin1")], ));
    }
    await s.start();
    const s1 = await (await s.get("/since?n=0")).json() as any;
    assert.equal(s1.last, 1);
    assert.deepEqual(s1.changes[0], { n: 1, id: "a", op: "put", data: "one" });
    assert.equal(await postOk(s, { id: "z", data: "next", key: "K2" }), 2);
    const s2 = await (await s.get("/since?n=1")).json() as any;
    assert.equal(s2.changes.length, 1);
    assert.equal(s2.changes[0].n, 2);
  } finally {
    s.cleanup();
  }
});

test("restart is quick and only writes inside DATA_DIR", async () => {
  const dir = mkdtempSync(join(tmpdir(), "feeddir-"));
  const s = new Server(dir, 39113);
  try {
    const t0 = Date.now();
    await s.start();
    assert.ok(Date.now() - t0 < 10000);
    await postOk(s, { id: "a", data: "x", key: "k" });
    s.killNow();
    const t1 = Date.now();
    await s.start();
    assert.ok(Date.now() - t1 < 10000, "restart must accept connections within 10s");
    const files = readdirSync(dir).sort();
    assert.deepEqual(files, ["feed.log", "keys.bin", "live.bin"]);
  } finally {
    s.cleanup();
  }
});
