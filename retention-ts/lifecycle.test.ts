import { test } from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import { startApp, stopApp, req, makeSeg, waitUntil, exists, type App } from "./testutil.ts";

const HOUR = 3_600_000;

function stateFile(app: App): string {
  return path.join(app.stateDir, "state.json");
}

async function bootPolicy(app: App): Promise<void> {
  const r = await req(app, "PUT", "/policy", { reserve: 0, cameras: { "*": { min: 0, max: 3600 } } });
  assert.equal(r.code, 200);
}

test("damaged records: stopped, changes 503, file untouched, nothing deleted", async () => {
  const app = await startApp();
  try {
    await bootPolicy(app);
    await req(app, "PUT", "/hold", { id: "k1", camera: "cam1", from: 0, to: 10 });
  } finally {
    await stopApp(app);
  }
  // one changed byte, inside valid JSON (a digit of the reserve)
  const f = stateFile(app);
  const raw = fs.readFileSync(f, "utf8");
  const at = raw.indexOf('"reserve":0');
  assert.ok(at >= 0);
  fs.writeFileSync(f, raw.slice(0, at + 10) + "9" + raw.slice(at + 11));

  const app2 = await startApp(app.root);
  try {
    app2.setClock(Date.now());
    const now = Date.now();
    const seg = makeSeg(app2.video, "cam1", now - HOUR, 60_000);
    const s = await req(app2, "GET", "/status");
    assert.equal(s.code, 200);
    assert.equal(s.json.state, "stopped");
    assert.equal((await req(app2, "GET", "/holds")).code, 200);
    assert.equal((await req(app2, "PUT", "/policy", { reserve: 0, cameras: { "*": { min: 0, max: 1 } } })).code, 503);
    assert.equal((await req(app2, "PUT", "/hold", { id: "k2", camera: "cam1", from: 0, to: 10 })).code, 503);
    assert.equal((await req(app2, "DELETE", "/hold/k1")).code, 503);
    assert.deepEqual(fs.readFileSync(f, "utf8"), raw.slice(0, at + 10) + "9" + raw.slice(at + 11));
    await new Promise((r) => setTimeout(r, 3600));
    assert.ok(exists(seg), "nothing is deleted while damaged");
  } finally {
    await stopApp(app2);
  }
});

test("emptied and truncated state files are damaged too", async () => {
  const app = await startApp();
  try {
    await bootPolicy(app);
  } finally {
    await stopApp(app);
  }
  const f = stateFile(app);
  fs.writeFileSync(f, "");
  let app2 = await startApp(app.root);
  try {
    assert.equal((await req(app2, "GET", "/status")).json.state, "stopped");
    assert.equal((await req(app2, "PUT", "/policy", { reserve: 0, cameras: { "*": { min: 0, max: 1 } } })).code, 503);
  } finally {
    await stopApp(app2);
  }
  // valid body but the checksum line is missing from the end
  fs.writeFileSync(f, JSON.stringify({ policy: { reserve: 0, cameras: { "*": { min: 0, max: 1 } } }, holds: [] }) + "\n");
  app2 = await startApp(app.root);
  try {
    assert.equal((await req(app2, "GET", "/status")).json.state, "stopped");
    assert.equal((await req(app2, "DELETE", "/hold/x")).code, 503);
  } finally {
    await stopApp(app2);
  }
});

test("policy and holds survive a kill and keep protecting after restart", async () => {
  const app = await startApp();
  const now = Date.now();
  app.setClock(now);
  try {
    await req(app, "PUT", "/policy", { reserve: 0, cameras: { "*": { min: 0, max: 0 } } }); // age out everything
    const r = await req(app, "PUT", "/hold", { id: "keep", camera: "cam1", from: now - 10 * HOUR, to: now });
    assert.equal(r.code, 200);
    const plain = makeSeg(app.video, "cam1", now - 12 * HOUR, 60_000); // outside the hold
    const held = makeSeg(app.video, "cam1", now - HOUR, 59_000);
    assert.equal(await waitUntil(() => !exists(plain)), true);
    assert.ok(exists(held));
  } finally {
    await stopApp(app); // SIGKILL
  }
  const app2 = await startApp(app.root);
  try {
    app2.setClock(Date.now());
    const s = await req(app2, "GET", "/status");
    assert.equal(s.code, 200);
    assert.equal(s.json.state, "ok"); // policy loaded, not damaged
    const l = await req(app2, "GET", "/holds");
    assert.deepEqual(l.json.holds.map((h: any) => h.id), ["keep"]);
    const held = segPathOf(app2.video, 59_000);
    assert.ok(exists(held), "held segment survived the restart and still is protected");
    const plain2 = makeSeg(app2.video, "cam1", Date.now() - 12 * HOUR, 60_000); // outside the hold
    assert.equal(await waitUntil(() => !exists(plain2)), true, "deleting works again after restart");
    await new Promise((r) => setTimeout(r, 800));
    assert.ok(exists(held));
  } finally {
    await stopApp(app2);
  }
});

function segPathOf(video: string, length: number): string {
  // the held segment was written with start = firstNow - HOUR, length 59000;
  // recompute the exact name from the directory listing
  const dir = path.join(video, "cam1");
  for (const n of fs.readdirSync(dir)) {
    if (n.endsWith(`-${length}.mp4`)) return path.join(dir, n);
  }
  return path.join(dir, `missing-${length}.mp4`);
}

test("state disk unwritable: change is 507, nothing changes, works again later", (t) => {
  if (typeof process.getuid === "function" && process.getuid() === 0) {
    t.skip("running as root: chmod cannot block writes");
    return;
  }
  return (async () => {
    const app = await startApp();
    try {
      // max 60 s: with the clock cap the "old" segment below ends up exactly
      // 10 min old, which must still be past the max
      assert.equal((await req(app, "PUT", "/policy", { reserve: 0, cameras: { "*": { min: 0, max: 60 } } })).code, 200);
      fs.chmodSync(app.stateDir, 0o555); // read+execute only: nothing can be created
      const now = Date.now();
      app.setClock(now);
      assert.equal((await req(app, "PUT", "/hold", { id: "z", camera: "cam1", from: 0, to: 10 })).code, 507);
      assert.deepEqual((await req(app, "GET", "/holds")).json.holds, []);
      assert.equal((await req(app, "PUT", "/policy", { reserve: 123, cameras: { "*": { min: 0, max: 1 } } })).code, 507);
      // deleting carries on even while changes fail
      const old = makeSeg(app.video, "cam1", now - 2 * HOUR, 60_000); // past the loaded max=3600
      await req(app, "PUT", "/policy", { reserve: 0, cameras: { "*": { min: 0, max: 1 } } }); // still 507
      assert.equal(await waitUntil(() => !exists(old)), true, "deletion continues");
      fs.chmodSync(app.stateDir, 0o755); // space returns
      assert.equal((await req(app, "PUT", "/hold", { id: "z", camera: "cam1", from: 0, to: 10 })).code, 200);
      assert.deepEqual((await req(app, "GET", "/holds")).json.holds.map((h: any) => h.id), ["z"]);
    } finally {
      try {
        fs.chmodSync(app.stateDir, 0o755);
      } catch {
        /* ignore */
      }
      await stopApp(app);
    }
  })();
});

test("an unreadable state file is damage, not 'fresh'", async () => {
  const app = await startApp();
  try {
    await bootPolicy(app);
  } finally {
    await stopApp(app);
  }
  const f = stateFile(app);
  fs.rmSync(f);
  fs.mkdirSync(f); // now reading it fails
  const app2 = await startApp(app.root);
  try {
    // readFileSync throws EISDIR -> treated as damaged
    assert.equal((await req(app2, "GET", "/status")).json.state, "stopped");
    assert.equal((await req(app2, "PUT", "/policy", { reserve: 0, cameras: { "*": { min: 0, max: 1 } } })).code, 503);
  } finally {
    await stopApp(app2);
  }
});
