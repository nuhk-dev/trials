import { test } from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import { startApp, stopApp, req, makeSeg, segPath, waitUntil, exists, freeBytesOf, type App } from "./testutil.ts";

const MIN = 60_000;
const HOUR = 3_600_000;

test("age: old segment deleted, held one kept, status counts", async () => {
  const app = await startApp();
  try {
    const now = Date.now();
    app.setClock(now);
    // max huge at first so the status check cannot race the age pass
    await req(app, "PUT", "/policy", { reserve: 0, cameras: { "*": { min: 0, max: 86_400 } } });
    // both would end way past max(30 s); only `held` overlaps the hold
    const old = makeSeg(app.video, "cam1", now - 120_000, 60_000); // [now-120 s, now-60 s)
    const held = makeSeg(app.video, "cam1", now - 500_000, 60_000); // [now-500 s, now-440 s)
    const r = await req(app, "PUT", "/hold", { id: "keep", camera: "cam1", from: now - 501_000, to: now - 439_000 });
    assert.equal(r.code, 200);
    // status is allowed to be up to 3 s old, so poll until it lists both files
    let s: { code: number; json: any } = { code: 0, json: {} };
    for (let i = 0; i < 40; i++) {
      s = await req(app, "GET", "/status");
      if (s.json.segments === 2) break;
      await new Promise((r2) => setTimeout(r2, 100));
    }
    assert.equal(s.json.segments, 2);
    assert.equal(s.json.bytes, 128);
    assert.equal(s.json.held, 1);
    // now max=0: both are past max, only the unheld one may go
    await req(app, "PUT", "/policy", { reserve: 0, cameras: { "*": { min: 0, max: 0 } } });
    assert.equal(await waitUntil(() => !exists(old)), true, "old segment should be deleted within 3 s");
    await new Promise((r2) => setTimeout(r2, 1000)); // grace for a buggy over-delete
    assert.ok(exists(held), "held segment must never be deleted");
  } finally {
    await stopApp(app);
  }
});

// Free-space measurements on a shared machine can move a few MB, so the
// margins below are large: one 32 MB delete must cross the boundary with
// 16 MB of slack in both directions.
const BIG = 32 * 1024 * 1024;

test("space: oldest deleted first, stops at the reserve", async () => {
  const app = await startApp();
  try {
    const now = Date.now();
    app.setClock(now);
    const old = makeSeg(app.video, "c1", now - 2 * HOUR, 60_000, BIG); // oldest, deletable
    const fresh = makeSeg(app.video, "c2", now - 1 * HOUR, 60_000, BIG); // newer, must stay
    const free0 = freeBytesOf(app.video);
    await req(app, "PUT", "/policy", { reserve: free0 + 20_000_000, cameras: { "*": { min: 0, max: 86_400 } } });
    assert.equal(await waitUntil(() => !exists(old)), true, "oldest segment (other camera) deleted");
    await new Promise((r2) => setTimeout(r2, 800));
    assert.ok(exists(fresh), "stop deleting once the reserve is met");
  } finally {
    await stopApp(app);
  }
});

test("space: held segment kept when the reserve can never be reached", async () => {
  const app = await startApp();
  try {
    const now = Date.now();
    app.setClock(now);
    const a = makeSeg(app.video, "c2", now - 3 * HOUR, 60_000, 1024);
    const held = makeSeg(app.video, "c1", now - 4 * HOUR, 60_000, 1024); // oldest, held
    await req(app, "PUT", "/hold", { id: "h1", camera: "c1", from: now - 5 * HOUR, to: now - 3 * HOUR + 1 });
    const free0 = freeBytesOf(app.video);
    await req(app, "PUT", "/policy", { reserve: free0 + 1_000_000_000_000, cameras: { "*": { min: 0, max: 86_400 } } });
    assert.equal(await waitUntil(() => !exists(a)), true, "unheld deleted even though reserve is unreachable");
    await new Promise((r2) => setTimeout(r2, 800));
    assert.ok(exists(held), "held kept even when free can never reach the reserve");
  } finally {
    await stopApp(app);
  }
});

test("space: segments inside min are deleted once the older group runs out", async () => {
  const app = await startApp();
  try {
    const now = Date.now();
    app.setClock(now);
    const pastMin = makeSeg(app.video, "c1", now - 2 * HOUR, 60_000, BIG); // ended long ago
    const insideMin = makeSeg(app.video, "c2", now - 4 * MIN, 60_000, BIG); // ended 3 min ago, min 20 min
    const free0 = freeBytesOf(app.video);
    // both must go (64 MB freed) to cover 40 MB of reserve: the second comes
    // from the "rest", which rule 2 only allows when the first group is empty
    await req(app, "PUT", "/policy", { reserve: free0 + 52_000_000, cameras: { "*": { min: 1200, max: 86_400 } } });
    assert.equal(await waitUntil(() => !exists(pastMin) && !exists(insideMin)), true, "g1 then g2 deleted");
  } finally {
    await stopApp(app);
  }
});

test("rule 5: an undeletable file does not stop the others", (t) => {
  if (typeof process.getuid === "function" && process.getuid() === 0) {
    t.skip("running as root: unlink cannot be blocked");
    return;
  }
  return (async () => {
    const app = await startApp();
    try {
      const now = Date.now();
      app.setClock(now);
      const blocked = makeSeg(app.video, "block", now - 4 * HOUR, 60_000); // oldest
      const mid = makeSeg(app.video, "block2", now - 3 * HOUR, 60_000); // also fails
      const good = makeSeg(app.video, "ok", now - 2 * HOUR, 60_000); // deletable
      fs.chmodSync(path.join(app.video, "block"), 0o555);
      fs.chmodSync(path.join(app.video, "block2"), 0o555);
      const free0 = freeBytesOf(app.video);
      await req(app, "PUT", "/policy", { reserve: free0 + 1_000_000_000_000, cameras: { "*": { min: 0, max: 86_400 } } });
      assert.equal(await waitUntil(() => !exists(good)), true, "deleting continued past the failures");
      await new Promise((r2) => setTimeout(r2, 800));
      assert.ok(exists(blocked), "the protected files were only attempted, not removed");
      assert.ok(exists(mid));
    } finally {
      try {
        fs.chmodSync(path.join(app.video, "block"), 0o755);
        fs.chmodSync(path.join(app.video, "block2"), 0o755);
      } catch {
        /* ignore */
      }
      await stopApp(app);
    }
  })();
});

test("clock unreadable: nothing deleted for age; works again when clock heals", async () => {
  const app = await startApp();
  try {
    const now = Date.now();
    fs.writeFileSync(app.clockFile, "not a number");
    await req(app, "PUT", "/policy", { reserve: 0, cameras: { "*": { min: 0, max: 0 } } });
    const seg = makeSeg(app.video, "cam1", now - 3600_000, 60_000);
    await new Promise((r) => setTimeout(r, 3600));
    assert.ok(exists(seg), "no age deletion with an unreadable clock");
    app.setClock(now);
    assert.equal(await waitUntil(() => !exists(seg)), true, "deletion resumes once the clock reads");
  } finally {
    await stopApp(app);
  }
});

test("clock cap: time never beyond newest end + 10 min", async () => {
  const app = await startApp();
  try {
    const now = Date.now();
    app.setClock(now);
    // A ended 15 min ago, B ends now; max 14 min. Clock runs 3 h ahead.
    const a = makeSeg(app.video, "camx", now - 16 * MIN, 60_000);
    const b = makeSeg(app.video, "camx", now - 60_000, 60_000);
    await req(app, "PUT", "/policy", { reserve: 0, cameras: { "*": { min: 0, max: 14 * 60 } } });
    app.setClock(now + 3 * HOUR);
    // uncapped clock would delete B (age 3 h > 14 min); capped age of B is 10 min < 14 min
    assert.equal(await waitUntil(() => !exists(a)), true, "A (capped age 25 min > 14) deleted");
    await new Promise((r) => setTimeout(r, 1000));
    assert.ok(exists(b), "B inside the 10-minute cap must survive");
  } finally {
    await stopApp(app);
  }
});

test("non-segments are never touched, even with max=0 and an unreachable reserve", async () => {
  const app = await startApp();
  try {
    const now = Date.now();
    app.setClock(now);
    const cdir = path.join(app.video, "cam1");
    fs.mkdirSync(cdir, { recursive: true });
    const victim = makeSeg(app.video, "cam1", now - 3600_000, 60_000);
    const junk: string[] = [];
    junk.push(path.join(cdir, "x.mp4"));
    junk.push(path.join(cdir, "123-100.mp4"));
    junk.push(path.join(cdir, "1700000000000-0.mp4")); // length 0
    junk.push(path.join(cdir, "1700000000000-60001.mp4")); // length too big
    junk.push(path.join(cdir, "1700000000000-0100.mp4")); // leading zero
    junk.push(path.join(cdir, "notes.tmp"));
    fs.writeFileSync(junk[0], "x");
    for (const j of junk.slice(1)) fs.writeFileSync(j, "x");
    // deeper file with a valid segment name: not a segment
    const deep = path.join(cdir, "sub", `${now - 1000}-100.mp4`);
    fs.mkdirSync(path.dirname(deep), { recursive: true });
    fs.writeFileSync(deep, "x");
    junk.push(deep);
    // link whose target lives outside the video dir (one with a plain name,
    // one with a name that looks like a segment)
    const target = path.join(app.root, "hidden-real.mp4");
    fs.writeFileSync(target, "keep me");
    const link = path.join(cdir, `${now - 1000}-100.mp4.link`);
    fs.symlinkSync(target, link);
    const link2 = path.join(cdir, `${now - 1000}-200.mp4`);
    fs.symlinkSync(target, link2);
    junk.push(link2);
    // camera dir that is a symlink: never entered, never deleted
    const hiddenDir = path.join(app.root, "hidden");
    fs.mkdirSync(hiddenDir);
    const hiddenSeg = path.join(hiddenDir, `${now - 1000}-100.mp4`);
    fs.writeFileSync(hiddenSeg, "keep me");
    fs.symlinkSync(hiddenDir, path.join(app.video, "caml"));
    // a stray valid-looking name directly in the video dir: not <camera>/<file>
    const stray = path.join(app.video, `${now - 1000}-100.mp4`);
    fs.writeFileSync(stray, "x");

    const free0 = freeBytesOf(app.video);
    await req(app, "PUT", "/policy", { reserve: free0 + 1_000_000_000_000, cameras: { "*": { min: 0, max: 0 } } });
    assert.equal(await waitUntil(() => !exists(victim)), true, "the only real segment is deleted");
    await new Promise((r) => setTimeout(r, 800));
    for (const j of junk) assert.ok(exists(j), `kept: ${j}`);
    assert.ok(exists(link));
    assert.ok(exists(target), "symlink target not followed");
    assert.ok(exists(path.join(app.video, "caml")), "symlinked camera dir kept");
    assert.ok(exists(hiddenSeg), "nothing inside a symlinked camera touched");
    assert.ok(exists(stray));
  } finally {
    await stopApp(app);
  }
});
