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
    await req(app, "PUT", "/policy", { reserve: 0, cameras: { "*": { min: 0, max: 30 } } });
    // ended 60 s ago > max(30 s) -> must go; same for the held one
    const old = makeSeg(app.video, "cam1", now - 120_000, 60_000);
    const held = makeSeg(app.video, "cam1", now - 120_000, 59_000);
    const r = await req(app, "PUT", "/hold", { id: "keep", camera: "cam1", from: now - 130_000, to: now });
    assert.equal(r.code, 200);
    const s = await req(app, "GET", "/status");
    assert.equal(s.json.segments, 2);
    assert.equal(s.json.bytes, 128);
    assert.equal(s.json.held, 1);
    assert.equal(await waitUntil(() => !exists(old)), true, "old segment should be deleted within 3 s");
    await new Promise((r2) => setTimeout(r2, 1000)); // grace for a buggy over-delete
    assert.ok(exists(held), "held segment must never be deleted");
  } finally {
    await stopApp(app);
  }
});

test("space: oldest first across cameras, stops at reserve, min respected, held kept", async () => {
  const app = await startApp();
  try {
    const now = Date.now();
    app.setClock(now);
    const SIZE = 4 * 1024 * 1024;
    const s0 = makeSeg(app.video, "c1", now - 4 * HOUR, 60_000, SIZE); // oldest
    const s1 = makeSeg(app.video, "c2", now - 3 * HOUR, 60_000, SIZE);
    const s2 = makeSeg(app.video, "c1", now - 2 * HOUR, 60_000, SIZE);
    const s3 = makeSeg(app.video, "c2", now - 1 * HOUR, 60_000, SIZE);
    const free0 = freeBytesOf(app.video);
    // max 24 h so this test only exercises the space rule
    await req(app, "PUT", "/policy", { reserve: free0 + 6_000_000, cameras: { "*": { min: 0, max: 86_400 } } });
    // needs ~2.6 MB: delete s0 (~2 MB, not enough) then s1 (~4 MB, enough); stop before s2
    assert.equal(await waitUntil(() => !exists(s0) && !exists(s1)), true, "two oldest deleted");
    assert.ok(exists(s2), "stop deleting once reserve is met");
    assert.ok(exists(s3));
    // held segment survives a reserve nobody can reach
    const h = makeSeg(app.video, "c1", now - 5 * HOUR, 60_000, SIZE); // oldest, but held
    await req(app, "PUT", "/hold", { id: "h1", camera: "c1", from: now - 6 * HOUR, to: now - 4 * HOUR });
    await req(app, "PUT", "/policy", { reserve: free0 + 1_000_000_000_000, cameras: { "*": { min: 0, max: 86_400 } } });
    assert.equal(await waitUntil(() => !exists(s2) && !exists(s3) && !exists(s0)), true, "everything free deleted");
    await new Promise((r2) => setTimeout(r2, 800));
    assert.ok(exists(h), "held kept even when the disk cannot reach the reserve");
  } finally {
    await stopApp(app);
  }
});

test("space: min group first, then the rest", async () => {
  const app = await startApp();
  try {
    const now = Date.now();
    app.setClock(now);
    const SIZE = 4 * 1024 * 1024;
    const a0 = makeSeg(app.video, "c1", now - 2 * HOUR, 60_000, SIZE); // ended long ago: past min
    const a1 = makeSeg(app.video, "c2", now - 1 * HOUR, 60_000, SIZE); // past min, newer
    const b0 = makeSeg(app.video, "c1", now - 5 * MIN, 60_000, SIZE); // inside min, oldest start of g2
    const b1 = makeSeg(app.video, "c2", now - 4 * MIN, 60_000, SIZE); // inside min
    const free0 = freeBytesOf(app.video);
    // need ~11 MB freed: g1 (a0,a1) run out at ~8 MB, then g2 starts at b0
    await req(app, "PUT", "/policy", { reserve: free0 + 11_000_000, cameras: { "*": { min: 1200, max: 86_400 } } });
    assert.equal(await waitUntil(() => !exists(a0) && !exists(a1) && !exists(b0)), true, "g1 first, then g2 oldest-first");
    await new Promise((r2) => setTimeout(r2, 800));
    assert.ok(exists(b1), "stop at reserve: newest of g2 kept");
  } finally {
    await stopApp(app);
  }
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
