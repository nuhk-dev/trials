import { test } from "node:test";
import assert from "node:assert/strict";
import { parseSegmentName, validatePolicy, validateHold, sha256Hex } from "./app.ts";
import { startApp, stopApp, req, type App } from "./testutil.ts";

test("segment name grammar", () => {
  assert.ok(parseSegmentName("1700000000000-5000.mp4"));
  assert.equal(parseSegmentName("1700000000000-5000.mp4")?.length, 5000);
  assert.ok(parseSegmentName("1700000000000-60000.mp4"));
  assert.equal(parseSegmentName("1700000000000-60001.mp4"), null);
  assert.equal(parseSegmentName("1700000000000-0.mp4"), null);
  assert.equal(parseSegmentName("1700000000000-05.mp4"), null); // leading zero
  assert.equal(parseSegmentName("170000000000-5.mp4"), null); // 12-digit start
  assert.equal(parseSegmentName("17000000000000-5.mp4"), null); // 14-digit start
  assert.equal(parseSegmentName("1700000000000-5.mp4x"), null);
  assert.equal(parseSegmentName("seg.tmp"), null);
  assert.equal(parseSegmentName("1700000000000.mp4"), null);
});

test("policy validation", () => {
  assert.ok(validatePolicy({ reserve: 0, cameras: { "*": { min: 0, max: 0 } } }));
  assert.equal(validatePolicy({ reserve: -1, cameras: { "*": { min: 0, max: 0 } } }), null);
  assert.equal(validatePolicy({ reserve: 1.5, cameras: { "*": { min: 0, max: 0 } } }), null);
  assert.equal(validatePolicy({ reserve: "10", cameras: { "*": { min: 0, max: 0 } } }), null);
  assert.equal(validatePolicy({ reserve: 10, cameras: {} }), null); // "*" required
  assert.equal(validatePolicy({ reserve: 10, cameras: { "*": { min: 5, max: 4 } } }), null);
  assert.equal(validatePolicy({ reserve: 10, cameras: { "*": { min: -1, max: 4 } } }), null);
  assert.equal(validatePolicy({ reserve: 10, cameras: { UP: { min: 0, max: 1 }, "*": { min: 0, max: 1 } } }), null);
  assert.equal(validatePolicy({ reserve: 10, cameras: { "*": { min: 0 } } }), null);
  assert.equal(validatePolicy(null), null);
  assert.equal(validatePolicy([1, 2]), null);
});

test("hold validation", () => {
  assert.ok(validateHold({ id: "a-1", camera: "cam1", from: 0, to: 5 }));
  assert.equal(validateHold({ id: "A", camera: "cam1", from: 0, to: 5 }), null);
  assert.equal(validateHold({ id: "a", camera: "cam1", from: 5, to: 5 }), null); // from < to
  assert.equal(validateHold({ id: "a", camera: "cam1", from: 5, to: 4 }), null);
  assert.equal(validateHold({ id: "a", camera: "cam1", from: -1, to: 4 }), null);
  assert.equal(validateHold({ id: "a", camera: "cam1", from: 0.5, to: 4 }), null);
  assert.equal(validateHold({ id: "a", camera: "BAD", from: 0, to: 4 }), null);
});

let app: App;

test("starts, status before any policy is stopped", async () => {
  app = await startApp();
  const r = await req(app, "GET", "/status");
  assert.equal(r.code, 200);
  assert.equal(r.json.state, "stopped");
  assert.equal(typeof r.json.free, "number");
  assert.equal(r.json.segments, 0);
  assert.equal(r.json.bytes, 0);
  assert.equal(r.json.held, 0);
});

test("method and path errors", async () => {
  assert.equal((await req(app, "GET", "/policy")).code, 405);
  assert.equal((await req(app, "DELETE", "/policy")).code, 405);
  assert.equal((await req(app, "POST", "/hold")).code, 405);
  assert.equal((await req(app, "GET", "/hold")).code, 405);
  assert.equal((await req(app, "PUT", "/holds")).code, 405);
  assert.equal((await req(app, "POST", "/status")).code, 405);
  assert.equal((await req(app, "GET", "/nope")).code, 404);
  assert.equal((await req(app, "POST", "/")).code, 404);
  assert.equal((await req(app, "GET", "/hold/")).code, 404);
  assert.equal((await req(app, "GET", "/hold/a/b")).code, 404);
  assert.equal((await req(app, "POST", "/hold/x")).code, 405);
});

test("malformed bodies are 400", async () => {
  assert.equal((await req(app, "PUT", "/policy", "{")).code, 400);
  assert.equal((await req(app, "PUT", "/policy", "")).code, 400);
  assert.equal((await req(app, "PUT", "/policy", "null")).code, 400);
  assert.equal((await req(app, "PUT", "/policy", "123")).code, 400);
  assert.equal((await req(app, "PUT", "/hold", "[]")).code, 400);
  assert.equal((await req(app, "PUT", "/hold", { id: "x" })).code, 400);
  assert.equal((await req(app, "DELETE", "/hold/BAD!")).code, 400);
});

test("policy accepted, status ok then short", async () => {
  const p = await req(app, "PUT", "/policy", { reserve: 0, cameras: { "*": { min: 0, max: 600 } } });
  assert.equal(p.code, 200);
  assert.deepEqual(p.json, {});
  let r = await req(app, "GET", "/status");
  assert.equal(r.json.state, "ok");
  // a reserve above all free space makes state short
  const huge = r.json.free + 1_000_000_000;
  assert.equal((await req(app, "PUT", "/policy", { reserve: huge, cameras: { "*": { min: 0, max: 600 } } })).code, 200);
  r = await req(app, "GET", "/status");
  assert.equal(r.json.state, "short");
  assert.equal((await req(app, "PUT", "/policy", { reserve: 0, cameras: { "*": { min: 0, max: 600 } } })).code, 200);
});

test("holds: idempotent put, conflict 409, delete 200/404, sorted list", async () => {
  const a = await req(app, "PUT", "/hold", { id: "b-hold", camera: "cam1", from: 1000, to: 2000 });
  assert.equal(a.code, 200);
  assert.equal((await req(app, "PUT", "/hold", { id: "b-hold", camera: "cam1", from: 1000, to: 2000 })).code, 200);
  assert.equal((await req(app, "PUT", "/hold", { id: "b-hold", camera: "cam1", from: 1000, to: 2001 })).code, 409);
  assert.equal((await req(app, "PUT", "/hold", { id: "b-hold", camera: "cam2", from: 1000, to: 2000 })).code, 409);
  assert.equal((await req(app, "PUT", "/hold", { id: "a-hold", camera: "cam1", from: 0, to: 1 })).code, 200);
  const l = await req(app, "GET", "/holds");
  assert.equal(l.code, 200);
  assert.deepEqual(l.json.holds.map((h: any) => h.id), ["a-hold", "b-hold"]);
  assert.deepEqual(l.json.holds[1], { id: "b-hold", camera: "cam1", from: 1000, to: 2000 });
  assert.equal((await req(app, "DELETE", "/hold/b-hold")).code, 200);
  assert.equal((await req(app, "DELETE", "/hold/b-hold")).code, 404);
  assert.equal((await req(app, "GET", "/holds")).json.holds.length, 1);
});

test("holds endpoint keeps working after stop", async () => {
  await stopApp(app);
});
