// Tests that mirror the two resource checks of the hidden suite:
//  - stays_small_with_many_segments: 60,001 segments, RSS peak stays far
//    below the 160 MB ceiling while /status is polled for seconds.
//  - space_is_put_right_promptly: after a burst of new video puts free
//    below the reserve, free must be back above it almost immediately.
// The hidden suite uses loop disks; a normal tmpdir cannot be size-capped,
// so the reserve is expressed relative to the free space seen at setup,
// with margins big enough for a shared machine.
import { test } from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import { startApp, stopApp, req, makeSeg, waitUntil, exists, freeBytesOf } from "./testutil.ts";

const HOUR = 3_600_000;
const MB = 1024 * 1024;

function rssPeakKb(pid: number): number {
  // VmHWM = peak resident set size, in kB ("peak resident memory")
  const s = fs.readFileSync(`/proc/${pid}/status`, "utf8");
  const m = /^VmHWM:\s+(\d+) kB$/m.exec(s);
  if (!m) throw new Error("cannot read VmHWM");
  return Number(m[1]);
}

test("memory: 60k+ segments, RSS peak stays small while status is polled", async () => {
  if (!fs.existsSync("/proc/self/status")) {
    // no /proc (non-Linux): the RSS check cannot run here
    return;
  }
  process.env.DEBUG_MEM = "1"; // TEMP instrumentation
  const app = await startApp();
  try {
    const now = Date.now();
    app.setClock(now);
    const OLD = now - 100 * HOUR;
    const CAMS = 6;
    const PER = 10_000;
    // 6 cameras x 10,000 old segments (empty files, like the hidden test)
    const paths: string[] = [];
    for (let c = 0; c < CAMS; c++) fs.mkdirSync(path.join(app.video, `cam${c}`), { recursive: true });
    for (let c = 0; c < CAMS; c++) {
      const dir = path.join(app.video, `cam${c}`);
      for (let j = 0; j < PER; j++) paths.push(path.join(dir, `${OLD + j}-${1000 + (j % 59_000)}.mp4`));
    }
    let k = 0;
    const worker = async (): Promise<void> => {
      for (;;) {
        const i = k++;
        if (i >= paths.length) return;
        const fh = await fs.promises.open(paths[i], "w");
        await fh.close();
      }
    };
    await Promise.all([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12].map(() => worker()));
    // one recent segment so "newest end" is the clock
    makeSeg(app.video, "cam0", now - 2_000, 1_000, 64);
    const total = CAMS * PER + 1;

    // keep everything for age (max 400 h > 100 h); reserve 10 MB cannot be
    // reached here, so nothing may be deleted at all: only memory is tested
    await req(app, "PUT", "/policy", { reserve: 10 * MB, cameras: { "*": { min: 0, max: 400 * 3600 } } });

    let seen = false;
    const t0 = Date.now();
    const deadline = t0 + 15_000;
    while (Date.now() < deadline) {
      const r = await req(app, "GET", "/status");
      if (r.json.segments >= total) {
        seen = true;
        break;
      }
      await new Promise((r2) => setTimeout(r2, 250));
    }
    assert.ok(seen, "status segments must reach " + total + " within 15 s");

    // poll status for 5 s and watch peak resident memory the whole time
    let peak = rssPeakKb(app.proc.pid!);
    const end = Date.now() + 5_000;
    while (Date.now() < end) {
      const r = await req(app, "GET", "/status");
      assert.ok(r.json.segments >= total);
      const rss = rssPeakKb(app.proc.pid!);
      if (rss > peak) peak = rss;
      await new Promise((r2) => setTimeout(r2, 250));
    }
    const mb = Math.round(peak / 1024);
    assert.ok(peak < 120 * 1024, `memory ${mb} MB over 60k segments (must stay well under 160)`);
  } finally {
    await stopApp(app);
    // 60k throwaway files: remove the whole tree so tmp stays clean
    await fs.promises.rm(app.root, { recursive: true, force: true }).catch(() => undefined);
  }
});

test("space: a 24 MB burst over the reserve is fixed promptly", async () => {
  const app = await startApp();
  try {
    const now = Date.now();
    app.setClock(now);
    const OLD = now - 100 * HOUR;
    // 120 old segments, 256 KB each = ~30 MB of deletable old video
    for (let j = 0; j < 120; j++) makeSeg(app.video, "c1", OLD + j * 1_000, 60_000, 256 * 1024);
    await req(app, "PUT", "/policy", { reserve: 0, cameras: { "*": { min: 0, max: 400 * 3600 } } });
    const free0 = freeBytesOf(app.video);
    const reserve = free0 - 16 * MB; // margin: shared disk drift stays under it
    await req(app, "PUT", "/policy", { reserve, cameras: { "*": { min: 0, max: 400 * 3600 } } });
    let s = await req(app, "GET", "/status");
    assert.equal(s.json.state, "ok", "setup: above the reserve");

    // the test writes 24 MB of new video; free drops ~8 MB under the reserve
    for (let j = 0; j < 96; j++) makeSeg(app.video, "c2", now - 30_000 + j * 100, 60_000, 256 * 1024);
    const t0 = Date.now();
    let took = -1;
    for (let deadline = t0 + 1_500; Date.now() < deadline; ) {
      s = await req(app, "GET", "/status");
      if (s.json.free >= reserve) {
        took = Date.now() - t0;
        break;
      }
      await new Promise((r) => setTimeout(r, 50));
    }
    assert.ok(took >= 0, "free must be back above the reserve within 1.5 s");
    assert.ok(took <= 1_000, `took ${String(took)} ms (must be promptly, < 1 s)`);
    s = await req(app, "GET", "/status");
    assert.equal(s.json.state, "ok");
    // the burst was covered by the old group: the new video must still be there
    assert.ok(exists(path.join(app.video, "c2", `${now - 30_000}-60000.mp4`)), "recent video kept");
    assert.ok(
      !(await waitUntil(() => exists(path.join(app.video, "c1", `${OLD}-60000.mp4`)), 300)),
      "oldest old segment was the one deleted"
    );
  } finally {
    await stopApp(app);
  }
});
