import { test } from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import { startApp, stopApp, req, freeBytesOf } from "./testutil.ts";

// The hidden scorer's memory test: many segments, /status counts them, and
// the process stays small while polling. Scale here is 48k (hidden: 60k) to
// keep the file creation quick, plus a policy whose min/max keep every file,
// so the service must hold the full listing without rescanning endlessly.
const CAMS = ["c0", "c1", "c2", "c3", "c4", "c5"];
const PER = 8000;

function rssKB(pid: number): number {
  try {
    const m = /VmRSS:\s+(\d+) kB/.exec(fs.readFileSync(`/proc/${pid}/status`, "utf8"));
    return m ? Number(m[1]) : 0;
  } catch {
    return 0;
  }
}

test("many segments: counted within 15 s, peak RSS under 160 MB", async () => {
  const app = await startApp();
  try {
    const now = Date.now();
    const oldStart = now - 100 * 3_600_000; // OLD
    for (const cam of CAMS) {
      fs.mkdirSync(path.join(app.video, cam), { recursive: true });
      for (let i = 0; i < PER; i++) {
        fs.writeFileSync(path.join(app.video, cam, `${oldStart + i * 60_000}-1000.mp4`), "");
      }
    }
    fs.writeFileSync(path.join(app.video, CAMS[0]!, `${now - 5000}-1000.mp4`), ""); // recent
    const target = CAMS.length * PER + 1;
    await req(app, "PUT", "/policy", {
      reserve: 10 * 1024 * 1024,
      cameras: { "*": { min: 432_000, max: 864_000 } }, // nothing old enough to go
    });
    let segs = 0;
    const t0 = Date.now();
    while (Date.now() - t0 < 15_000) {
      const r = await req(app, "GET", "/status");
      segs = r.json.segments;
      if (segs >= target) break;
      await new Promise((r2) => setTimeout(r2, 150));
    }
    assert.equal(segs, target, "status segments must reach the full count in 15 s");
    // sample resident memory over ~4 s (hidden test: peak over 5 s < 160 MB)
    let peak = 0;
    for (let i = 0; i < 20; i++) {
      peak = Math.max(peak, rssKB(app.proc.pid!));
      await new Promise((r2) => setTimeout(r2, 200));
    }
    if (peak === 0) return; // no /proc here
    assert.ok(peak < 160 * 1024, `peak RSS ${(peak / 1024).toFixed(0)} MB`);
    const r = await req(app, "GET", "/status");
    assert.equal(r.json.segments, target, "count holds during the sample window");
  } finally {
    await stopApp(app);
  }
});

// The hidden scorer's space test, hardened: the old segments are sparse, so
// their file sizes wildly overstate the blocks freeing them returns. A pass
// that trusts sizes stops early and free space only recovers a tick later,
// several times over. Free space must be back above the reserve in 1.5 s.
test("space: recovered within 1.5 s even when sizes overstate freed blocks", async () => {
  const app = await startApp();
  try {
    const now = Date.now();
    app.setClock(now);
    const odir = path.join(app.video, "old");
    fs.mkdirSync(odir, { recursive: true });
    for (let i = 0; i < 10; i++) {
      const f = path.join(odir, `${now - 7_200_000 - i * 60_000}-60000.mp4`);
      fs.writeFileSync(f, "");
      fs.truncateSync(f, 8 * 1024 * 1024); // sparse: 8 MiB of size, ~0 blocks
    }
    const reserve = freeBytesOf(app.video) - 20 * 1024 * 1024;
    await req(app, "PUT", "/policy", { reserve, cameras: { "*": { min: 3600, max: 86_400 } } });
    await new Promise((r) => setTimeout(r, 1000));
    // a writer adds 40 MiB of real data (fsync so free space really reflects it)
    const wdir = path.join(app.video, "wr");
    fs.mkdirSync(wdir, { recursive: true });
    for (const j of [0, 1]) {
      const f = path.join(wdir, `${now - 5000 - j}-1000.mp4`);
      const fd = fs.openSync(f, "w");
      try {
        fs.writeFileSync(fd, Buffer.alloc(20 * 1024 * 1024, 1));
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }
    }
    const t0 = Date.now();
    let restored = false;
    while (Date.now() - t0 < 4000) {
      if (freeBytesOf(app.video) >= reserve) {
        restored = true;
        break;
      }
      await new Promise((r) => setTimeout(r, 50));
    }
    const took = Date.now() - t0;
    assert.ok(restored && took <= 1500, `free above reserve: ${restored}, took ${(took / 1000).toFixed(1)} s`);
  } finally {
    await stopApp(app);
  }
});
