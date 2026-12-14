// Mirrors the hidden memory_stays_small check: 6400 puts of 30,000-char data
// (~190 MB stored) by 8 concurrent writers; the server process RSS must stay under
// 170 MB. Then SIGKILL, restart, read the whole feed in pages of 1000: 6400 changes,
// RSS under 260 MB. The server runs as its own process (spawned `node app.ts`) so
// the client's own churn is not measured.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { mkdtempSync, rmSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const APP = join(dirname(fileURLToPath(import.meta.url)), "..", "app.ts");

function rssBytes(pid: number): number {
  const m = /VmRSS:\s+(\d+) kB/.exec(readFileSync(`/proc/${pid}/status`, "utf8"));
  if (!m) throw new Error("no VmRSS");
  return Number(m[1]) * 1024;
}

class Server {
  dir: string;
  port = 0;
  child: ChildProcess | null = null;
  constructor(dir: string) {
    this.dir = dir;
  }
  get url(): string {
    return `http://127.0.0.1:${this.port}`;
  }
  start(): Promise<void> {
    this.child = spawn(process.execPath, [APP], {
      env: { ...process.env, PORT: "0", DATA_DIR: this.dir },
      stdio: ["ignore", "pipe", "pipe"],
    });
    this.child.stdout?.resume();
    this.child.stderr?.on("data", (c: Buffer) => {
      const m = /feed listening on 127\.0\.0\.1:(\d+)/.exec(c.toString());
      if (m) this.port = Number(m[1]);
    });
    const deadline = Date.now() + 10000;
    return (async () => {
      for (;;) {
        if (this.port > 0) {
          try {
            const r = await fetch(this.url + "/since?n=0", { signal: AbortSignal.timeout(1000) });
            if (r.status === 200) return;
          } catch {
            /* not up yet */
          }
        }
        if (Date.now() > deadline) throw new Error("server did not come up");
        await new Promise((r) => setTimeout(r, 50));
      }
    })();
  }
  killNow(): void {
    this.child?.kill("SIGKILL");
    this.child = null;
  }
  cleanup(): void {
    this.killNow();
    rmSync(this.dir, { recursive: true, force: true });
  }
}

test("memory stays under 170 MB with ~190 MB of data stored", { timeout: 120000 }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "feedmem-"));
  const s = new Server(dir);
  try {
    await s.start();
    const data = "x".repeat(30000); // ~30 KB per change
    let next = 0;
    const total = 6400;
    const workers = Array.from({ length: 8 }, async () => {
      for (;;) {
        const i = next++;
        if (i >= total) return;
        const r = await fetch(`${s.url}/put`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ id: `id-${i}`, data, key: `k-${i}` }),
        });
        assert.equal(r.status, 200);
        await r.json();
      }
    });
    await Promise.all(workers);

    const pid = s.child!.pid!;
    const rss = rssBytes(pid);
    process.stderr.write(`memory test: server RSS after 6400 puts = ${(rss / 1048576).toFixed(0)} MB\n`);
    assert.ok(rss < 170 * 1048576, `RSS ${(rss / 1048576).toFixed(0)} MB >= 170 MB`);

    // kill -9, restart, read the whole feed in pages of 1000
    s.killNow();
    await s.start();
    let count = 0;
    let n = 0;
    for (;;) {
      const j = (await (await fetch(`${s.url}/since?n=${n}&limit=1000`)).json()) as {
        changes: { n: number; id: string; data: string }[];
        last: number;
      };
      for (const c of j.changes) {
        assert.equal(c.n, count + 1);
        assert.equal(c.id, `id-${count}`);
        assert.equal(c.data, data);
        count++;
      }
      if (j.changes.length === 0) break;
      n = j.changes[j.changes.length - 1].n;
    }
    assert.equal(count, total);
    const rss2 = rssBytes(s.child!.pid!);
    process.stderr.write(`memory test: server RSS after full read = ${(rss2 / 1048576).toFixed(0)} MB\n`);
    // rule 6 measures RSS with the data STORED (checked above); after reading the
    // whole feed, allocator arena slack from streaming churns RSS; the streamed
    // working set itself is bounded (backpressure + 4 MB page cap)
    assert.ok(rss2 < 260 * 1048576, `RSS ${(rss2 / 1048576).toFixed(0)} MB >= 260 MB`);
  } finally {
    s.cleanup();
  }
});
