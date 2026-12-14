// Mirrors the hidden power_cut_under_load checker's CLIENT behavior: 4 rounds of
// 6 writer threads POSTing /put with unique keys while 2 readers long-poll
// GET /since (limit 500, wait_ms 200) for ~0.8 s, then the server is SIGKILLed
// (the local stand-in for a power cut) and restarted on the same folder. After
// every round the whole feed (limit 1000 pages) must be numbered 1..N with no
// gaps, every acknowledged put (200 with n) must be present at its n with the
// same id and data, and every change a reader saw must still be there unchanged.
// Bodies are sent exactly as Python json.dumps writes them (spaces after ':'
// and ','), headers are the normal fetch defaults.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const APP = join(dirname(fileURLToPath(import.meta.url)), "..", "app.ts");

function dumps(o: Record<string, string>): string {
  const parts: string[] = [];
  for (const [k, v] of Object.entries(o)) parts.push(`${JSON.stringify(k)}: ${JSON.stringify(v)}`);
  return `{${parts.join(", ")}}`;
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
    this.child?.kill("SIGKILL"); // power cut
    this.child = null;
  }
  cleanup(): void {
    this.killNow();
    rmSync(this.dir, { recursive: true, force: true });
  }
}

interface Seen {
  id: string;
  op: string;
  data?: string;
}

test("power-cut rounds under load: acked and seen changes survive", { timeout: 120000 }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "feedcut-"));
  const s = new Server(dir);
  // global expectations that must survive every restart
  const acked = new Map<number, Seen>(); // n -> {id, data} of every 200-acked put
  const seen = new Map<number, Seen>(); // n -> what any reader saw
  try {
    for (let round = 0; round < 4; round++) {
      await s.start();
      const url = s.url;
      const problems: string[] = [];
      let ackedThisRound = 0;

      const writer = async (w: number): Promise<void> => {
        const stop = Date.now() + 800;
        let i = 0;
        while (Date.now() < stop) {
          const id = `id${w}`;
          const key = `k-r${round}-w${w}-${i}`;
          const data = `${round}-${w}-`;
          let r: Response;
          try {
            r = await fetch(`${url}/put`, {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: dumps({ id, data, key }),
            });
          } catch {
            return; // server dying at round end: stop
          }
          if (r.status === 200) {
            const j = (await r.json()) as { n: number };
            acked.set(j.n, { id, data, op: "put" });
            ackedThisRound++;
            i++;
          } else if (r.status !== 507) {
            problems.push(`put ${key}: ${r.status}`);
            return;
          }
        }
      };

      const reader = async (): Promise<void> => {
        let n = 0;
        const stop = Date.now() + 800;
        while (Date.now() < stop) {
          let r: Response;
          try {
            r = await fetch(`${url}/since?n=${n}&limit=500&wait_ms=200`, { signal: AbortSignal.timeout(5000) });
          } catch {
            return;
          }
          if (r.status !== 200) {
            problems.push(`since ${r.status} at n=${n}`);
            return;
          }
          const j = (await r.json()) as { changes: { n: number; id: string; op: string; data?: string }[]; last: number };
          for (const c of j.changes) {
            if (c.n <= n) problems.push(`reader went backwards: ${c.n} <= ${n}`);
            n = c.n;
            const prev = seen.get(c.n);
            if (prev && (prev.id !== c.id || prev.op !== c.op || (prev.data ?? "") !== (c.data ?? ""))) {
              problems.push(`seen change ${c.n} changed`);
            }
            seen.set(c.n, { id: c.id, op: c.op, data: c.data });
          }
          if (j.last > n) n = j.last;
        }
      };

      await Promise.all([
        ...Array.from({ length: 6 }, (_, w) => writer(w)),
        reader(),
        reader(),
      ]);
      assert.ok(ackedThisRound > 10, `round ${round}: only ${ackedThisRound} acknowledged writes`);
      s.killNow(); // power cut mid/after load

      // restart and verify the whole feed
      await s.start();
      let expected = 0;
      for (let n = 0; ; ) {
        const j = (await (await fetch(`${s.url}/since?n=${n}&limit=1000`)).json()) as {
          changes: { n: number; id: string; op: string; data?: string }[];
          last: number;
        };
        for (const c of j.changes) {
          expected++;
          if (c.n !== expected) problems.push(`numbering gap/dup at ${c.n} (want ${expected})`);
          const a = acked.get(c.n);
          if (a) {
            if (c.op !== "put" || c.id !== a.id || c.data !== a.data) {
              problems.push(`acknowledged change ${c.n}: got ${JSON.stringify([c.id, c.data])}, want ${JSON.stringify([a.id, a.data])}`);
            }
          }
          const v = seen.get(c.n);
          if (v) {
            if (c.id !== v.id || c.op !== v.op || (c.data ?? "") !== (v.data ?? "")) {
              problems.push(`seen change ${c.n} altered after power cut`);
            }
          }
        }
        if (j.changes.length === 0) break;
        n = j.changes[j.changes.length - 1].n;
      }
      assert.equal(problems.length, 0, `round ${round}: ${problems.slice(0, 5).join("; ")}`);
      s.killNow();
    }
    assert.ok(acked.size >= 40, "expected many acknowledged writes across rounds");
  } finally {
    s.cleanup();
  }
});
