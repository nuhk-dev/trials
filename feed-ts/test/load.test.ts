// Mirrors the load phase of the hard case: writer threads POST /put with unique
// keys while readers long-poll GET /since (limit 500, wait_ms 200). Every /since
// must answer 200, and every acknowledged put must be in the feed at its n.
// Bodies are written exactly as Python json.dumps writes them: spaces after ':'
// and ',' (RFC 8259 allows insignificant whitespace; strict clients send it).
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startApp, type App } from "../app.ts";

// {"id": "x", "data": "y", "key": "k"} with spaces, like json.dumps
function dumps(o: Record<string, string>): string {
  const parts: string[] = [];
  for (const [k, v] of Object.entries(o)) {
    parts.push(`${JSON.stringify(k)}: ${JSON.stringify(v)}`);
  }
  return `{${parts.join(", ")}}`;
}

test("load: 6 writers + 2 long-poll readers; /since never answers 500", async () => {
  const dir = mkdtempSync(join(tmpdir(), "feedload-"));
  const app: App = await startApp(0, dir);
  const url = `http://127.0.0.1:${app.port}`;
  try {
    const data = "x".repeat(30000);
    const acked = new Map<number, string>(); // n -> id
    const seen = new Map<number, { id: string; data: string }>();
    const problems: string[] = [];

    async function writer(w: number): Promise<void> {
      for (let i = 0; i < 200; i++) {
        const id = `w${w}-i${i}`;
        const key = `k-w${w}-i${i}`;
        const r = await fetch(`${url}/put`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: dumps({ id, data, key }),
        });
        if (r.status !== 200) {
          problems.push(`put ${key}: status ${r.status}`);
          continue;
        }
        const j = (await r.json()) as { n: number };
        acked.set(j.n, id);
      }
    }

    async function reader(): Promise<void> {
      let n = 0;
      const stop = Date.now() + 1000;
      while (Date.now() < stop) {
        const r = await fetch(`${url}/since?n=${n}&limit=500&wait_ms=200`);
        if (r.status !== 200) {
          problems.push(`since answered ${r.status} at n=${n}`);
          continue;
        }
        const j = (await r.json()) as { changes: { n: number; id: string; data?: string }[]; last: number };
        for (const c of j.changes) {
          if (c.n <= n) problems.push(`reader went backwards: ${c.n} <= ${n}`);
          n = c.n;
          const prev = seen.get(c.n);
          if (prev && (prev.id !== c.id || prev.data !== c.data)) problems.push(`change ${c.n} changed`);
          seen.set(c.n, { id: c.id, data: c.data ?? "" });
        }
        if (j.last > n) n = j.last;
      }
    }

    await Promise.all([
      ...Array.from({ length: 6 }, (_, w) => writer(w)),
      reader(),
      reader(),
    ]);
    assert.equal(problems.length, 0, problems.join("; "));
    assert.ok(acked.size >= 10, "expected acknowledged writes");

    // every acknowledged put is present at its n with the same id and data
    let got = 0;
    for (let n = 0; ; ) {
      const j = (await (await fetch(`${url}/since?n=${n}&limit=1000`)).json()) as {
        changes: { n: number; id: string; data?: string }[];
        last: number;
      };
      for (const c of j.changes) {
        got++;
        const id: string | undefined = acked.get(c.n);
        const cdata: string | undefined = c.data;
        if (id !== undefined) {
          if (c.id !== id) problems.push("ack " + String(c.n) + " id changed");
          if (cdata !== data) problems.push("ack " + String(c.n) + " data changed");
        }
      }
      if (j.changes.length === 0) break;
      n = j.changes[j.changes.length - 1].n;
    }
    assert.equal(got, acked.size, "page-read count equals acknowledged count");
    assert.equal(problems.length, 0, problems.join("; "));
  } finally {
    await app.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("16 writers sustain >= 100 puts/s with 1 kB data", async () => {
  const dir = mkdtempSync(join(tmpdir(), "feedthru-"));
  const app: App = await startApp(0, dir);
  const url = `http://127.0.0.1:${app.port}`;
  try {
    const data = "y".repeat(1000);
    let done = 0;
    let bad = 0;
    const t0 = Date.now();
    await Promise.all(
      Array.from({ length: 16 }, async (_1, w) => {
        for (let i = 0; i < 40; i++) {
          const r = await fetch(`${url}/put`, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: dumps({ id: `t-${w}-${i}`, data, key: `tk-${w}-${i}` }),
          });
          if (r.status === 200) done++;
          else bad++;
        }
      }),
    );
    const secs = (Date.now() - t0) / 1000;
    assert.equal(bad, 0);
    assert.ok(done / secs >= 100, `only ${(done / secs).toFixed(0)} puts/s`);
  } finally {
    await app.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("json.dumps-style body with unicode is accepted", async () => {
  const dir = mkdtempSync(join(tmpdir(), "feeddumps-"));
  const app: App = await startApp(0, dir);
  const url = `http://127.0.0.1:${app.port}`;
  try {
    // python json.dumps writes non-ASCII escaped by default; ensure_ascii=false sends raw utf-8
    const body = '{ "id": "\\u00e9l\\u00e8ve", "data": "caf\\u00e9 \\u2014 ok", "key": "kd1" }';
    const r = await fetch(`${url}/put`, { method: "POST", headers: { "content-type": "application/json" }, body });
    assert.equal(r.status, 200);
    const raw = '{ "id": "café", "data": "naïve — ünïcode", "key": "kd2" }';
    const r2 = await fetch(`${url}/put`, { method: "POST", headers: { "content-type": "application/json" }, body: raw });
    assert.equal(r2.status, 200);
    const s = (await (await fetch(`${url}/since?n=0`)).json()) as { changes: { data: string }[] };
    assert.equal(s.changes[0].data, "café — ok");
    assert.equal(s.changes[1].data, "naïve — ünïcode");
  } finally {
    await app.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
