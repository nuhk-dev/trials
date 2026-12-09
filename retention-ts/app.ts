// Retention: deletes old video so the disk never fills, and never deletes
// video that a hold covers. Everything here runs on official Node built-ins
// (node:http, node:fs incl. statfs, node:crypto) so no third-party code is
// involved.
import { createServer } from "node:http";
import type { IncomingMessage, ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import * as fs from "node:fs";
import * as path from "node:path";
import { createHash } from "node:crypto";
import { pathToFileURL } from "node:url";

const PORT = Number(process.env.PORT ?? 8080);
const VIDEO_DIR = process.env.VIDEO_DIR ?? ".";
const STATE_DIR = process.env.STATE_DIR ?? ".";
const CLOCK_FILE = process.env.CLOCK_FILE ?? "clock";
const STATE_FILE = path.join(STATE_DIR, "state.json");

const CAM_RE = /^[a-z0-9-]{1,40}$/;
const SEG_RE = /^(\d{13})-(\d{1,5})\.mp4$/;
const CLOCK_RE = /^-?\d+$/;
const BODY_LIMIT = 1_000_000;
const CAP_MS = 600_000; // rule 4: never trust time past newest end + 10 min

type CamRange = { min: number; max: number };
type Policy = { reserve: number; cameras: Record<string, CamRange> };
type Hold = { id: string; camera: string; from: number; to: number };
type AppData = { policy: Policy | null; holds: Hold[] };
type Segment = { cam: string; name: string; start: number; end: number; size: number };

let data: AppData = { policy: null, holds: [] };
let damaged = false;

// ---------- parsing / validation ----------

export function parseSegmentName(name: string): { start: number; length: number } | null {
  const m = SEG_RE.exec(name);
  if (!m) return null;
  const ls = m[2] as string;
  if (ls.length > 1 && ls[0] === "0") return null; // no leading zero
  const length = Number(ls);
  if (length < 1 || length > 60000) return null;
  const start = Number(m[1] as string);
  return { start, length };
}

function isInt(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v);
}

export function validatePolicy(v: unknown): Policy | null {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return null;
  const o = v as Record<string, unknown>;
  if (!isInt(o.reserve) || (o.reserve as number) < 0) return null;
  const cams = o.cameras;
  if (typeof cams !== "object" || cams === null || Array.isArray(cams)) return null;
  const out: Record<string, CamRange> = {};
  for (const k of Object.keys(cams)) {
    if (k !== "*" && !CAM_RE.test(k)) return null;
    const r = (cams as Record<string, unknown>)[k];
    if (typeof r !== "object" || r === null || Array.isArray(r)) return null;
    const rr = r as Record<string, unknown>;
    if (!isInt(rr.min) || !isInt(rr.max) || rr.min < 0 || rr.min > rr.max) return null;
    out[k] = { min: rr.min as number, max: rr.max as number };
  }
  if (out["*"] === undefined) return null;
  return { reserve: o.reserve as number, cameras: out };
}

export function validateHold(v: unknown): Hold | null {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return null;
  const o = v as Record<string, unknown>;
  if (typeof o.id !== "string" || !CAM_RE.test(o.id)) return null;
  if (typeof o.camera !== "string" || !CAM_RE.test(o.camera)) return null;
  if (!isInt(o.from) || !isInt(o.to)) return null;
  if ((o.from as number) < 0 || (o.to as number) < 0 || (o.from as number) >= (o.to as number)) return null;
  return { id: o.id, camera: o.camera, from: o.from as number, to: o.to as number };
}

function validateData(v: unknown): AppData | null {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return null;
  const o = v as Record<string, unknown>;
  if (!("policy" in o) || !("holds" in o)) return null;
  let policy: Policy | null = null;
  if (o.policy !== null) {
    policy = validatePolicy(o.policy);
    if (!policy) return null;
  }
  if (!Array.isArray(o.holds)) return null;
  const holds: Hold[] = [];
  const ids = new Set<string>();
  for (const hv of o.holds) {
    const h = validateHold(hv);
    if (!h || ids.has(h.id)) return null;
    ids.add(h.id);
    holds.push(h);
  }
  return { policy, holds };
}

// ---------- state file: crash-safe, damage-detecting ----------

const sha = (s: string): string => createHash("sha256").update(s, "utf8").digest("hex");

// The file is: JSON body line, newline, sha256-of-body hex, newline. Any
// changed byte, a missing tail or an emptied file fails the check, and then
// nothing is ever deleted again until repaired (rule 6).
export function loadStateFromFile(): { ok: boolean; data: AppData } {
  let raw: string;
  try {
    raw = fs.readFileSync(STATE_FILE, "utf8");
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    // only "no file yet" means fresh; anything unreadable counts as damaged
    const fresh = { ok: code === "ENOENT" || code === "ENOTDIR", data: { policy: null, holds: [] } };
    return fresh.ok ? fresh : { ok: false, data: fresh.data };
  }
  // the body is one line (JSON.stringify never emits raw newlines)
  const nl = raw.indexOf("\n");
  if (nl <= 0) return { ok: false, data: { policy: null, holds: [] } };
  const body = raw.slice(0, nl);
  const sum = raw.slice(nl + 1).trim();
  if (sum.length !== 64 || sum !== sha(body)) return { ok: false, data: { policy: null, holds: [] } };
  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch {
    return { ok: false, data: { policy: null, holds: [] } };
  }
  const d = validateData(parsed);
  if (!d) return { ok: false, data: { policy: null, holds: [] } };
  return { ok: true, data: d };
}

let tmpSeq = 0;
let tail: Promise<unknown> = Promise.resolve();

// Serialize every mutation + its durable write, so two requests cannot both
// compute from the same old snapshot.
function serialize<T>(fn: () => Promise<T>): Promise<T> {
  const run = tail.then(fn, fn);
  tail = run.then(
    () => undefined,
    () => undefined
  );
  return run;
}

// Durable write: tmp file -> fsync -> rename -> fsync dir. A power cut leaves
// either the whole old file or the whole new file. Only on success does the
// in-memory state change, so a failed (full-disk) write changes nothing.
async function persist(next: AppData): Promise<void> {
  const holds = [...next.holds].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  const body = JSON.stringify({ policy: next.policy, holds });
  const tmp = path.join(STATE_DIR, `.state.${process.pid}.${tmpSeq++}.tmp`);
  try {
    const fh = await fs.promises.open(tmp, "w");
    try {
      await fh.writeFile(body + "\n" + sha(body) + "\n");
      await fh.sync();
    } finally {
      await fh.close();
    }
    await fs.promises.rename(tmp, STATE_FILE);
    const dh = await fs.promises.open(STATE_DIR, "r");
    try {
      await dh.sync();
    } finally {
      await dh.close();
    }
    data = { policy: next.policy, holds };
  } catch (e) {
    try {
      fs.unlinkSync(tmp);
    } catch {
      /* best effort */
    }
    throw e;
  }
}

// ---------- clock, disk, segments ----------

function readClock(): number | null {
  let s: string;
  try {
    s = fs.readFileSync(CLOCK_FILE, "utf8");
  } catch {
    return null;
  }
  s = s.trim();
  if (!CLOCK_RE.test(s)) return null;
  const n = Number(s);
  return Number.isFinite(n) ? n : null;
}

function freeBytes(): number {
  try {
    const st = fs.statfsSync(VIDEO_DIR);
    return st.bavail * st.bsize; // what an ordinary user can still write
  } catch {
    return 0;
  }
}

export async function scanSegments(): Promise<Segment[]> {
  const out: Segment[] = [];
  let cams: fs.Dirent[];
  try {
    cams = await fs.promises.readdir(VIDEO_DIR, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const c of cams) {
    if (!c.isDirectory() || !CAM_RE.test(c.name)) continue; // skips symlinked cameras
    const cdir = path.join(VIDEO_DIR, c.name);
    let files: fs.Dirent[];
    try {
      files = await fs.promises.readdir(cdir, { withFileTypes: true });
    } catch {
      continue;
    }
    const batch: Segment[] = [];
    for (const f of files) {
      if (!f.isFile()) continue; // skips links, dirs; nothing deeper is read
      const ps = parseSegmentName(f.name);
      if (!ps) continue;
      batch.push({ cam: c.name, name: f.name, start: ps.start, end: ps.start + ps.length, size: 0 });
    }
    for (let i = 0; i < batch.length; i += 256) {
      const slice = batch.slice(i, i + 256);
      const stats = await Promise.all(
        slice.map((s) => fs.promises.lstat(path.join(VIDEO_DIR, s.cam, s.name)).catch(() => null))
      );
      for (let j = 0; j < slice.length; j++) {
        const st = stats[j];
        if (!st || !st.isFile()) continue;
        const seg = slice[j] as Segment;
        seg.size = st.size;
        out.push(seg);
      }
    }
  }
  return out;
}

let cache: { segs: Segment[]; at: number } | null = null;
async function getSegs(maxAgeMs: number): Promise<Segment[]> {
  if (!cache || Date.now() - cache.at > maxAgeMs) {
    cache = { segs: await scanSegments(), at: Date.now() };
  }
  return cache.segs;
}

function isHeld(s: Segment): boolean {
  for (const h of data.holds) {
    if (h.camera === s.cam && s.start < h.to && h.from < s.end) return true;
  }
  return false;
}

// Rule 4: never take the time as later than 10 min after the newest end.
function effectiveTime(clock: number, segs: Segment[]): number {
  let newest = 0;
  for (const s of segs) if (s.end > newest) newest = s.end;
  return newest === 0 ? clock : Math.min(clock, newest + CAP_MS);
}

function camRange(p: Policy, cam: string): CamRange {
  return p.cameras[cam] ?? p.cameras["*"] as CamRange;
}

// lstat+unlink run together with no await, so a hold answered in between
// cannot be raced past (rule 1): isHeld -> lstat -> unlink is one JS turn.
function deleteSeg(s: Segment): boolean {
  const full = path.join(VIDEO_DIR, s.cam, s.name);
  try {
    const st = fs.lstatSync(full);
    if (!st.isFile()) return false;
    fs.unlinkSync(full);
    return true;
  } catch {
    return false; // rule 5: one bad file never stops the others
  }
}

// Rule 3: age. clock === null (unreadable) means: delete nothing for age.
async function agePass(clock: number): Promise<void> {
  const p = data.policy;
  if (!p) return;
  const segs = await getSegs(1500);
  const t = effectiveTime(clock, segs);
  for (const s of segs) {
    if (isHeld(s)) continue;
    if (t - s.end > camRange(p, s.cam).max * 1000) deleteSeg(s);
  }
}

// Rule 2: space. With an unreadable clock every segment counts as inside its
// min (rule 4), so the first group is empty and the rest go oldest-first.
async function spacePass(clock: number | null): Promise<void> {
  const p = data.policy;
  if (!p) return;
  for (;;) {
    if (freeBytes() >= p.reserve) return;
    cache = null; // fresh list each pass: entries of just-deleted files would stop progress
    const segs = await getSegs(400);
    const pool = segs.filter((s) => !isHeld(s));
    const t = clock === null ? null : effectiveTime(clock, segs);
    const pastMin = (s: Segment): boolean =>
      t !== null && t - s.end > camRange(p, s.cam).min * 1000;
    const byStart = (a: Segment, b: Segment): number => a.start - b.start || a.end - b.end;
    const g1 = pool.filter(pastMin).sort(byStart);
    const g2 = pool.filter((s) => !pastMin(s)).sort(byStart);
    if (g1.length === 0 && g2.length === 0) return;
    let deleted = 0;
    let freed = 0;
    for (const s of g1.concat(g2)) {
      if (isHeld(s)) continue;
      if (deleteSeg(s)) {
        deleted++;
        freed += s.size;
        // statfs free can lag an unlink by tens of ms (XFS delayed logging);
        // counting this pass's freed bytes stops the pass at the reserve
        // instead of deleting everything before the counter catches up.
        if (freeBytes() + freed >= p.reserve) return;
      }
    }
    if (freeBytes() >= p.reserve) return;
    if (deleted === 0) return; // nothing deletable left; stop instead of spinning
  }
}

let busy = false;
async function tick(): Promise<void> {
  if (busy) return;
  busy = true;
  try {
    if (!damaged && data.policy !== null) {
      const clock = readClock();
      if (freeBytes() < data.policy.reserve) await spacePass(clock); // rule 2 first: fix space
      if (clock !== null) await agePass(clock); // rule 3
    }
    await getSegs(1500).catch(() => [] as Segment[]); // keep /status fresh (<=3 s)
  } finally {
    busy = false;
  }
}

// ---------- HTTP ----------

function send(res: ServerResponse, code: number, obj: unknown): void {
  const body = JSON.stringify(obj);
  res.writeHead(code, { "content-type": "application/json" });
  res.end(body);
}

function readBody(req: IncomingMessage): Promise<Buffer | null> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    let n = 0;
    req.on("data", (d: Buffer) => {
      n += d.length;
      if (n > BODY_LIMIT) {
        resolve(null);
        req.destroy();
        return;
      }
      chunks.push(d);
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", () => resolve(null));
  });
}

function parseJson(buf: Buffer): unknown | undefined {
  try {
    return JSON.parse(buf.toString("utf8"));
  } catch {
    return undefined;
  }
}

async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const p = decodeURIComponent(new URL(req.url ?? "/", "http://local").pathname);
  const m = req.method ?? "GET";

  if (p === "/policy") {
    if (m !== "PUT") return send(res, 405, {});
    const buf = await readBody(req);
    if (buf === null) return send(res, 400, {});
    const j = parseJson(buf);
    if (j === undefined) return send(res, 400, {});
    if (damaged) return send(res, 503, {});
    const pol = validatePolicy(j);
    if (!pol) return send(res, 400, {});
    try {
      await serialize(async () => {
        await persist({ policy: pol, holds: data.holds });
      });
    } catch {
      return send(res, 507, {}); // rule 7: not stored, nothing changed
    }
    return send(res, 200, {});
  }

  if (p === "/hold") {
    if (m !== "PUT") return send(res, 405, {});
    const buf = await readBody(req);
    if (buf === null) return send(res, 400, {});
    const j = parseJson(buf);
    if (j === undefined) return send(res, 400, {});
    if (damaged) return send(res, 503, {});
    const h = validateHold(j);
    if (!h) return send(res, 400, {});
    let outcome: string;
    try {
      outcome = await serialize(async () => {
        const ex = data.holds.find((x) => x.id === h.id);
        if (ex) {
          if (ex.camera === h.camera && ex.from === h.from && ex.to === h.to) return "same";
          return "conflict";
        }
        await persist({ policy: data.policy, holds: [...data.holds, h] });
        return "ok";
      });
    } catch {
      return send(res, 507, {});
    }
    if (outcome === "conflict") return send(res, 409, {});
    return send(res, 200, {});
  }

  if (p === "/holds") {
    if (m !== "GET") return send(res, 405, {});
    const holds = [...data.holds].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
    return send(res, 200, { holds });
  }

  if (p === "/status") {
    if (m !== "GET") return send(res, 405, {});
    const segs = await getSegs(1500);
    const free = freeBytes();
    let bytes = 0;
    let held = 0;
    for (const s of segs) {
      bytes += s.size;
      if (isHeld(s)) held++;
    }
    let state = "ok";
    if (damaged || data.policy === null) state = "stopped"; // rule 6
    else if (free < data.policy.reserve) state = "short";
    return send(res, 200, { state, free, segments: segs.length, bytes, held });
  }

  if (p.startsWith("/hold/")) {
    const id = p.slice(6);
    if (id === "" || id.includes("/")) return send(res, 404, {});
    if (m !== "DELETE") return send(res, 405, {});
    if (!CAM_RE.test(id)) return send(res, 400, {});
    if (damaged) return send(res, 503, {});
    let outcome: string;
    try {
      outcome = await serialize(async () => {
        if (!data.holds.some((x) => x.id === id)) return "missing";
        await persist({ policy: data.policy, holds: data.holds.filter((x) => x.id !== id) });
        return "ok";
      });
    } catch {
      return send(res, 507, {});
    }
    if (outcome === "missing") return send(res, 404, {});
    return send(res, 200, {});
  }

  return send(res, 404, {});
}

export function isMain(): boolean {
  return process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href;
}

function main(): void {
  try {
    fs.mkdirSync(STATE_DIR, { recursive: true });
  } catch {
    /* a missing state dir makes later writes fail with 507; the service still runs */
  }
  const loaded = loadStateFromFile();
  if (loaded.ok) data = loaded.data;
  else damaged = true; // rule 6: damaged records -> stopped, changes 503, file untouched

  const server = createServer((req, res) => {
    handle(req, res).catch(() => {
      try {
        send(res, 500, {});
      } catch {
        /* ignore */
      }
    });
  });
  server.listen(PORT, "127.0.0.1", () => {
    const addr = server.address() as AddressInfo;
    console.log(JSON.stringify({ listening: addr.port }));
  });
  setInterval(() => {
    void tick();
  }, 500);
}

if (isMain()) main();
