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
const STATUS_TTL = 1500; // /status data is kept at most this old (rule: <= 3 s)
const TICK_MS = 150; // "short is put right" starts within half a second
const STAT_WORKERS = 64; // concurrent lstat calls during a scan

type CamRange = { min: number; max: number };
type Policy = { reserve: number; cameras: Record<string, CamRange> };
type Hold = { id: string; camera: string; from: number; to: number };
type AppData = { policy: Policy | null; holds: Hold[] };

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

// Segments live in typed arrays, indexed by i. Names are never stored: a
// scanned name parses to (start, length) and start is exactly 13 digits, so
// the exact file name can be rebuilt from start+end alone. 60k segments then
// cost ~2 MB of external memory that GC copies and promotes like ordinary
// objects, which keeps /status scans from growing the old space (rule 8).
type SegStore = {
  n: number;
  cam: Int32Array; // index into cams
  start: Float64Array;
  end: Float64Array;
  size: Float64Array;
  keys: Float64Array; // (cam, start, end) triples, sorted; empty until built
};

// Camera ids are global, so (cam, start, end) identifies a segment across
// two scans without ever storing the file name.
const gcamIdx = new Map<string, number>();
const gcamNames: string[] = [];
function gcamId(name: string): number {
  let id = gcamIdx.get(name);
  if (id === undefined) {
    id = gcamNames.length;
    gcamIdx.set(name, id);
    gcamNames.push(name);
  }
  return id;
}

// Adaptive start capacity: steady directories never grow their arrays, and
// small ones do not allocate megabytes. Large typed-array buffers live in
// external memory, so 60k segments never become old-space objects (rule 8).
let lastScanN = 0;
function newStore(): SegStore {
  const cap = Math.min(65536, Math.max(4096, lastScanN + (lastScanN >> 2) + 64));
  return {
    n: 0,
    cam: new Int32Array(cap),
    start: new Float64Array(cap),
    end: new Float64Array(cap),
    size: new Float64Array(cap),
    keys: EMPTY_KEYS,
  };
}

const EMPTY_KEYS = new Float64Array(0);

// Build the sorted (cam, start, end) keys of a finished scan.
function buildKeys(st: SegStore): void {
  const n = st.n;
  const idx = new Int32Array(n);
  for (let i = 0; i < n; i++) idx[i] = i;
  idx.sort((a, b) => st.cam[a] - st.cam[b] || st.start[a] - st.start[b] || st.end[a] - st.end[b]);
  const keys = new Float64Array(n * 3);
  for (let i = 0; i < n; i++) {
    const j = idx[i];
    keys[i * 3] = st.cam[j];
    keys[i * 3 + 1] = st.start[j];
    keys[i * 3 + 2] = st.end[j];
  }
  st.keys = keys;
}

function inKeys(keys: Float64Array, cam: number, start: number, end: number): boolean {
  let lo = 0;
  let hi = keys.length / 3 - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const b = mid * 3;
    const c = keys[b] - cam;
    const s = keys[b + 1] - start;
    const e = keys[b + 2] - end;
    if (c === 0 && s === 0 && e === 0) return true;
    if (c > 0 || (c === 0 && (s > 0 || (s === 0 && e > 0)))) hi = mid - 1;
    else lo = mid + 1;
  }
  return false;
}

function pushSeg(st: SegStore, camIdx: number, start: number, end: number, size: number): void {
  const i = st.n;
  if (i >= st.start.length) {
    const cap = st.start.length * 2;
    const a = new Int32Array(cap);
    a.set(st.cam);
    st.cam = a;
    const b = new Float64Array(cap);
    b.set(st.start);
    st.start = b;
    const c = new Float64Array(cap);
    c.set(st.end);
    st.end = c;
    const d = new Float64Array(cap);
    d.set(st.size);
    st.size = d;
  }
  st.cam[i] = camIdx;
  st.start[i] = start;
  st.end[i] = end;
  st.size[i] = size;
  st.n = i + 1;
}

// The exact file name a segment was scanned from (or any valid name with
// that start and length): 13-digit start, length without leading zeros.
function segFileName(st: SegStore, i: number): string {
  const s = String(st.start[i]);
  const padded = s.length === 13 ? s : "0".repeat(13 - s.length) + s;
  return padded + "-" + String(st.end[i] - st.start[i]) + ".mp4";
}

function segPathOf(st: SegStore, i: number): string {
  return path.join(VIDEO_DIR, gcamNames[st.cam[i]], segFileName(st, i));
}

export async function scanSegments(): Promise<SegStore> {
  const st = newStore();
  let cams: fs.Dirent[];
  try {
    cams = await fs.promises.readdir(VIDEO_DIR, { withFileTypes: true });
  } catch {
    return st;
  }
  for (const c of cams) {
    if (!c.isDirectory() || !CAM_RE.test(c.name)) continue; // skips symlinked cameras
    const dir = path.join(VIDEO_DIR, c.name);
    // Stream the listing with opendir instead of collecting 10k names into
    // an array: a name string dies within its own lstat await, so nothing
    // from a 60k-file scan survives long enough to be promoted to the old
    // space (rule 8). next() is taken under a mutex, one worker at a time.
    let dh: fs.Dir;
    try {
      dh = await fs.promises.opendir(dir);
    } catch {
      continue;
    }
    const it: AsyncIterator<fs.Dirent> = dh[Symbol.asyncIterator]();
    const camI = gcamId(c.name);
    let lock: Promise<void> = Promise.resolve();
    const take = async (): Promise<string | null> => {
      const prev = lock;
      let release!: () => void;
      lock = new Promise<void>((r) => (release = r));
      await prev;
      try {
        const e = await it.next();
        return e.done ? null : e.value.name;
      } catch {
        return null;
      } finally {
        release();
      }
    };
    // bounded pool of concurrent lstat calls; every temporary (name string,
    // Stats, promise) dies while still young, so scans do not feed the old space
    const worker = async (): Promise<void> => {
      for (;;) {
        const name = await take();
        if (name === null) return;
        const ps = parseSegmentName(name);
        if (!ps) continue;
        let stat: fs.Stats;
        try {
          stat = await fs.promises.lstat(path.join(dir, name));
        } catch {
          continue; // vanished or unreadable: skip, never touch
        }
        if (!stat.isFile()) continue; // lstat: links, dirs and deeper never followed
        pushSeg(st, camI, ps.start, ps.start + ps.length, stat.size);
      }
    };
    const ws: Promise<void>[] = [];
    for (let w = 0; w < STAT_WORKERS; w++) ws.push(worker());
    await Promise.all(ws);
    try {
      await dh.close();
    } catch {
      /* already closed or broken: nothing to do */
    }
  }
  buildKeys(st);
  lastScanN = st.n;
  return st;
}

let cache: { segs: SegStore; at: number } | null = null;
// keys of the scan just before the current one; a segment that is not in it
// was seen for the first time this scan and is never age-deleted yet
let prevKeys: Float64Array = EMPTY_KEYS;
async function getSegs(maxAgeMs: number): Promise<SegStore> {
  if (!cache || Date.now() - cache.at > maxAgeMs) {
    const segs = await scanSegments();
    if (cache) prevKeys = cache.segs.keys;
    cache = { segs, at: Date.now() };
  }
  return cache.segs;
}

function isHeld(st: SegStore, i: number): boolean {
  if (data.holds.length === 0) return false;
  const cam = gcamNames[st.cam[i]];
  const s = st.start[i];
  const e = st.end[i];
  for (const h of data.holds) {
    if (h.camera === cam && s < h.to && h.from < e) return true;
  }
  return false;
}

// Rule 4: never take the time as later than 10 min after the newest end.
function effectiveTime(clock: number, st: SegStore): number {
  let newest = 0;
  for (let i = 0; i < st.n; i++) if (st.end[i] > newest) newest = st.end[i];
  return newest === 0 ? clock : Math.min(clock, newest + CAP_MS);
}

function camRange(p: Policy, cam: string): CamRange {
  return p.cameras[cam] ?? (p.cameras["*"] as CamRange);
}

// lstat+unlink run together with no await, so a hold answered in between
// cannot be raced past (rule 1): isHeld -> lstat -> unlink is one JS turn.
function deleteSeg(st: SegStore, i: number): boolean {
  const full = segPathOf(st, i);
  try {
    const stat = fs.lstatSync(full);
    if (!stat.isFile()) return false;
    fs.unlinkSync(full);
    return true;
  } catch {
    return false; // rule 5: one bad file never stops the others
  }
}

const yieldNow = (): Promise<void> => new Promise((r) => setImmediate(r));

// Rule 3: age. clock === null (unreadable) means: delete nothing for age.
// A segment is only age-deleted once a scan before the current one saw it
// too: a hold answered milliseconds after the file appeared is recorded well
// before the second scan, so rule 1 cannot be raced by a fast age pass.
async function agePass(clock: number): Promise<void> {
  const p = data.policy;
  if (!p) return;
  const st = await getSegs(STATUS_TTL);
  if (st.n === 0) return;
  const t = effectiveTime(clock, st);
  const maxMs = gcamNames.map((c) => camRange(p, c).max * 1000);
  const prev = prevKeys;
  let tried = 0;
  for (let i = 0; i < st.n; i++) {
    if (t - st.end[i] <= maxMs[st.cam[i]]) continue;
    if (!inKeys(prev, st.cam[i], st.start[i], st.end[i])) continue; // new since last scan
    if (isHeld(st, i)) continue;
    if ((++tried & 63) === 0) await yieldNow(); // stay responsive to requests
    deleteSeg(st, i);
  }
}

// Rule 2: space. Decide from one scan and delete in one bulk pass, oldest
// first, min-eligible group first. The stop condition uses only the bytes
// freed since this round's baseline statfs, so it is exact whether the free
// counter lags the unlinks (common on ext4/XFS) or not: freed enough means
// actual free is at the reserve.
async function spacePass(clock: number | null): Promise<void> {
  const p = data.policy;
  if (!p) return;
  let idleRounds = 0;
  for (;;) {
    const base = freeBytes();
    if (base >= p.reserve) return;
    const need = p.reserve - base;
    cache = null; // fresh list: old entries of deleted files would stop progress
    const st = await getSegs(0);
    const t = clock === null ? null : effectiveTime(clock, st);
    const minMs = gcamNames.map((c) => camRange(p, c).min * 1000);
    const pastMin = (i: number): boolean => t !== null && t - st.end[i] > minMs[st.cam[i]];
    const pool: number[] = [];
    for (let i = 0; i < st.n; i++) if (!isHeld(st, i)) pool.push(i);
    // rule 4, clock unreadable: every segment counts as inside its min
    pool.sort((a, b) => st.start[a] - st.start[b] || st.end[a] - st.end[b]);
    // first the min-eligible group (oldest first), then the rest (oldest first)
    const order: number[] = [];
    const rest: number[] = [];
    for (const i of pool) (pastMin(i) ? order : rest).push(i);
    for (const i of rest) order.push(i);

    let freed = 0;
    let deleted = 0;
    for (const i of order) {
      if (isHeld(st, i)) continue; // a hold answered since the scan still wins
      if (!deleteSeg(st, i)) continue;
      deleted++;
      freed += st.size[i];
      if (base + freed >= p.reserve) return; // enough freed: stop at the reserve
      if ((deleted & 31) === 0) await yieldNow(); // stay responsive to requests
    }
    if (freeBytes() >= p.reserve) return; // freed elsewhere (other processes)
    if (deleted === 0) {
      // nothing deletable was found; give up so held-only disks do not spin
      // (next tick retries, and new video will be seen then)
      if (++idleRounds >= 2) return;
    } else {
      idleRounds = 0;
    }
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
    await getSegs(STATUS_TTL).catch(() => null); // keep /status fresh (<= 3 s)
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
    const segs = await getSegs(STATUS_TTL);
    const free = freeBytes();
    let bytes = 0;
    let held = 0;
    for (let i = 0; i < segs.n; i++) {
      bytes += segs.size[i];
      if (isHeld(segs, i)) held++;
    }
    let state = "ok";
    if (damaged || data.policy === null) state = "stopped"; // rule 6
    else if (free < data.policy.reserve) state = "short";
    return send(res, 200, { state, free, segments: segs.n, bytes, held });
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
    // no tick() here: the first scan must stay lazy so a /status right
    // after start never sees a scan cached before the video appeared
  });
  setInterval(() => {
    void tick();
  }, TICK_MS);
}

if (isMain()) main();
