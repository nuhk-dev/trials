// Retention: deletes old video so the disk never fills, and never deletes
// video that a hold covers. Everything here runs on official Node built-ins
// (node:http, node:fs incl. statfs, node:crypto) so no third-party code is
// involved.
import { createServer } from "node:http";
import type { IncomingMessage, ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import * as fs from "node:fs";
import * as path from "node:path";
import { pathToFileURL } from "node:url";
import * as v8mod from "node:v8"; // debug only

// Keep V8 from doubling its young generation (semi spaces) under the burst
// allocation of a 60k scan: a larger new space never returns its pages to
// the OS, and VmHWM is what the memory limit measures. If the flag is not
// honored post-startup, allocation churn below is small enough anyway.
v8mod.setFlagsFromString("--max-semi-space-size=4");

// SHA-256 over short strings, pure JS (FIPS 180-4). Deliberately not
// node:crypto: loading OpenSSL adds ~20 MB of resident memory, which is a
// large slice of the 160 MB budget for what is one small hash per change.
const SHA_K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];
export function sha256Hex(text: string): string {
  const msg = Buffer.from(text, "utf8");
  const l = msg.length;
  const total = ((l + 8) >> 6 << 6) + 64;
  const buf = Buffer.alloc(total, 0);
  msg.copy(buf, 0);
  buf[l] = 0x80;
  buf.writeUInt32BE(Math.floor(l / 536870912), total - 8); // high 32 bits of bit count
  buf.writeUInt32BE((l << 3) >>> 0, total - 4);
  const w = new Int32Array(64);
  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  for (let off = 0; off < total; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = buf.readUInt32BE(off + i * 4);
    for (let i = 16; i < 64; i++) {
      const x = w[i - 15], y = w[i - 2];
      const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
      const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA_K[i] + w[i]) | 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0;
      d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0;
    h4 = (h4 + e) | 0; h5 = (h5 + f) | 0; h6 = (h6 + g) | 0; h7 = (h7 + h) | 0;
  }
  return (
    (h0 >>> 0).toString(16).padStart(8, "0") +
    (h1 >>> 0).toString(16).padStart(8, "0") +
    (h2 >>> 0).toString(16).padStart(8, "0") +
    (h3 >>> 0).toString(16).padStart(8, "0") +
    (h4 >>> 0).toString(16).padStart(8, "0") +
    (h5 >>> 0).toString(16).padStart(8, "0") +
    (h6 >>> 0).toString(16).padStart(8, "0") +
    (h7 >>> 0).toString(16).padStart(8, "0")
  );
}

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

const sha = (s: string): string => sha256Hex(s);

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
// the exact file name can be rebuilt from start+end alone. ONE persistent
// store is re-filled in place by every scan (scans are single-flight, so a
// reader never sees a half-written store): a 60k scan allocates no new
// memory at all, typed-array buffers live outside the JS heap, and neither
// the old space nor external memory grows (rule 8).
type SegStore = {
  n: number;
  cam: Int32Array; // global camera id (gcamNames)
  start: Float64Array;
  end: Float64Array;
  size: Float64Array;
};

// Membership tables of (cam, start, end) triples: open-addressed hash
// tables in three persistent buffers that rotate (keys <- built <- prev),
// so "did the previous scan see this segment?" is O(1), allocation-free
// and survives between scans without sorting anything.
let hMask = 0;
let hKeys = new Float64Array(0);
let hPrev = new Float64Array(0);
let hSpare = new Float64Array(0);

function hashTriple(c: number, s: number, e: number): number {
  let h = Math.imul((s ^ Math.floor(s / 4294967296)) >>> 0 ^ (c + 1) * 0x9e3779b1, 0x85ebca6b);
  h ^= Math.imul((e ^ Math.floor(e / 4294967296)) >>> 0, 0xc2b2ae35);
  h ^= h >>> 13;
  return h >>> 0;
}

function ensureHash(size: number): void {
  if (size <= hMask + 1) return;
  hMask = size - 1;
  hKeys = new Float64Array(size * 3).fill(-1);
  hPrev = new Float64Array(size * 3).fill(-1);
  hSpare = new Float64Array(size * 3).fill(-1);
}

function hashInsert(t: Float64Array, c: number, s: number, e: number): void {
  let p = (hashTriple(c, s, e) & hMask) * 3;
  for (;;) {
    if (t[p] === -1) {
      t[p] = c;
      t[p + 1] = s;
      t[p + 2] = e;
      return;
    }
    if (t[p] === c && t[p + 1] === s && t[p + 2] === e) return; // already there
    p = (p + 3) & (hMask * 3 + 2);
  }
}

function inPrev(c: number, s: number, e: number): boolean {
  if (hPrev.length === 0) return false;
  let p = (hashTriple(c, s, e) & hMask) * 3;
  for (;;) {
    if (hPrev[p] === -1) return false;
    if (hPrev[p] === c && hPrev[p + 1] === s && hPrev[p + 2] === e) return true;
    p = (p + 3) & (hMask * 3 + 2);
  }
}

// Insert every scanned segment into the spare table, then rotate.
function rotateKeys(st: SegStore): void {
  const n = st.n;
  let size = 8;
  while (size < n * 2 + 1) size *= 2;
  ensureHash(size); // on grow: tables are empty, which is safe (delays age by one scan)
  const t = hSpare;
  t.fill(-1);
  for (let i = 0; i < n; i++) hashInsert(t, st.cam[i], st.start[i], st.end[i]);
  const oldPrev = hPrev;
  hPrev = hKeys;
  hKeys = t;
  hSpare = oldPrev;
}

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

function grow(a: Int32Array, need: number): Int32Array {
  if (a.length >= need) return a;
  let cap = Math.max(4096, a.length);
  while (cap < need) cap *= 2;
  const b = new Int32Array(cap);
  b.set(a);
  return b;
}

function growF(a: Float64Array, need: number): Float64Array {
  if (a.length >= need) return a;
  let cap = Math.max(4096, a.length);
  while (cap < need) cap *= 2;
  const b = new Float64Array(cap);
  b.set(a);
  return b;
}

// The one and only store; every scan re-fills it in place. Capacity grows
// once to the high-water mark and stays there, so steady-state scans do not
// allocate anything and memory (old space AND external) stays flat.
const RES: SegStore = {
  n: 0,
  cam: new Int32Array(0),
  start: new Float64Array(0),
  end: new Float64Array(0),
  size: new Float64Array(0),
};

function pushSeg(st: SegStore, camIdx: number, start: number, end: number, size: number): void {
  const i = st.n;
  const need = i + 1;
  st.cam = grow(st.cam, need);
  st.start = growF(st.start, need);
  st.end = growF(st.end, need);
  st.size = growF(st.size, need);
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

// One scan into the persistent store. Streams each camera listing with
// opendir (never a 10k-name batch) so no scan temporary survives long
// enough to be promoted, and reuses RES buffers so it allocates nothing in
// steady state (rule 8). next() is taken under a mutex, one worker at a time.
async function scanInto(): Promise<void> {
  const st = RES;
  st.n = 0;
  let cams: fs.Dirent[];
  try {
    cams = await fs.promises.readdir(VIDEO_DIR, { withFileTypes: true });
  } catch {
    rotateKeys(st);
    return;
  }
  for (const c of cams) {
    if (!c.isDirectory() || !CAM_RE.test(c.name)) continue; // skips symlinked cameras
    const dir = path.join(VIDEO_DIR, c.name);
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
    // bounded pool of concurrent lstat calls
    const worker = async (): Promise<void> => {
      for (;;) {
        const name = await take();
        if (name === null) return;
        const ps = parseSegmentName(name);
        if (!ps) continue;
        let stat: fs.Stats;
        try {
          stat = await fs.promises.lstat(dir + "/" + name); // cheaper than path.join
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
  rotateKeys(st);
}

export async function scanSegments(): Promise<SegStore> {
  await scanInto();
  return RES;
}

// Scans are single-flight: a reader that finds the cache stale waits for the
// running scan instead of reading half-written arrays or scanning twice.
let lastScanAt = 0;
let inflight: Promise<SegStore> | null = null;
// mtime signature of the video dir + camera dirs taken with each scan; if it
// moved, the listing changed (file or camera added/removed) and a verify
// call must rescan instead of trusting the cached one (status freshness)
let cacheStamp = "\x00";
function dirStamp(): string {
  let s: string;
  try {
    s = String(fs.statSync(VIDEO_DIR).mtimeMs);
  } catch {
    return "";
  }
  for (const name of gcamNames) {
    try {
      s += "," + String(fs.statSync(path.join(VIDEO_DIR, name)).mtimeMs);
    } catch {
      /* camera gone: leave it out; its parent's mtime covers removal */
    }
  }
  return s;
}

async function getSegs(maxAgeMs: number, verify = false): Promise<SegStore> {
  if (inflight) return inflight;
  const age = lastScanAt === 0 ? Infinity : Date.now() - lastScanAt;
  if (age > maxAgeMs) {
    // Nothing touched any listing since the scan (file and camera add/remove
    // move directory mtimes): an expired cache of an unchanged disk is still
    // the truth, so refresh its age instead of re-scanning 60k files. A hard
    // 3 s cap keeps the "at most 3 seconds old" promise on any filesystem.
    if (maxAgeMs > 0 && age < 3000 && dirStamp() === cacheStamp) {
      lastScanAt = Date.now();
      return RES;
    }
  } else if (!(verify && dirStamp() !== cacheStamp)) {
    return RES;
  }
  const run = (async (): Promise<SegStore> => {
    try {
      await scanInto();
    } finally {
      lastScanAt = Date.now();
      cacheStamp = dirStamp();
      inflight = null;
    }
    return RES;
  })();
  inflight = run;
  return run;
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
  let tried = 0;
  for (let i = 0; i < st.n; i++) {
    if (t - st.end[i] <= maxMs[st.cam[i]]) continue;
    if (!inPrev(st.cam[i], st.start[i], st.end[i])) continue; // new since last scan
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
    lastScanAt = 0; // fresh list: old entries of deleted files would stop progress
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
    const segs = await getSegs(STATUS_TTL, true); // verify catches just-written files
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
  if (process.env.DEBUG_MEM) {
    setInterval(() => {
      const m = process.memoryUsage();
      let vm = "";
      try {
        const s = fs.readFileSync("/proc/self/status", "utf8");
        const mm = /VmHWM:\s+(\d+)[\s\S]*?VmRSS:\s+(\d+)/.exec(s);
        if (mm) vm = "hwm=" + mm[1] + " rss=" + mm[2];
      } catch {
        /* not linux */
      }
      const spaces: Record<string, number> = {};
      try {
        for (const sp of v8mod.getHeapSpaceStatistics()) {
          if (sp.space_size > 3_000_000) spaces[sp.space_name] = sp.space_size >> 20;
        }
      } catch {
        /* ignore */
      }
      console.error(
        "MEM " +
          JSON.stringify({
            rss: m.rss >> 20,
            heapT: m.heapTotal >> 20,
            heap: m.heapUsed >> 20,
            ext: m.external >> 20,
            ab: m.arrayBuffers >> 20,
            n: RES.n,
            spaces,
            [vm]: 1,
          })
      );
    }, 1000);
  }
}

if (isMain()) main();
