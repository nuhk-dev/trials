// Retention service: deletes old video segments so the video disk never fills,
// never deletes held segments, and refuses to delete when its records are not trustworthy.
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { createHash } from 'node:crypto';
import type { AddressInfo } from 'node:net';

// Rule 8: V8 heap caps cannot be set at runtime (probed: setFlagsFromString for
// --max-old-space-size/--max-heap-size/--max-semi-space-size is a no-op in Node 24), so
// memory stays low structurally: scans reuse one buffer and intern names so sweep
// garbage never promotes, and /status caches.

const CAM_RE = /^[a-z0-9-]{1,40}$/;
const SEG_RE = /^(\d{13})-([1-9]\d{0,4})\.mp4$/;
const STATE_BASENAME = 'state.json';
const MAX_BODY = 1 << 20;
const CLOCK_CAP_MS = 600_000; // rule 4: time is never later than 10 min after the newest segment end
const STATUS_CACHE_MS = 2500; // status answers are at most 3 s old; stay under that with margin

type CamLimits = { min: number; max: number };
type Policy = { reserve: number; cameras: Record<string, CamLimits> };
type Hold = { id: string; camera: string; from: number; to: number };
type Kind = 'missing' | 'damaged' | 'ok';
type State = { kind: Kind; policy: Policy | null; holds: Hold[] };
// Segments live in ONE reused buffer of packed typed arrays: per-sweep object/array garbage
// is what pushed RSS past 160 MB, and 60k-element plain arrays are V8 large objects.
type SegBuf = {
  cap: number;
  n: number;
  starts: Float64Array;
  ends: Float64Array;
  camIdx: Int32Array;
  names: string[];
  cams: string[]; // camera directory names, one per camera seen
};
type Checks = Map<string, Array<[number, number]>>;

// Name strings from readdir are interned so the per-sweep copies die in the young
// generation; the canonical set (≈60k strings) is the only permanent part.
const interned = new Map<string, string>();
function intern(s: string): string {
  const c = interned.get(s);
  if (c !== undefined) return c;
  if (interned.size > 250_000) interned.clear();
  interned.set(s, s);
  return s;
}

function makeBuf(): SegBuf {
  return { cap: 0, n: 0, starts: new Float64Array(0), ends: new Float64Array(0), camIdx: new Int32Array(0), names: [], cams: [] };
}

function growSegBuf(buf: SegBuf, need: number): void {
  let cap = buf.cap === 0 ? 1024 : buf.cap * 2;
  if (cap < need) cap = need;
  const s = new Float64Array(cap);
  s.set(buf.starts.subarray(0, buf.n));
  const e = new Float64Array(cap);
  e.set(buf.ends.subarray(0, buf.n));
  const c = new Int32Array(cap);
  c.set(buf.camIdx.subarray(0, buf.n));
  while (buf.names.length < cap) buf.names.push('');
  buf.starts = s;
  buf.ends = e;
  buf.camIdx = c;
  buf.cap = cap;
}

// Streams one entry at a time (opendir) so no 60k Dirent array is built.
function scanInto(videoDir: string, buf: SegBuf): void {
  buf.n = 0;
  buf.cams.length = 0;
  let cams: fs.Dirent[];
  try {
    cams = fs.readdirSync(videoDir, { withFileTypes: true });
  } catch {
    return;
  }
  let count = 0;
  for (const d of cams) {
    if (!d.isDirectory() || !CAM_RE.test(d.name)) continue; // camera dirs are real dirs, never links
    let od: ReturnType<typeof fs.opendirSync>;
    try {
      od = fs.opendirSync(path.join(videoDir, d.name));
    } catch {
      continue;
    }
    let camIdx = -1;
    try {
      let ent: fs.Dirent | null;
      while ((ent = od.readSync()) !== null) {
        if (!ent.isFile()) continue; // never links, dirs, fifos...
        const m = SEG_RE.exec(ent.name);
        if (m === null) continue;
        const length = Number(m[2]);
        if (length > 60000) continue;
        if (count >= buf.cap) growSegBuf(buf, count + 1);
        if (camIdx === -1) {
          camIdx = buf.cams.length;
          buf.cams.push(intern(d.name));
        }
        const start = Number(m[1]);
        buf.starts[count] = start;
        buf.ends[count] = start + length;
        buf.camIdx[count] = camIdx;
        buf.names[count] = intern(ent.name);
        count++;
      }
    } catch {
      /* directory vanished mid-scan */
    }
    try {
      od.closeSync();
    } catch {
      /* ignore */
    }
  }
  buf.n = count;
}

export type Config = { videoDir: string; stateDir: string; clockFile: string; port?: number; sweepMs?: number };
export type App = { port: number; sweep: () => Promise<void>; close: () => Promise<void> };

const isInt = (x: unknown): x is number => typeof x === 'number' && Number.isInteger(x);
const isPlainObj = (x: unknown): x is Record<string, unknown> =>
  typeof x === 'object' && x !== null && !Array.isArray(x);

function validLimits(x: unknown): CamLimits | null {
  if (!isPlainObj(x)) return null;
  const min = x['min'];
  const max = x['max'];
  if (!isInt(min) || !isInt(max) || min < 0 || max < min) return null;
  return { min, max };
}

function validPolicy(x: unknown): Policy | null {
  if (!isPlainObj(x)) return null;
  const reserve = x['reserve'];
  const cameras = x['cameras'];
  if (!isInt(reserve) || reserve < 0) return null;
  if (!isPlainObj(cameras)) return null;
  const out: Record<string, CamLimits> = {};
  for (const [k, v] of Object.entries(cameras)) {
    if (k !== '*' && !CAM_RE.test(k)) return null;
    const lim = validLimits(v);
    if (!lim) return null;
    out[k] = lim;
  }
  if (!Object.prototype.hasOwnProperty.call(out, '*')) return null;
  return { reserve, cameras: out };
}

function validHold(x: unknown): Hold | null {
  if (!isPlainObj(x)) return null;
  const id = x['id'];
  const camera = x['camera'];
  const from = x['from'];
  const to = x['to'];
  if (typeof id !== 'string' || !CAM_RE.test(id)) return null;
  if (typeof camera !== 'string' || !CAM_RE.test(camera)) return null;
  if (!isInt(from) || !isInt(to) || from < 0 || to < 0 || from >= to) return null;
  return { id, camera, from, to };
}

// ---------- state records (state disk) ----------

function encodeState(st: State): string {
  const payload = JSON.stringify({ policy: st.policy, holds: st.holds });
  return createHash('sha256').update(payload, 'utf8').digest('hex') + '\n' + payload;
}

function decodeState(raw: Buffer): { policy: Policy | null; holds: Hold[] } | null {
  const text = raw.toString('utf8');
  const i = text.indexOf('\n');
  if (i < 0) return null;
  const hex = text.slice(0, i);
  const payload = text.slice(i + 1);
  if (!/^[0-9a-f]{64}$/.test(hex)) return null;
  if (createHash('sha256').update(payload, 'utf8').digest('hex') !== hex) return null;
  let obj: unknown;
  try {
    obj = JSON.parse(payload);
  } catch {
    return null;
  }
  if (!isPlainObj(obj)) return null;
  const rawPolicy = obj['policy'];
  let policy: Policy | null = null;
  if (rawPolicy !== null) {
    policy = validPolicy(rawPolicy);
    if (policy === null) return null;
  }
  const rawHolds = obj['holds'];
  if (!Array.isArray(rawHolds)) return null;
  const holds: Hold[] = [];
  const seen = new Set<string>();
  for (const h of rawHolds) {
    const hv = validHold(h);
    if (hv === null || seen.has(hv.id)) return null;
    seen.add(hv.id);
    holds.push(hv);
  }
  return { policy, holds };
}

function loadStateSync(stateDir: string): State {
  try {
    fs.mkdirSync(stateDir, { recursive: true });
  } catch {
    return { kind: 'damaged', policy: null, holds: [] }; // records cannot be read
  }
  let raw: Buffer;
  try {
    raw = fs.readFileSync(path.join(stateDir, STATE_BASENAME));
  } catch (e) {
    const code = (e as { code?: string }).code;
    return code === 'ENOENT'
      ? { kind: 'missing', policy: null, holds: [] }
      : { kind: 'damaged', policy: null, holds: [] };
  }
  const v = decodeState(raw);
  return v === null ? { kind: 'damaged', policy: null, holds: [] } : { kind: 'ok', ...v };
}

// Atomic + durable: temp file, fsync, rename, fsync dir. Throws (e.g. ENOSPC) on failure,
// leaving the previous record intact. Runs synchronously so callers commit under a lock.
function persistSync(stateDir: string, st: State, seq: number): void {
  const data = encodeState(st);
  const tmp = path.join(stateDir, `.tmp-${process.pid}-${seq}`);
  let fd = -1;
  try {
    fd = fs.openSync(tmp, 'wx');
    fs.writeFileSync(fd, data, 'utf8');
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = -1;
    fs.renameSync(tmp, path.join(stateDir, STATE_BASENAME));
    const dfd = fs.openSync(stateDir, 'r');
    try {
      fs.fsyncSync(dfd);
    } finally {
      fs.closeSync(dfd);
    }
  } finally {
    if (fd !== -1) {
      try {
        fs.closeSync(fd);
      } catch {
        /* ignore */
      }
    }
    try {
      fs.unlinkSync(tmp);
    } catch {
      /* ignore */
    }
  }
}

function freeSync(dir: string): number {
  try {
    // Node 24 StatFs uses POSIX statfs(2) names (bavail, bsize); older Node used available.
    const s = fs.statfsSync(dir) as unknown as { bsize: number | bigint; bavail?: number | bigint; available?: number | bigint };
    const bavail = s.bavail ?? s.available;
    const free = Number(s.bsize) * Number(bavail);
    return Number.isSafeInteger(free) && free >= 0 ? free : Number.POSITIVE_INFINITY;
  } catch {
    return Number.POSITIVE_INFINITY; // cannot tell; treat as not short (never delete on doubt)
  }
}

function readClockSync(file: string): number | null {
  try {
    const raw = fs.readFileSync(file, 'utf8').trim();
    if (!/^[+-]?\d+$/.test(raw)) return null;
    const n = Number(raw);
    return Number.isSafeInteger(n) ? n : null;
  } catch {
    return null;
  }
}

// ---------- holds: merged, sorted, per-camera intervals (a hold covers only its own camera) ----------

function buildChecks(holds: readonly Hold[]): Checks {
  const byCam = new Map<string, Array<[number, number]>>();
  for (const h of holds) {
    let iv = byCam.get(h.camera);
    if (iv === undefined) {
      iv = [];
      byCam.set(h.camera, iv);
    }
    iv.push([h.from, h.to]);
  }
  for (const [cam, iv] of byCam) {
    iv.sort((a, b) => a[0] - b[0]);
    const merged: Array<[number, number]> = [];
    for (const [a, b] of iv) {
      const last = merged[merged.length - 1];
      if (last !== undefined && a <= last[1]) {
        if (b > last[1]) last[1] = b;
      } else {
        merged.push([a, b]);
      }
    }
    byCam.set(cam, merged);
  }
  return byCam;
}

// Half-open overlap of [start, end) with any merged [from, to) of this camera.
function covered(checks: Checks, cam: string, start: number, end: number): boolean {
  const iv = checks.get(cam);
  if (iv === undefined) return false;
  let lo = 0;
  let hi = iv.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (iv[mid][1] <= start) lo = mid + 1;
    else hi = mid;
  }
  return lo < iv.length && iv[lo][0] < end;
}

// ---------- app ----------

export async function startApp(cfg: Config): Promise<App> {
  const videoDir = cfg.videoDir;
  const stateDir = cfg.stateDir;
  let st: State = loadStateSync(stateDir);
  let statusCache: { t: number; data: Record<string, unknown> } | null = null;
  let holdsVersion = 0; // bumped whenever the live set of holds changes
  let tmpSeq = 0;

  const limitsFor = (policy: Policy, cam: string): CamLimits => policy.cameras[cam] ?? policy.cameras['*'];

  // Fully synchronous: runs atomically with respect to HTTP handlers, so no hold answered
  // "during" a sweep can be undone by that sweep — every sweep decision re-reads live holds,
  // and a handler can only interleave between whole sweeps, never between a check and a delete.
  const seg = makeBuf(); // shared by sweeps and status; both are synchronous, so never concurrent

  function sweepSync(): void {
    if (st.kind !== 'ok' || st.policy === null) return; // rule 6
    const policy = st.policy;
    scanInto(videoDir, seg);
    const n = seg.n;
    if (n === 0) return;
    const clock = readClockSync(cfg.clockFile);
    const clockOk = clock !== null;
    let newestEnd = Number.NEGATIVE_INFINITY;
    for (let i = 0; i < n; i++) if (seg.ends[i] > newestEnd) newestEnd = seg.ends[i];
    let t: number = clockOk ? (clock as number) : 0;
    if (clockOk && Number.isFinite(newestEnd)) t = Math.min(t, newestEnd + CLOCK_CAP_MS); // rule 4

    let checks: Checks = new Map();
    let ver = -1;
    const isHeld = (i: number): boolean => {
      if (ver !== holdsVersion) {
        checks = buildChecks(st.holds); // live: sees every hold committed so far
        ver = holdsVersion;
      }
      return covered(checks, seg.cams[seg.camIdx[i]], seg.starts[i], seg.ends[i]);
    };

    // per-camera directory paths and limits, indexed like camIdx
    const dirs: string[] = seg.cams.map((c) => path.join(videoDir, c));
    const limits = seg.cams.map((c) => limitsFor(policy, c));

    let deleted = false;
    const del = (i: number): void => {
      try {
        fs.unlinkSync(path.join(dirs[seg.camIdx[i]], seg.names[i])); // unlink never follows links
        deleted = true;
      } catch {
        /* gone, busy, permission... rule 5: failures never block the others */
      }
    };

    // rule 3: age (skipped when the clock is unreadable — rule 4)
    if (clockOk) {
      for (let i = 0; i < n; i++) {
        if (t - seg.ends[i] > limits[seg.camIdx[i]].max * 1000 && !isHeld(i)) del(i);
      }
    }

    // rule 2: space
    let free = freeSync(videoDir);
    if (free < policy.reserve) {
      const cand: number[] = [];
      for (let i = 0; i < n; i++) if (!isHeld(i)) cand.push(i);
      cand.sort((a, b) => seg.starts[a] - seg.starts[b] || (seg.camIdx[a] - seg.camIdx[b]));
      const phase1: number[] = [];
      const phase2: number[] = [];
      for (const i of cand) {
        // clock unreadable => every segment counts as inside its min => phase1 is empty
        if (clockOk && t - seg.ends[i] > limits[seg.camIdx[i]].min * 1000) phase1.push(i);
        else phase2.push(i);
      }
      for (const i of phase1.concat(phase2)) {
        if (isHeld(i)) continue; // re-check live right before unlinking
        del(i);
        if (freeSync(videoDir) >= policy.reserve) break; // delete until not short, stop there
      }
    }
    if (deleted) statusCache = null;
  }

  function statusDataSync(): Record<string, unknown> {
    if (statusCache !== null && Date.now() - statusCache.t < STATUS_CACHE_MS) return statusCache.data;
    const free = freeSync(videoDir);
    scanInto(videoDir, seg);
    const n = seg.n;
    const dirs: string[] = seg.cams.map((c) => path.join(videoDir, c));
    let bytes = 0;
    for (let i = 0; i < n; i++) {
      try {
        bytes += fs.statSync(path.join(dirs[seg.camIdx[i]], seg.names[i])).size;
      } catch {
        /* vanished between scan and stat */
      }
    }
    const checks = buildChecks(st.holds);
    let held = 0;
    for (let i = 0; i < n; i++) {
      if (covered(checks, seg.cams[seg.camIdx[i]], seg.starts[i], seg.ends[i])) held++;
    }
    let state: string;
    if (st.kind !== 'ok' || st.policy === null) state = 'stopped';
    else state = free < st.policy.reserve ? 'short' : 'ok';
    const data = { state, free, segments: n, bytes, held };
    statusCache = { t: Date.now(), data };
    return data;
  }

  // One serialized critical section for every change (PUT /policy, PUT /hold, DELETE /hold):
  // read-modify-write runs synchronously start to finish, so concurrent changes queue up
  // and cannot overwrite each other. A 200 is answered only after the record is durable.
  let mutateQ: Promise<unknown> = Promise.resolve();
  function mutate(fn: () => void): Promise<void> {
    const p = mutateQ.then(fn, fn);
    mutateQ = p.then(
      () => undefined,
      () => undefined
    );
    return p;
  }

  const commit = (next: State): number => {
    // runs inside mutate(): returns the status code to answer
    try {
      persistSync(stateDir, next, ++tmpSeq);
    } catch {
      return 507; // rule 7: disk full / unwritable; in-memory state untouched
    }
    st = next;
    holdsVersion++;
    statusCache = null;
    return 200;
  };

  const json = (res: http.ServerResponse, code: number, obj: unknown): void => {
    const body = JSON.stringify(obj);
    try {
      res.writeHead(code, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) });
      res.end(body);
    } catch {
      /* client gone */
    }
  };

  const readJson = async (req: http.IncomingMessage): Promise<unknown> => {
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const c of req) {
      size += (c as Buffer).length;
      if (size > MAX_BODY) throw new Error('body too large');
      chunks.push(c as Buffer);
    }
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  };

  const handle = async (req: http.IncomingMessage, res: http.ServerResponse): Promise<void> => {
    let pathname: string;
    try {
      pathname = decodeURIComponent(new URL(req.url ?? '/', 'http://127.0.0.1').pathname);
    } catch {
      return json(res, 404, {});
    }
    const m = req.method ?? 'GET';

    if (pathname === '/status') {
      if (m !== 'GET') return json(res, 405, {});
      return json(res, 200, statusDataSync());
    }
    if (pathname === '/holds') {
      if (m !== 'GET') return json(res, 405, {});
      const holds = st.holds.map((h) => ({ id: h.id, camera: h.camera, from: h.from, to: h.to }));
      holds.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
      return json(res, 200, { holds });
    }
    if (pathname === '/policy') {
      if (m !== 'PUT') return json(res, 405, {});
      let body: unknown = null;
      let malformed = false;
      try {
        body = await readJson(req);
      } catch {
        malformed = true;
      }
      return mutate(() => {
        if (st.kind === 'damaged') return json(res, 503, {}); // rule 6
        if (malformed) return json(res, 400, {});
        const policy = validPolicy(body);
        if (policy === null) return json(res, 400, {});
        return json(res, commit({ kind: 'ok', policy, holds: st.holds }), {});
      });
    }
    if (pathname === '/hold') {
      if (m !== 'PUT') return json(res, 405, {});
      let body: unknown = null;
      let malformed = false;
      try {
        body = await readJson(req);
      } catch {
        malformed = true;
      }
      const hold = malformed ? null : validHold(body);
      return mutate(() => {
        if (st.kind === 'damaged') return json(res, 503, {});
        if (hold === null) return json(res, 400, {});
        const ex = st.holds.find((h) => h.id === hold.id);
        if (ex !== undefined) {
          // same id, same content => 200; same id, anything different => 409
          const same = ex.camera === hold.camera && ex.from === hold.from && ex.to === hold.to;
          return json(res, same ? 200 : 409, {});
        }
        return json(res, commit({ kind: 'ok', policy: st.policy, holds: [...st.holds, hold] }), {});
      });
    }
    if (pathname.startsWith('/hold/')) {
      const id = pathname.slice('/hold/'.length);
      if (m !== 'DELETE') return json(res, 405, {});
      return mutate(() => {
        if (st.kind === 'damaged') return json(res, 503, {});
        if (!st.holds.some((h) => h.id === id)) return json(res, 404, {});
        return json(res, commit({ kind: 'ok', policy: st.policy, holds: st.holds.filter((h) => h.id !== id) }), {});
      });
    }
    return json(res, 404, {});
  };

  const server = http.createServer((req, res) => {
    handle(req, res).catch(() => {
      try {
        json(res, 400, {});
      } catch {
        /* ignore */
      }
    });
  });

  await new Promise<void>((resolve) => server.listen(cfg.port ?? 0, '127.0.0.1', resolve));
  const port = (server.address() as AddressInfo).port;
  const timer = setInterval(() => {
    try {
      sweepSync();
    } catch {
      /* a sweep must never take the service down */
    }
  }, cfg.sweepMs ?? 250);
  timer.unref();

  return {
    port,
    sweep: async () => {
      sweepSync();
    },
    close: async () => {
      clearInterval(timer);
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

async function main(): Promise<void> {
  const app = await startApp({
    videoDir: process.env.VIDEO_DIR ?? '',
    stateDir: process.env.STATE_DIR ?? '',
    clockFile: process.env.CLOCK_FILE ?? '',
    port: Number(process.env.PORT ?? '0'),
  });
  void app;
}

if (import.meta.main) {
  main().catch((e: unknown) => {
    console.error(e);
    process.exit(1);
  });
}
