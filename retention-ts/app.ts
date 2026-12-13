// Retention service: deletes old video segments so the video disk never fills,
// never deletes held segments, and refuses to delete when its records are not trustworthy.
import http from 'node:http';
import fsp from 'node:fs/promises';
import type { Dirent } from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import type { AddressInfo } from 'node:net';

const CAM_RE = /^[a-z0-9-]{1,40}$/;
const SEG_RE = /^(\d{13})-([1-9]\d{0,4})\.mp4$/;
const STATE_BASENAME = 'state.json';
const MAX_BODY = 1 << 20;
const CLOCK_CAP_MS = 600_000; // rule 4: time is never later than 10 min after newest segment end

type CamLimits = { min: number; max: number };
type Policy = { reserve: number; cameras: Record<string, CamLimits> };
type Hold = { id: string; camera: string; from: number; to: number };
type Segment = { camera: string; start: number; length: number; end: number; path: string };
type Kind = 'missing' | 'damaged' | 'ok';
type State = { kind: Kind; policy: Policy | null; holds: Hold[] };

export type Config = { videoDir: string; stateDir: string; clockFile: string; port?: number; sweepMs?: number };
export type App = { port: number; sweep: () => Promise<void>; close: () => Promise<void> };

type FHandle = Awaited<ReturnType<typeof fsp.open>>;
type FsStats = { size: number };
type StatfsLike = { bsize: number | bigint; bavail?: number | bigint; available?: number | bigint };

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

async function loadState(stateDir: string): Promise<State> {
  try {
    await fsp.mkdir(stateDir, { recursive: true });
  } catch {
    return { kind: 'damaged', policy: null, holds: [] }; // records cannot be read
  }
  let raw: Buffer;
  try {
    raw = await fsp.readFile(path.join(stateDir, STATE_BASENAME));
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
// leaving the previous record intact.
async function writeStateFile(stateDir: string, st: State): Promise<void> {
  const data = encodeState(st);
  const tmp = path.join(stateDir, '.tmp-' + process.pid + '-' + Math.random().toString(36).slice(2, 10));
  let fh: FHandle | null = null;
  try {
    fh = await fsp.open(tmp, 'wx');
    await fh.writeFile(data, 'utf8');
    await fh.sync();
    await fh.close();
    fh = null;
    await fsp.rename(tmp, path.join(stateDir, STATE_BASENAME));
    let dh: FHandle | null = null;
    try {
      dh = await fsp.open(stateDir, 'r');
      await dh.sync();
    } finally {
      if (dh !== null) await dh.close();
    }
  } finally {
    if (fh !== null) {
      try {
        await fh.close();
      } catch {
        /* ignore */
      }
    }
    try {
      await fsp.unlink(tmp);
    } catch {
      /* ignore */
    }
  }
}

// ---------- video scan ----------

async function scanSegments(videoDir: string): Promise<Segment[]> {
  const out: Segment[] = [];
  let cams: Dirent[];
  try {
    cams = await fsp.readdir(videoDir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const d of cams) {
    if (!d.isDirectory() || !CAM_RE.test(d.name)) continue;
    const dir = path.join(videoDir, d.name);
    let files: Dirent[];
    try {
      files = await fsp.readdir(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const f of files) {
      if (!f.isFile()) continue; // never links, dirs, fifos...
      const m = SEG_RE.exec(f.name);
      if (m === null) continue;
      const length = Number(m[2]);
      if (length < 1 || length > 60000) continue;
      const start = Number(m[1]);
      out.push({ camera: d.name, start, length, end: start + length, path: path.join(dir, f.name) });
    }
  }
  return out;
}

async function getFree(dir: string): Promise<number> {
  try {
    // Node 24 StatFs uses POSIX statfs(2) names (bavail, bsize); older Node used available.
    const s = (await fsp.statfs(dir)) as unknown as StatfsLike;
    const bavail = s.bavail ?? s.available;
    const free = Number(s.bsize) * Number(bavail);
    return Number.isSafeInteger(free) && free >= 0 ? free : Number.POSITIVE_INFINITY;
  } catch {
    return Number.POSITIVE_INFINITY; // cannot tell; treat as not short (never delete on doubt)
  }
}

async function readClock(file: string): Promise<number | null> {
  try {
    const raw = (await fsp.readFile(file, 'utf8')).trim();
    if (!/^[+-]?\d+$/.test(raw)) return null;
    const n = Number(raw);
    return Number.isSafeInteger(n) ? n : null;
  } catch {
    return null;
  }
}

// Overlap check against merged, sorted hold intervals.
function makeHeldCheck(holds: Hold[]): (s: Segment) => boolean {
  const iv = holds.map((h) => [h.from, h.to] as [number, number]).sort((a, b) => a[0] - b[0]);
  const merged: Array<[number, number]> = [];
  for (const [a, b] of iv) {
    const last = merged[merged.length - 1];
    if (last !== undefined && a <= last[1]) {
      if (b > last[1]) last[1] = b;
    } else {
      merged.push([a, b]);
    }
  }
  return (s: Segment): boolean => {
    let lo = 0;
    let hi = merged.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (merged[mid][1] <= s.start) lo = mid + 1;
      else hi = mid;
    }
    return lo < merged.length && merged[lo][0] < s.end;
  };
}

async function safeUnlink(p: string): Promise<void> {
  try {
    const st = await fsp.lstat(p);
    if (!st.isFile()) return;
    await fsp.unlink(p);
  } catch {
    /* rule 5: a file that cannot be deleted never stops the others */
  }
}

// ---------- app ----------

export async function startApp(cfg: Config): Promise<App> {
  let st: State = await loadState(cfg.stateDir);
  let statusCache: { t: number; data: Record<string, unknown> } | null = null;
  let writeQ: Promise<unknown> = Promise.resolve();

  const persist = (next: State): Promise<void> => {
    const run = () => writeStateFile(cfg.stateDir, next);
    const p = writeQ.then(run, run);
    writeQ = p.then(
      () => undefined,
      () => undefined
    );
    return p;
  };

  const limitsFor = (policy: Policy, cam: string): CamLimits => policy.cameras[cam] ?? policy.cameras['*'];

  async function sweep(): Promise<void> {
    if (st.kind !== 'ok' || st.policy === null) return; // rule 6
    const policy = st.policy;
    const clock = await readClock(cfg.clockFile);
    const clockOk = clock !== null;
    const segs = await scanSegments(cfg.videoDir);
    const held = makeHeldCheck(st.holds);
    let newestEnd = Number.NEGATIVE_INFINITY;
    for (const s of segs) if (s.end > newestEnd) newestEnd = s.end;
    let t: number = clockOk ? (clock as number) : 0;
    if (clockOk && Number.isFinite(newestEnd)) t = Math.min(t, newestEnd + CLOCK_CAP_MS); // rule 4

    let deleted = false;

    // rule 3: age (skipped when clock is unreadable — rule 4)
    if (clockOk) {
      for (const s of segs) {
        const lim = limitsFor(policy, s.camera);
        if (t - s.end > lim.max * 1000 && !held(s)) {
          await safeUnlink(s.path);
          deleted = true;
        }
      }
    }

    // rule 2: space
    let free = await getFree(cfg.videoDir);
    if (free < policy.reserve) {
      const cand = segs.filter((s) => !held(s));
      cand.sort((a, b) => a.start - b.start || (a.camera < b.camera ? -1 : a.camera > b.camera ? 1 : 0));
      const phase1: Segment[] = [];
      const phase2: Segment[] = [];
      for (const s of cand) {
        const lim = limitsFor(policy, s.camera);
        // clock unreadable => every segment counts as inside its min => phase1 empty
        if (clockOk && t - s.end > lim.min * 1000) phase1.push(s);
        else phase2.push(s);
      }
      for (const s of phase1.concat(phase2)) {
        await safeUnlink(s.path);
        deleted = true;
        free = await getFree(cfg.videoDir);
        if (free >= policy.reserve) break;
      }
    }
    if (deleted) statusCache = null;
  }

  // Sweeps are serialized: an explicit sweep always runs after any in-flight one.
  let sweepQ: Promise<void> = Promise.resolve();
  const sweepNow = (): Promise<void> => {
    const next = sweepQ.then(sweep, sweep);
    sweepQ = next.catch(() => undefined);
    return next;
  };

  async function statusData(): Promise<Record<string, unknown>> {
    if (statusCache !== null && Date.now() - statusCache.t < 3000) return statusCache.data;
    const free = await getFree(cfg.videoDir);
    const segs = await scanSegments(cfg.videoDir);
    let bytes = 0;
    const CHUNK = 500;
    for (let i = 0; i < segs.length; i += CHUNK) {
      const sizes = await Promise.all(
        segs.slice(i, i + CHUNK).map(async (s) => {
          try {
            return (await fsp.stat(s.path)).size;
          } catch {
            return 0;
          }
        })
      );
      for (const n of sizes) bytes += n;
    }
    const held = makeHeldCheck(st.holds);
    let heldCount = 0;
    for (const s of segs) if (held(s)) heldCount++;
    let state: string;
    if (st.kind !== 'ok' || st.policy === null) state = 'stopped';
    else state = free < st.policy.reserve ? 'short' : 'ok';
    const data = { state, free, segments: segs.length, bytes, held: heldCount };
    statusCache = { t: Date.now(), data };
    return data;
  }

  const json = (res: http.ServerResponse, code: number, obj: unknown): void => {
    const body = JSON.stringify(obj);
    res.writeHead(code, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) });
    res.end(body);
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
      return json(res, 200, await statusData());
    }
    if (pathname === '/holds') {
      if (m !== 'GET') return json(res, 405, {});
      const holds = st.holds.map((h) => ({ id: h.id, camera: h.camera, from: h.from, to: h.to }));
      holds.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
      return json(res, 200, { holds });
    }
    if (pathname === '/policy') {
      if (m !== 'PUT') return json(res, 405, {});
      if (st.kind === 'damaged') return json(res, 503, {});
      let body: unknown;
      try {
        body = await readJson(req);
      } catch {
        return json(res, 400, {});
      }
      const policy = validPolicy(body);
      if (policy === null) return json(res, 400, {});
      const next: State = { kind: 'ok', policy, holds: st.holds };
      try {
        await persist(next);
      } catch {
        return json(res, 507, {}); // rule 7
      }
      st = next;
      statusCache = null;
      return json(res, 200, {});
    }
    if (pathname === '/hold') {
      if (m !== 'PUT') return json(res, 405, {});
      if (st.kind === 'damaged') return json(res, 503, {});
      let body: unknown;
      try {
        body = await readJson(req);
      } catch {
        return json(res, 400, {});
      }
      const hold = validHold(body);
      if (hold === null) return json(res, 400, {});
      const ex = st.holds.find((h) => h.id === hold.id);
      if (ex !== undefined) {
        if (ex.camera === hold.camera && ex.from === hold.from && ex.to === hold.to) {
          return json(res, 200, {}); // the same again
        }
        return json(res, 409, {});
      }
      const next: State = { kind: 'ok', policy: st.policy, holds: [...st.holds, hold] };
      try {
        await persist(next);
      } catch {
        return json(res, 507, {});
      }
      st = next;
      statusCache = null;
      return json(res, 200, {});
    }
    if (pathname.startsWith('/hold/')) {
      const id = pathname.slice('/hold/'.length);
      if (m !== 'DELETE') return json(res, 405, {});
      if (st.kind === 'damaged') return json(res, 503, {});
      const idx = st.holds.findIndex((h) => h.id === id);
      if (idx < 0) return json(res, 404, {});
      const next: State = { kind: 'ok', policy: st.policy, holds: st.holds.filter((h) => h.id !== id) };
      try {
        await persist(next);
      } catch {
        return json(res, 507, {});
      }
      st = next;
      statusCache = null;
      return json(res, 200, {});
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
    void sweepNow().catch(() => undefined);
  }, cfg.sweepMs ?? 250);
  timer.unref();

  return {
    port,
    sweep: sweepNow,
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
