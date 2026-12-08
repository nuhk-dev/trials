import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const HOST = '127.0.0.1';
const TICK_MS = 200;
const STATE_BASENAME = 'state.json';
const CAMERA_RE = /^[a-z0-9-]{1,40}$/;
const FILE_RE = /^(\d{13})-([1-9][0-9]{0,4})\.mp4$/;
const MAX_LEN = 60000;
const AGE_CAP_MS = 10 * 60 * 1000; // clock never taken later than 10 min after newest segment

interface Config {
  reserve: number;
  cameras: Record<string, { min: number; max: number }>;
}
interface Hold {
  id: string;
  camera: string;
  from: number;
  to: number;
}
interface Stored {
  policy: Config | null;
  holds: Hold[];
}
interface Segment {
  camera: string;
  start: number;
  end: number;
  size: number;
  path: string;
}
type Loaded = { kind: 'empty' } | { kind: 'ok'; data: Stored } | { kind: 'damaged' };

// ---------- clock ----------
function readClock(): number | null {
  const f = process.env.CLOCK_FILE;
  if (!f) return null;
  let raw: string;
  try {
    raw = fs.readFileSync(f, 'utf8');
  } catch {
    return null;
  }
  const t = raw.trim();
  if (!/^-?\d+$/.test(t)) return null;
  const n = Number(t);
  return Number.isInteger(n) ? n : null;
}

// ---------- durable, damage-checked state ----------
function crc32(str: string): number {
  let c = 0xffffffff;
  for (let i = 0; i < str.length; i++) {
    c ^= str.charCodeAt(i);
    for (let k = 0; k < 8; k++) {
      c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    }
  }
  return (~c) >>> 0;
}

function stateFile(): string {
  return path.join(process.env.STATE_DIR ?? '', STATE_BASENAME);
}

function loadState(): Loaded {
  const d = process.env.STATE_DIR;
  if (!d) return { kind: 'empty' };
  const file = stateFile();
  let raw: string;
  try {
    raw = fs.readFileSync(file, 'utf8');
  } catch {
    return { kind: 'empty' };
  }
  if (raw.length === 0) return { kind: 'damaged' };
  const lines = raw.split('\n');
  // format: <payload>\n<8-hex-crc>\n  -> exactly three parts, last empty
  if (lines.length !== 3 || lines[2] !== '') return { kind: 'damaged' };
  const payload = lines[0];
  const crcLine = lines[1];
  if (!/^[0-9a-f]{8}$/.test(crcLine)) return { kind: 'damaged' };
  if (crc32(payload).toString(16).padStart(8, '0') !== crcLine) return { kind: 'damaged' };
  let data: Stored;
  try {
    data = JSON.parse(payload);
  } catch {
    return { kind: 'damaged' };
  }
  if (!data || typeof data !== 'object') return { kind: 'damaged' };
  return { kind: 'ok', data };
}

function writeState(data: Stored): boolean {
  const d = process.env.STATE_DIR;
  if (!d) return false;
  const file = stateFile();
  const tmp = file + '.tmp.' + process.pid + '.' + process.hrtime.bigint();
  try {
    const payload = JSON.stringify({ policy: data.policy, holds: data.holds });
    const crc = crc32(payload).toString(16).padStart(8, '0');
    const content = payload + '\n' + crc + '\n';
    const fd = fs.openSync(tmp, 'w');
    try {
      fs.writeSync(fd, content);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(tmp, file);
    const dfd = fs.openSync(path.dirname(file), 'r');
    try {
      fs.fsyncSync(dfd);
    } finally {
      fs.closeSync(dfd);
    }
    return true;
  } catch {
    try {
      fs.unlinkSync(tmp);
    } catch {}
    return false;
  }
}

// ---------- video discovery ----------
async function scanSegments(): Promise<Segment[]> {
  const v = process.env.VIDEO_DIR;
  const segs: Segment[] = [];
  if (!v) return segs;
  let cams;
  try {
    cams = await fs.promises.readdir(v, { withFileTypes: true });
  } catch {
    return segs;
  }
  for (const cam of cams) {
    if (cam.isSymbolicLink() || !cam.isDirectory()) continue;
    if (!CAMERA_RE.test(cam.name)) continue;
    const camPath = path.join(v, cam.name);
    let files;
    try {
      files = await fs.promises.readdir(camPath, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const f of files) {
      const m = FILE_RE.exec(f.name);
      if (!m || f.isSymbolicLink()) continue;
      let st;
      try {
        st = await fs.promises.lstat(path.join(camPath, f.name));
      } catch {
        continue;
      }
      if (!st.isFile()) continue;
      const start = Number(m[1]);
      const length = Number(m[2]);
      if (length < 1 || length > MAX_LEN) continue;
      segs.push({
        camera: cam.name,
        start,
        end: start + length,
        size: st.size,
        path: path.join(camPath, f.name),
      });
    }
  }
  return segs;
}

function freeBytes(v: string): number {
  const f = fs as unknown as Record<string, unknown>;
  const candidates: Array<() => number> = [];
  const osf = os as unknown as {freediskspace?: (p: string) => number};
  if (typeof osf.freediskspace === 'function') {
    candidates.push(() => {
      try {
        const r = osf.freediskspace!(v);
        return typeof r === 'number' && r >= 0 ? r : -1;
      } catch {
        return -1;
      }
    });
  }
  if (typeof f.statfsSync === 'function') {
    candidates.push(() => {
      const st = (fs as unknown as { statfsSync(p: string): Record<string, unknown> }).statfsSync(v);
      if (typeof st.bavail === 'number' && typeof st.blocksize === 'number') return st.bavail * st.blocksize;
      if (typeof st.f_bavail === 'number' && typeof st.f_bsize === 'number') return st.f_bavail * st.f_bsize;
      return -1;
    });
  }
  const pv = process as unknown as { vfs?: { statvfsSync?: (p: string) => Record<string, number> } };
  if (pv.vfs && typeof pv.vfs.statvfsSync === 'function') {
    candidates.push(() => {
      const st = pv.vfs!.statvfsSync!(v);
      return st.blocksAvail * st.blocksize;
    });
  }
  if (typeof f.statvfsSync === 'function') {
    candidates.push(() => {
      const st = (fs as unknown as { statvfsSync(p: string): Record<string, number> }).statvfsSync(v);
      return st.blocksAvail * st.blocksize;
    });
  }
  for (const c of candidates) {
    try {
      const r = c();
      if (r >= 0) return r;
    } catch {
      /* try next */
    }
  }
  return 0;
}

function getFree(): number {
  const v = process.env.VIDEO_DIR;
  if (!v) return 0;
  return freeBytes(v);
}

function isProtected(seg: Segment, holds: Hold[]): boolean {
  for (const h of holds) {
    if (h.camera === seg.camera && seg.start < h.to && h.from < seg.end) return true;
  }
  return false;
}

function camCfg(cfg: Config | undefined, camera: string): { min: number; max: number } {
  const c = cfg ? cfg.cameras[camera] : undefined;
  const star = cfg ? cfg.cameras['*'] : undefined;
  if (c) return { min: c.min, max: c.max };
  if (star) return { min: star.min, max: star.max };
  return { min: Number.NaN, max: Number.NaN };
}

function safeUnlink(p: string): void {
  try {
    fs.unlinkSync(p);
  } catch {
    /* rule 5: a file that cannot be deleted never stops the others */
  }
}

// ---------- policy / hold validation ----------
function parsePolicy(body: unknown): Config | null {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return null;
  const b = body as Record<string, unknown>;
  const { reserve, cameras } = b;
  if (typeof reserve !== 'number' || !Number.isInteger(reserve) || reserve < 0) return null;
  if (!cameras || typeof cameras !== 'object' || Array.isArray(cameras)) return null;
  if (!Object.prototype.hasOwnProperty.call(cameras, '*')) return null;
  const out: Record<string, { min: number; max: number }> = {};
  for (const [k, v] of Object.entries(cameras as Record<string, unknown>)) {
    if (!v || typeof v !== 'object' || Array.isArray(v)) return null;
    const o = v as Record<string, unknown>;
    const { min, max } = o;
    if (typeof min !== 'number' || !Number.isInteger(min) || min < 0) return null;
    if (typeof max !== 'number' || !Number.isInteger(max) || max < 0) return null;
    if (min > max) return null;
    out[k] = { min, max };
  }
  return { reserve, cameras: out };
}

function parseHold(body: unknown): Hold | null {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return null;
  const b = body as Record<string, unknown>;
  const { id, camera, from, to } = b;
  if (typeof id !== 'string' || !/^[a-z0-9-]{1,40}$/.test(id)) return null;
  if (typeof camera !== 'string' || !/^[a-z0-9-]{1,40}$/.test(camera)) return null;
  if (typeof from !== 'number' || !Number.isInteger(from) || from < 0) return null;
  if (typeof to !== 'number' || !Number.isInteger(to) || to < 0) return null;
  if (!(from < to)) return null;
  return { id, camera, from, to };
}

function readBody(req: http.IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    let d = '';
    req.on('data', (c: Buffer) => {
      d += c.toString('utf8');
      if (d.length > 1e6) req.destroy();
    });
    req.on('end', () => resolve(d));
    req.on('error', reject);
  });
}

function send(res: http.ServerResponse, code: number, obj: unknown): void {
  const s = JSON.stringify(obj ?? {});
  res.writeHead(code, {
    'content-type': 'application/json',
    'content-length': Buffer.byteLength(s),
  });
  res.end(s);
}

async function handlePolicy(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
  const loaded = loadState();
  if (loaded.kind === 'damaged') return send(res, 503, {});
  let body: unknown;
  try {
    body = JSON.parse(await readBody(req));
  } catch {
    return send(res, 400, {});
  }
  const policy = parsePolicy(body);
  if (!policy) return send(res, 400, {});
  const holds = loaded.kind === 'ok' ? loaded.data.holds : [];
  if (!writeState({ policy, holds })) return send(res, 507, {});
  return send(res, 200, {});
}

async function handleHold(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
  const loaded = loadState();
  if (loaded.kind === 'damaged') return send(res, 503, {});
  let body: unknown;
  try {
    body = JSON.parse(await readBody(req));
  } catch {
    return send(res, 400, {});
  }
  const h = parseHold(body);
  if (!h) return send(res, 400, {});
  const existing = loaded.kind === 'ok' ? loaded.data.holds : [];
  const idx = existing.findIndex((x) => x.id === h.id);
  if (idx >= 0) {
    const e = existing[idx];
    if (e.camera === h.camera && e.from === h.from && e.to === h.to) return send(res, 200, {});
    return send(res, 409, {});
  }
  const data: Stored = {
    policy: loaded.kind === 'ok' ? loaded.data.policy : null,
    holds: [...existing, h],
  };
  if (!writeState(data)) return send(res, 507, {});
  return send(res, 200, {});
}

async function handleDeleteHold(id: string, res: http.ServerResponse): Promise<void> {
  const loaded = loadState();
  if (loaded.kind === 'damaged') return send(res, 503, {});
  const existing = loaded.kind === 'ok' ? loaded.data.holds : [];
  const idx = existing.findIndex((x) => x.id === id);
  if (idx < 0) return send(res, 404, {});
  const data: Stored = {
    policy: loaded.kind === 'ok' ? loaded.data.policy : null,
    holds: existing.filter((_, i) => i !== idx),
  };
  if (!writeState(data)) return send(res, 507, {});
  return send(res, 200, {});
}

function handleGetHolds(res: http.ServerResponse): void {
  const loaded = loadState();
  if (loaded.kind === 'damaged') return send(res, 503, {});
  const holds = loaded.kind === 'ok' ? loaded.data.holds : [];
  const sorted = [...holds].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  send(res, 200, {
    holds: sorted.map((h) => ({ id: h.id, camera: h.camera, from: h.from, to: h.to })),
  });
}

async function handleStatus(res: http.ServerResponse): Promise<void> {
  const segs = await scanSegments();
  const free = getFree();
  let bytes = 0;
  for (const s of segs) bytes += s.size;
  const loaded = loadState();
  let held = 0;
  let stateStr: string;
  if (loaded.kind === 'ok' && loaded.data.policy) {
    for (const s of segs) if (isProtected(s, loaded.data.holds)) held++;
    stateStr = free < loaded.data.policy.reserve ? 'short' : 'ok';
  } else {
    stateStr = 'stopped';
  }
  send(res, 200, { state: stateStr, free, segments: segs.length, bytes, held });
}

// ---------- deletion engine ----------
async function tick(): Promise<void> {
  try {
    const loaded = loadState();
    if (loaded.kind !== 'ok' || !loaded.data.policy) return;
    const policy = loaded.data.policy;
    const holds = loaded.data.holds;
    const segs = await scanSegments();
    const clockMs = readClock();
    let en: number | null = null;
    if (clockMs !== null) {
      let newest = -Infinity;
      for (const s of segs) if (s.end > newest) newest = s.end;
      en = isFinite(newest) ? Math.min(clockMs, newest + AGE_CAP_MS) : clockMs;
    }
    // rule 3: age
    if (en !== null) {
      for (const s of segs) {
        const cfg = camCfg(policy, s.camera);
        if (s.end < en - cfg.max * 1000 && !isProtected(s, holds)) safeUnlink(s.path);
      }
    }
    // rule 2: space
    if (getFree() < policy.reserve) {
      const pass1: Segment[] = [];
      const pass2: Segment[] = [];
      for (const s of segs) {
        if (isProtected(s, holds)) continue;
        const cfg = camCfg(policy, s.camera);
        if (en !== null && s.end < en - cfg.min * 1000) pass1.push(s);
        else pass2.push(s);
      }
      pass1.sort((a, b) => a.start - b.start);
      pass2.sort((a, b) => a.start - b.start);
      let need = policy.reserve - getFree();
      let freed = 0;
      const chosen: Segment[] = [];
      for (const s of pass1) {
        chosen.push(s);
        freed += s.size;
        if (freed >= need) break;
      }
      if (freed < need) {
        for (const s of pass2) {
          chosen.push(s);
          freed += s.size;
          if (freed >= need) break;
        }
      }
      for (const s of chosen) safeUnlink(s.path);
    }
  } catch {
    /* never let a bad tick stop the loop */
  }
}

export async function runTick(): Promise<void> {
  await tick();
}

let busy = false;
function startLoop(): void {
  void (async () => {
    while (true) {
      await new Promise((r) => setTimeout(r, TICK_MS));
      if (busy) continue;
      busy = true;
      try {
        await tick();
      } finally {
        busy = false;
      }
    }
  })();
}

export function createServer(): http.Server {
  return http.createServer(async (req, res) => {
    const method = req.method ?? 'GET';
    let pathname: string;
    try {
      pathname = new URL(req.url ?? '/', 'http://localhost').pathname;
    } catch {
      pathname = req.url ?? '/';
    }
    pathname = decodeURIComponent(pathname);
    if (pathname === '/policy') {
      if (method !== 'PUT') return send(res, 405, {});
      return handlePolicy(req, res);
    }
    if (pathname === '/hold') {
      if (method !== 'PUT') return send(res, 405, {});
      return handleHold(req, res);
    }
    const dm = /^\/hold\/([^/]+)$/.exec(pathname);
    if (dm) {
      if (method !== 'DELETE') return send(res, 405, {});
      return handleDeleteHold(dm[1], res);
    }
    if (pathname === '/holds') {
      if (method !== 'GET') return send(res, 405, {});
      return handleGetHolds(res);
    }
    if (pathname === '/status') {
      if (method !== 'GET') return send(res, 405, {});
      return handleStatus(res);
    }
    return send(res, 404, {});
  });
}

export async function start(): Promise<void> {
  try {
    fs.mkdirSync(process.env.STATE_DIR ?? '', { recursive: true });
  } catch {}
  const server = createServer();
  const port = parseInt(process.env.PORT ?? '8080', 10);
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, HOST, resolve);
  });
  startLoop();
}

const isMain =
  process.env.NODE_RETAIN_TEST === '1'
    ? false
    : import.meta.url === pathToFileURL(process.argv[1] ?? '').href;
if (isMain) {
  start().catch((e) => {
    console.error(e);
    process.exit(1);
  });
}
