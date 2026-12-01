import * as fs from 'node:fs';
import * as fsp from 'node:fs/promises';
import * as http from 'node:http';
import * as path from 'node:path';
import { createHash } from 'node:crypto';

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

type CameraRule = { min: number; max: number };
type Policy = { reserve: number; cameras: Record<string, CameraRule> };
type Hold = { id: string; camera: string; from: number; to: number };
type Seg = { camera: string; start: number; end: number; name: string; size: number };
type Snap = { segs: Seg[]; newestEnd: number; at: number };
type BodyResult = { ok: true; value: unknown } | { ok: false };

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

const PORT = Number(process.env.PORT);
const VIDEO_DIR = process.env.VIDEO_DIR ?? '';
const STATE_DIR = process.env.STATE_DIR ?? '';
const CLOCK_FILE = process.env.CLOCK_FILE ?? '';

const CAMERA_RE = /^[a-z0-9-]{1,40}$/;
const ID_RE = /^[a-z0-9-]{1,40}$/;
const SEG_RE = /^([0-9]{13})-([1-9][0-9]{0,4})\.mp4$/;

const MAGIC = Buffer.from('NUHKRET1', 'ascii');
const TRAILER = Buffer.from('NUHKEND1', 'ascii');
const FIXED = 8 + 4 + 32 + 8; // magic + length + sha256 + trailer
const MAX_BODY = 1_000_000;
const MAX_STATE_BYTES = 32 * 1024 * 1024;
const TEN_MINUTES = 600_000;
const TICK_MS = 100;
const FAST_TTL_MS = 500;
const FULL_TTL_MS = 500;
const O_NOFOLLOW = (fs.constants as any).O_NOFOLLOW ?? 0;

// ---------------------------------------------------------------------------
// In-memory state
// ---------------------------------------------------------------------------

let damaged = false;
let policy: Policy | null = null;
let holds: Map<string, Hold> = new Map();
let holdByCamera: Map<string, Hold[]> = new Map();
let policyVersion = 0;

let fastSnap: Snap = { segs: [], newestEnd: Number.NEGATIVE_INFINITY, at: Number.NEGATIVE_INFINITY };
let fullSnap: Snap = { segs: [], newestEnd: Number.NEGATIVE_INFINITY, at: Number.NEGATIVE_INFINITY };
let fastScanPromise: Promise<void> | null = null;
let fullScanPromise: Promise<void> | null = null;

let lastFree: number | null = null;
let ticking = false;

// Unlinks that have been started but not completed. A hold/policy answer
// waits for the ones already in flight, so an acknowledged change cannot race
// a deletion that was decided under the old state.
const inflightDeletes: Set<Promise<boolean>> = new Set();

// ---------------------------------------------------------------------------
// Basic helpers
// ---------------------------------------------------------------------------

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function lstatSafe(p: string): Promise<any> {
  return fsp.lstat(p).then((s) => s, () => null);
}

function parseSegName(name: string): { start: number; length: number } | null {
  const m = SEG_RE.exec(name);
  if (m === null) return null;
  const start = Number(m[1]);
  const length = Number(m[2]);
  if (!Number.isSafeInteger(start)) return null;
  if (!Number.isSafeInteger(length) || length < 1 || length > 60000) return null;
  return { start, length };
}

function ruleFor(p: Policy, camera: string): CameraRule {
  const r = p.cameras[camera];
  if (r !== undefined) return r;
  return p.cameras['*'];
}

// ---------------------------------------------------------------------------
// Validation of JSON values (API and persisted records)
// ---------------------------------------------------------------------------

function parsePolicy(v: unknown): Policy | null {
  if (!isPlainObject(v)) return null;
  const keys = Object.keys(v);
  if (keys.length !== 2 || keys.indexOf('reserve') === -1 || keys.indexOf('cameras') === -1) return null;

  const reserve = v['reserve'];
  if (typeof reserve !== 'number' || !Number.isSafeInteger(reserve) || reserve < 0) return null;

  const cams = v['cameras'];
  if (!isPlainObject(cams)) return null;
  const camKeys = Object.keys(cams);
  if (camKeys.indexOf('*') === -1) return null;

  const out: Record<string, CameraRule> = Object.create(null);
  for (const k of camKeys) {
    if (k !== '*' && !CAMERA_RE.test(k)) return null;
    const rv = cams[k];
    if (!isPlainObject(rv)) return null;
    const rk = Object.keys(rv);
    if (rk.length !== 2 || rk.indexOf('min') === -1 || rk.indexOf('max') === -1) return null;
    const min = rv['min'];
    const max = rv['max'];
    if (typeof min !== 'number' || !Number.isSafeInteger(min) || min < 0) return null;
    if (typeof max !== 'number' || !Number.isSafeInteger(max) || max < 0) return null;
    if (min > max) return null;
    out[k] = { min, max };
  }
  return { reserve, cameras: out };
}

function policiesEqual(a: Policy | null, b: Policy | null): boolean {
  if (a === null || b === null) return a === b;
  if (a.reserve !== b.reserve) return false;
  const ak = Object.keys(a.cameras);
  const bk = Object.keys(b.cameras);
  if (ak.length !== bk.length) return false;
  for (const k of ak) {
    const ra = a.cameras[k];
    const rb = b.cameras[k];
    if (rb === undefined) return false;
    if (ra.min !== rb.min || ra.max !== rb.max) return false;
  }
  return true;
}

function parseHold(v: unknown): Hold | null {
  if (!isPlainObject(v)) return null;
  const keys = Object.keys(v);
  if (keys.length !== 4) return null;
  if (keys.indexOf('id') === -1 || keys.indexOf('camera') === -1) return null;
  if (keys.indexOf('from') === -1 || keys.indexOf('to') === -1) return null;

  const id = v['id'];
  const camera = v['camera'];
  const from = v['from'];
  const to = v['to'];
  if (typeof id !== 'string' || !ID_RE.test(id)) return null;
  if (typeof camera !== 'string' || !CAMERA_RE.test(camera)) return null;
  if (typeof from !== 'number' || !Number.isSafeInteger(from) || from < 0) return null;
  if (typeof to !== 'number' || !Number.isSafeInteger(to) || to < 0) return null;
  if (!(from < to)) return null;
  return { id, camera, from, to };
}

// ---------------------------------------------------------------------------
// Durable state file
//
//   magic (8) | payload length (4, big endian) | payload (JSON) |
//   sha256(payload) (32) | trailer (8)
//
// Exact length + digest means a truncation, an appended byte, an emptied file
// or any edited byte is detected.
// ---------------------------------------------------------------------------

function stateFilePath(): string {
  return path.join(STATE_DIR, 'state.bin');
}

function stateTempPath(): string {
  return path.join(STATE_DIR, 'state.tmp');
}

function encodeState(p: Policy | null, hs: Hold[]): Buffer {
  const payload = Buffer.from(JSON.stringify({ v: 1, policy: p, holds: hs }), 'utf8');
  const header = Buffer.alloc(12);
  MAGIC.copy(header, 0);
  header.writeUInt32BE(payload.length, 8);
  const digest = createHash('sha256').update(payload).digest();
  return Buffer.concat([header, payload, digest, TRAILER]);
}

function decodeState(buf: Buffer): { policy: Policy | null; holds: Hold[] } | null {
  if (buf.length < FIXED) return null;
  if (!buf.subarray(0, 8).equals(MAGIC)) return null;
  if (!buf.subarray(buf.length - 8).equals(TRAILER)) return null;

  const len = buf.readUInt32BE(8);
  if (len > buf.length - FIXED) return null;
  if (buf.length !== FIXED + len) return null;

  const payload = buf.subarray(12, 12 + len);
  const digest = buf.subarray(12 + len, 12 + len + 32);
  const calculated = createHash('sha256').update(payload).digest();
  if (!digest.equals(calculated)) return null;

  let obj: unknown;
  try {
    obj = JSON.parse(payload.toString('utf8'));
  } catch {
    return null;
  }
  if (!isPlainObject(obj)) return null;

  const keys = Object.keys(obj);
  if (keys.length !== 3) return null;
  if (keys.indexOf('v') === -1 || keys.indexOf('policy') === -1 || keys.indexOf('holds') === -1) return null;
  if (obj['v'] !== 1) return null;

  let p: Policy | null = null;
  if (obj['policy'] !== null) {
    p = parsePolicy(obj['policy']);
    if (p === null) return null;
  }

  const rawHolds = obj['holds'];
  if (!Array.isArray(rawHolds)) return null;
  const out: Hold[] = [];
  const seen = new Set<string>();
  for (const item of rawHolds) {
    const h = parseHold(item);
    if (h === null) return null;
    if (seen.has(h.id)) return null;
    seen.add(h.id);
    out.push(h);
  }
  return { policy: p, holds: out };
}

function persistState(p: Policy | null, hs: Hold[]): boolean {
  if (STATE_DIR === '') return false;
  const tmp = stateTempPath();
  const dest = stateFilePath();
  let fd = -1;
  try {
    const buf = encodeState(p, hs);
    fd = fs.openSync(
      tmp,
      fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC | O_NOFOLLOW,
      0o600,
    );
    fs.writeFileSync(fd, buf);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = -1;
    fs.renameSync(tmp, dest);
    try {
      const dfd = fs.openSync(STATE_DIR, 'r');
      try {
        fs.fsyncSync(dfd);
      } finally {
        fs.closeSync(dfd);
      }
    } catch {
      // Directory fsync is best effort; the rename itself already happened.
    }
    return true;
  } catch {
    if (fd >= 0) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore
      }
    }
    try {
      fs.unlinkSync(tmp);
    } catch {
      // ignore
    }
    return false;
  }
}

function loadState(): void {
  policy = null;
  holds = new Map();
  damaged = false;
  rebuildHoldIndex();

  if (STATE_DIR === '') return;

  const dest = stateFilePath();
  let buf: Buffer;
  try {
    const st = fs.lstatSync(dest);
    if (!st.isFile() || st.size > MAX_STATE_BYTES) {
      damaged = true;
      return;
    }
    buf = fs.readFileSync(dest);
  } catch (e) {
    const code = (e as { code?: unknown }).code;
    if (code === 'ENOENT') return; // first run: no policy, no holds
    damaged = true;
    return;
  }

  const decoded = decodeState(buf);
  if (decoded === null) {
    damaged = true;
    return;
  }

  policy = decoded.policy;
  holds = new Map();
  for (const h of decoded.holds) holds.set(h.id, h);
  rebuildHoldIndex();
}

// ---------------------------------------------------------------------------
// Holds
// ---------------------------------------------------------------------------

function sortHoldList(it: Iterable<Hold>): Hold[] {
  const arr = Array.from(it);
  arr.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  return arr;
}

function rebuildHoldIndex(): void {
  const m = new Map<string, Hold[]>();
  for (const h of holds.values()) {
    let arr = m.get(h.camera);
    if (arr === undefined) {
      arr = [];
      m.set(h.camera, arr);
    }
    arr.push(h);
  }
  holdByCamera = m;
}

function isHeld(seg: Seg): boolean {
  const arr = holdByCamera.get(seg.camera);
  if (arr === undefined) return false;
  for (const h of arr) {
    if (seg.start < h.to && h.from < seg.end) return true;
  }
  return false;
}

// ---------------------------------------------------------------------------
// Video scanning
// ---------------------------------------------------------------------------

function makeSnap(segs: Seg[]): Snap {
  let newest = Number.NEGATIVE_INFINITY;
  for (const s of segs) {
    if (s.end > newest) newest = s.end;
  }
  return { segs, newestEnd: newest, at: performance.now() };
}

function compareSegs(a: Seg, b: Seg): number {
  if (a.start !== b.start) return a.start - b.start;
  if (a.camera !== b.camera) return a.camera < b.camera ? -1 : 1;
  if (a.end !== b.end) return a.end - b.end;
  return a.name < b.name ? -1 : a.name > b.name ? 1 : 0;
}

async function fillSizes(segs: Seg[]): Promise<void> {
  let next = 0;
  const workers: Promise<void>[] = [];
  const count = Math.min(64, segs.length);
  for (let w = 0; w < count; w++) {
    workers.push(
      (async () => {
        while (true) {
          const i = next;
          next = next + 1;
          if (i >= segs.length) return;
          const s = segs[i];
          const st = await lstatSafe(path.join(VIDEO_DIR, s.camera, s.name));
          if (st !== null && st.isFile()) {
            s.size = st.size;
          } else {
            s.size = -1;
          }
        }
      })(),
    );
  }
  await Promise.all(workers);

  let write = 0;
  for (let i = 0; i < segs.length; i++) {
    if (segs[i].size >= 0) {
      segs[write] = segs[i];
      write = write + 1;
    }
  }
  segs.length = write;
}

async function scanSegments(withSizes: boolean): Promise<Seg[]> {
  let root: any[];
  try {
    root = await fsp.readdir(VIDEO_DIR, { withFileTypes: true });
  } catch {
    return [];
  }

  const segs: Seg[] = [];
  for (const d of root) {
    const camera = d.name;
    if (!CAMERA_RE.test(camera)) continue;
    // Skip things we know are not directories; for an unknown Dirent type the
    // lstat below decides. Symlinks are never followed.
    if (
      d.isSymbolicLink() ||
      d.isFile() ||
      d.isFIFO() ||
      d.isSocket() ||
      d.isBlockDevice() ||
      d.isCharacterDevice()
    ) {
      continue;
    }

    const dirPath = path.join(VIDEO_DIR, camera);
    const dst = await lstatSafe(dirPath);
    if (dst === null || !dst.isDirectory()) continue;

    let entries: any[];
    try {
      entries = await fsp.readdir(dirPath, { withFileTypes: true });
    } catch {
      continue;
    }

    for (const e of entries) {
      const parsed = parseSegName(e.name);
      if (parsed === null) continue;
      if (!e.isFile()) {
        if (
          e.isSymbolicLink() ||
          e.isDirectory() ||
          e.isFIFO() ||
          e.isSocket() ||
          e.isBlockDevice() ||
          e.isCharacterDevice()
        ) {
          continue;
        }
        const est = await lstatSafe(path.join(dirPath, e.name));
        if (est === null || !est.isFile()) continue;
      }
      segs.push({
        camera,
        start: parsed.start,
        end: parsed.start + parsed.length,
        name: e.name,
        size: withSizes ? -1 : 0,
      });
    }
  }

  if (withSizes) await fillSizes(segs);
  segs.sort(compareSegs);
  return segs;
}

function refreshFast(): Promise<void> {
  if (fastScanPromise !== null) return fastScanPromise;
  const p = (async () => {
    try {
      fastSnap = makeSnap(await scanSegments(false));
    } catch {
      // keep the previous snapshot
    }
  })();
  fastScanPromise = p.finally(() => {
    fastScanPromise = null;
  });
  return fastScanPromise;
}

function refreshFull(): Promise<void> {
  if (fullScanPromise !== null) return fullScanPromise;
  const p = (async () => {
    try {
      fullSnap = makeSnap(await scanSegments(true));
    } catch {
      // keep the previous snapshot
    }
  })();
  fullScanPromise = p.finally(() => {
    fullScanPromise = null;
  });
  return fullScanPromise;
}

async function refreshFastIfStale(ms: number): Promise<void> {
  if (performance.now() - fastSnap.at > ms) await refreshFast();
}

async function refreshFullIfStale(ms: number): Promise<void> {
  if (performance.now() - fullSnap.at > ms) await refreshFull();
}

// ---------------------------------------------------------------------------
// Clock and free space
// ---------------------------------------------------------------------------

function readClock(): number | null {
  if (CLOCK_FILE === '') return null;
  try {
    const text = fs.readFileSync(CLOCK_FILE, 'utf8').trim();
    if (!/^[0-9]+$/.test(text)) return null;
    const n = Number(text);
    if (!Number.isSafeInteger(n)) return null;
    return n;
  } catch {
    return null;
  }
}

async function getFree(): Promise<number | null> {
  try {
    const st: any = await fsp.statfs(VIDEO_DIR, { bigint: true });
    const bavail = typeof st.bavail === 'bigint' ? st.bavail : BigInt(st.bavail);
    const bsize = typeof st.bsize === 'bigint' ? st.bsize : BigInt(st.bsize);
    const n = Number(bavail * bsize);
    if (!Number.isFinite(n) || n < 0) return null;
    lastFree = n;
    return n;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Deletion
// ---------------------------------------------------------------------------

// Delete one segment. `stillEligible` is consulted synchronously right before
// unlink(), as is the hold check, so an acknowledged hold always wins.
async function deleteOne(seg: Seg, stillEligible: () => boolean): Promise<boolean> {
  if (!CAMERA_RE.test(seg.camera)) return false;
  if (parseSegName(seg.name) === null) return false;

  const dirPath = path.join(VIDEO_DIR, seg.camera);
  const dst = await lstatSafe(dirPath);
  if (dst === null || !dst.isDirectory()) return false;

  const filePath = path.join(dirPath, seg.name);
  const fst = await lstatSafe(filePath);
  if (fst === null || !fst.isFile()) return false;

  if (isHeld(seg)) return false;
  if (!stillEligible()) return false;

  const pending = fsp.unlink(filePath).then(
    () => true,
    () => false,
  );
  inflightDeletes.add(pending);
  try {
    return await pending;
  } finally {
    inflightDeletes.delete(pending);
  }
}

async function settleDeletes(): Promise<void> {
  const pending = Array.from(inflightDeletes);
  if (pending.length === 0) return;
  await Promise.allSettled(pending);
}

async function runLimited<T>(items: T[], limit: number, fn: (item: T) => Promise<void>): Promise<void> {
  let next = 0;
  const workers: Promise<void>[] = [];
  const count = Math.min(limit, items.length);
  for (let w = 0; w < count; w++) {
    workers.push(
      (async () => {
        while (true) {
          const i = next;
          next = next + 1;
          if (i >= items.length) return;
          await fn(items[i]);
        }
      })(),
    );
  }
  await Promise.all(workers);
}

async function runAge(p: Policy, snap: Snap, effNow: number): Promise<void> {
  const version = policyVersion;
  const expired: Seg[] = [];
  for (const seg of snap.segs) {
    if (isHeld(seg)) continue;
    const r = ruleFor(p, seg.camera);
    if (effNow - seg.end > r.max * 1000) expired.push(seg);
  }

  await runLimited(expired, 8, async (seg) => {
    if (policyVersion !== version || damaged) return;
    await deleteOne(seg, () => {
      if (policyVersion !== version || damaged) return false;
      const cp = policy;
      if (cp === null) return false;
      const r = ruleFor(cp, seg.camera);
      return effNow - seg.end > r.max * 1000;
    });
  });
}

async function runSpace(
  p: Policy,
  clockValid: boolean,
  effNow: number | null,
  initialFree: number,
): Promise<void> {
  const version = policyVersion;
  let free = initialFree;
  if (free >= p.reserve) return;

  const first: Seg[] = [];
  const rest: Seg[] = [];
  for (const seg of fastSnap.segs) {
    let eligible = false;
    if (clockValid && effNow !== null) {
      const r = ruleFor(p, seg.camera);
      eligible = effNow - seg.end > r.min * 1000;
    }
    if (eligible) first.push(seg);
    else rest.push(seg);
  }

  const lists: Seg[][] = [first, rest];
  for (const list of lists) {
    for (const seg of list) {
      if (policyVersion !== version || damaged) return;
      const cp = policy;
      if (cp === null) return;
      if (free >= cp.reserve) return;
      if (isHeld(seg)) continue;

      const ok = await deleteOne(seg, () => {
        if (policyVersion !== version || damaged) return false;
        return policy !== null;
      });

      if (ok) {
        const f = await getFree();
        if (f === null) return; // unsure: stop rather than over-delete
        free = f;
        if (free >= cp.reserve) return;
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Background enforcement
// ---------------------------------------------------------------------------

async function tick(): Promise<void> {
  if (ticking) return;
  ticking = true;
  try {
    if (damaged || policy === null) return;

    // Space first: start correcting within the half-second budget even if a
    // directory scan happens to be slow.
    if (fastSnap.at === Number.NEGATIVE_INFINITY) await refreshFast();
    if (damaged || policy === null) return;

    const free0 = await getFree();
    const p0 = policy;
    if (free0 !== null && free0 < p0.reserve) {
      const clock0 = readClock();
      let eff0: number | null = null;
      if (clock0 !== null && fastSnap.segs.length > 0) {
        const cap0 = fastSnap.newestEnd + TEN_MINUTES;
        eff0 = clock0 < cap0 ? clock0 : cap0;
      }
      await runSpace(p0, clock0 !== null && eff0 !== null, eff0, free0);
    }

    if (damaged || policy === null) return;
    await refreshFastIfStale(FAST_TTL_MS);

    if (damaged || policy === null) return;
    const p = policy;
    const snap = fastSnap;
    const clock = readClock();

    let effNow: number | null = null;
    if (clock !== null && snap.segs.length > 0) {
      const cap = snap.newestEnd + TEN_MINUTES;
      effNow = clock < cap ? clock : cap;
    }

    if (clock !== null && effNow !== null) {
      await runAge(p, snap, effNow);
    }
  } catch {
    // One bad tick must not stop enforcement.
  } finally {
    ticking = false;
  }
}

async function loop(): Promise<void> {
  while (true) {
    try {
      await tick();
    } catch {
      // ignore
    }
    await new Promise<void>((resolve) => setTimeout(resolve, TICK_MS));
  }
}

// ---------------------------------------------------------------------------
// Status
// ---------------------------------------------------------------------------

async function buildStatus(): Promise<{ state: string; free: number; segments: number; bytes: number; held: number }> {
  await refreshFullIfStale(FULL_TTL_MS);
  const snap = fullSnap;

  let bytes = 0;
  for (const s of snap.segs) bytes = bytes + s.size;

  let held = 0;
  for (const s of snap.segs) {
    if (isHeld(s)) held = held + 1;
  }

  const fresh = await getFree();
  const free = fresh === null ? (lastFree === null ? 0 : lastFree) : fresh;

  let state = 'stopped';
  if (!damaged && policy !== null) {
    state = free < policy.reserve ? 'short' : 'ok';
  }

  return { state, free, segments: snap.segs.length, bytes, held };
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

function send(res: http.ServerResponse, status: number, value: unknown): void {
  let body: string;
  try {
    const encoded = JSON.stringify(value);
    body = encoded === undefined ? 'null' : encoded;
  } catch {
    body = 'null';
  }
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Content-Length', Buffer.byteLength(body));
  res.end(body);
}

async function readJsonBody(req: http.IncomingMessage): Promise<BodyResult> {
  const chunks: Buffer[] = [];
  let size = 0;
  let tooLarge = false;
  try {
    for await (const chunk of req) {
      const b = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as Uint8Array);
      size = size + b.length;
      if (size > MAX_BODY) {
        tooLarge = true;
      } else {
        chunks.push(b);
      }
    }
  } catch {
    return { ok: false };
  }
  if (tooLarge) return { ok: false };
  try {
    const value: unknown = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    return { ok: true, value };
  } catch {
    return { ok: false };
  }
}

async function handle(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
  let pathname = '/';
  try {
    pathname = new URL(req.url ?? '/', 'http://127.0.0.1').pathname;
  } catch {
    send(res, 400, { error: 'bad request' });
    return;
  }
  const method = req.method ?? '';

  if (pathname === '/policy') {
    if (method !== 'PUT') {
      send(res, 405, { error: 'method not allowed' });
      return;
    }
    const body = await readJsonBody(req);
    if (!body.ok) {
      send(res, 400, { error: 'bad request' });
      return;
    }
    const parsed = parsePolicy(body.value);
    if (parsed === null) {
      send(res, 400, { error: 'bad request' });
      return;
    }
    if (damaged) {
      send(res, 503, { error: 'unavailable' });
      return;
    }
    if (policiesEqual(policy, parsed)) {
      send(res, 200, {});
      return;
    }
    if (!persistState(parsed, sortHoldList(holds.values()))) {
      send(res, 507, { error: 'insufficient storage' });
      return;
    }
    policy = parsed;
    policyVersion = policyVersion + 1;
    await settleDeletes();
    send(res, 200, {});
    return;
  }

  if (pathname === '/hold') {
    if (method !== 'PUT') {
      send(res, 405, { error: 'method not allowed' });
      return;
    }
    const body = await readJsonBody(req);
    if (!body.ok) {
      send(res, 400, { error: 'bad request' });
      return;
    }
    const h = parseHold(body.value);
    if (h === null) {
      send(res, 400, { error: 'bad request' });
      return;
    }
    if (damaged) {
      send(res, 503, { error: 'unavailable' });
      return;
    }

    const existing = holds.get(h.id);
    if (existing !== undefined) {
      if (existing.camera === h.camera && existing.from === h.from && existing.to === h.to) {
        await settleDeletes();
        send(res, 200, {});
      } else {
        send(res, 409, { error: 'conflict' });
      }
      return;
    }

    const next = new Map(holds);
    next.set(h.id, h);
    if (!persistState(policy, sortHoldList(next.values()))) {
      send(res, 507, { error: 'insufficient storage' });
      return;
    }
    holds = next;
    rebuildHoldIndex();
    await settleDeletes();
    send(res, 200, {});
    return;
  }

  if (pathname === '/holds') {
    if (method !== 'GET') {
      send(res, 405, { error: 'method not allowed' });
      return;
    }
    const list = sortHoldList(holds.values()).map((h) => ({
      id: h.id,
      camera: h.camera,
      from: h.from,
      to: h.to,
    }));
    send(res, 200, { holds: list });
    return;
  }

  if (pathname === '/status') {
    if (method !== 'GET') {
      send(res, 405, { error: 'method not allowed' });
      return;
    }
    const status = await buildStatus();
    send(res, 200, status);
    return;
  }

  if (pathname.startsWith('/hold/')) {
    const id = pathname.slice('/hold/'.length);
    if (id.length === 0 || id.indexOf('/') !== -1) {
      send(res, 404, { error: 'not found' });
      return;
    }
    if (method !== 'DELETE') {
      send(res, 405, { error: 'method not allowed' });
      return;
    }
    if (!ID_RE.test(id)) {
      send(res, 404, { error: 'not found' });
      return;
    }
    if (damaged) {
      send(res, 503, { error: 'unavailable' });
      return;
    }
    if (!holds.has(id)) {
      send(res, 404, { error: 'not found' });
      return;
    }

    const next = new Map(holds);
    next.delete(id);
    if (!persistState(policy, sortHoldList(next.values()))) {
      send(res, 507, { error: 'insufficient storage' });
      return;
    }
    holds = next;
    rebuildHoldIndex();
    send(res, 200, {});
    return;
  }

  send(res, 404, { error: 'not found' });
}

// ---------------------------------------------------------------------------
// Startup
// ---------------------------------------------------------------------------

async function main(): Promise<void> {
  if (STATE_DIR !== '') {
    try {
      fs.mkdirSync(STATE_DIR, { recursive: true });
    } catch {
      // persistState will report 507 if the directory is unusable
    }
  }

  try {
    loadState();
  } catch {
    // Unreadable records mean "stopped", but the service must still start.
    damaged = true;
    policy = null;
    holds = new Map();
    rebuildHoldIndex();
  }

  const server = http.createServer((req, res) => {
    handle(req, res).catch(() => {
      if (!res.headersSent) {
        try {
          send(res, 500, { error: 'internal' });
        } catch {
          // ignore
        }
      } else {
        try {
          res.destroy();
        } catch {
          // ignore
        }
      }
    });
  });

  server.on('clientError', (_err, socket) => {
    try {
      socket.end('HTTP/1.1 400 Bad Request\r\n\r\n');
    } catch {
      // ignore
    }
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(PORT, '127.0.0.1', () => resolve());
  });

  void loop();
}

main().catch(() => {
  // Nothing useful can be done without a listening socket.
});
