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
type Seg = { camera: string; start: number; end: number; name: string; size: number; gen: number };
type HoldIndex = { froms: number[]; maxTo: number[] };
type BodyResult = { ok: true; value: unknown } | { ok: false };
type StoredState = { policy: Policy | null; holds: Hold[] };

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
// While the disk is short the list must be re-read often enough to start
// correcting within half a second. When it is not short, a slower refresh is
// plenty for the three-second age rule and keeps allocation churn down.
const SCAN_SHORT_MS = 300;
const SCAN_IDLE_MS = 800;
const STATUS_SCAN_MS = 1500;
const STATUS_SIZE_MS = 1500;
const O_NOFOLLOW = (fs.constants as any).O_NOFOLLOW ?? 0;

// ---------------------------------------------------------------------------
// In-memory state
// ---------------------------------------------------------------------------

let damaged = false;
let policy: Policy | null = null;
let holds: Map<string, Hold> = new Map();
let holdIndex: Map<string, HoldIndex> = new Map();
let policyVersion = 0;

// One snapshot serves both space and age enforcement. Segment objects are
// reused across scans so a steady tree of 60k files does not allocate 60k new
// objects every pass.
let segs: Seg[] = [];
let byCamera: Map<string, Map<string, Seg>> = new Map();
let segGen = 0;
let segEpoch = 0;
let scanAt = Number.NEGATIVE_INFINITY;
let sizesAt = Number.NEGATIVE_INFINITY;
let scanPromise: Promise<void> | null = null;
let sizePromise: Promise<void> | null = null;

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

function sleep(ms: number): Promise<void> {
  return new Promise<void>((resolve) => setTimeout(resolve, ms));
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
// or any edited byte is detected. A save writes a temporary file, fsyncs it,
// makes its directory entry durable, renames it over the record, then fsyncs
// the directory again before answering. A power cut can therefore leave
// either the old record or the new one, never a torn record. A temporary left
// by an unacknowledged save is ignored on the next start.
// ---------------------------------------------------------------------------

function stateFilePath(): string {
  return path.join(STATE_DIR, 'state.bin');
}

function stateTempPath(): string {
  return path.join(STATE_DIR, 'state.tmp');
}

function fsyncDir(): void {
  try {
    const dfd = fs.openSync(STATE_DIR, 'r');
    try {
      fs.fsyncSync(dfd);
    } finally {
      fs.closeSync(dfd);
    }
  } catch {
    // Best effort: some platforms refuse fsync on a directory.
  }
}

function fsyncFile(p: string): void {
  try {
    const fd = fs.openSync(p, 'r');
    try {
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    // Best effort.
  }
}

function encodeState(p: Policy | null, hs: Hold[]): Buffer {
  const payload = Buffer.from(JSON.stringify({ v: 1, policy: p, holds: hs }), 'utf8');
  const header = Buffer.alloc(12);
  MAGIC.copy(header, 0);
  header.writeUInt32BE(payload.length, 8);
  const digest = createHash('sha256').update(payload).digest();
  return Buffer.concat([header, payload, digest, TRAILER]);
}

function decodeState(buf: Buffer): StoredState | null {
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

function readStateFile(p: string): { exists: boolean; state: StoredState | null } {
  let st: fs.Stats;
  try {
    st = fs.lstatSync(p);
  } catch (e) {
    const code = (e as { code?: unknown }).code;
    if (code === 'ENOENT') return { exists: false, state: null };
    return { exists: true, state: null };
  }
  if (!st.isFile() || st.size > MAX_STATE_BYTES) return { exists: true, state: null };
  let buf: Buffer;
  try {
    buf = fs.readFileSync(p);
  } catch {
    return { exists: true, state: null };
  }
  return { exists: true, state: decodeState(buf) };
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
    // Make the temporary file's directory entry durable before the rename.
    // The rename then only has to change a name, and the directory fsync
    // after it makes the committed record durable.
    fsyncDir();
    fs.renameSync(tmp, dest);
    fsyncDir();
    fsyncFile(dest);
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

  // Only the committed record is authoritative. A temporary file is a save
  // that was never acknowledged; it is ignored, so an interrupted change can
  // never remove a hold or tighten a policy that was already answered 200.
  const dest = stateFilePath();
  const destR = readStateFile(dest);

  if (!destR.exists) {
    // First run, or a first save that was interrupted before its rename.
    return;
  }
  if (destR.state === null) {
    // The committed record exists but cannot be read: delete nothing and
    // leave it exactly as it is.
    damaged = true;
    return;
  }

  policy = destR.state.policy;
  holds = new Map();
  for (const h of destR.state.holds) holds.set(h.id, h);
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

// For each camera, holds sorted by `from` plus a prefix maximum of `to`.
// A segment overlaps a hold when some hold has from < seg.end and
// to > seg.start; the prefix maximum answers that with a binary search.
function rebuildHoldIndex(): void {
  const groups = new Map<string, Hold[]>();
  for (const h of holds.values()) {
    let arr = groups.get(h.camera);
    if (arr === undefined) {
      arr = [];
      groups.set(h.camera, arr);
    }
    arr.push(h);
  }

  const idx = new Map<string, HoldIndex>();
  for (const [camera, arr] of groups) {
    arr.sort((a, b) => a.from - b.from);
    const froms: number[] = new Array(arr.length);
    const maxTo: number[] = new Array(arr.length);
    let m = Number.NEGATIVE_INFINITY;
    for (let i = 0; i < arr.length; i++) {
      froms[i] = arr[i].from;
      if (arr[i].to > m) m = arr[i].to;
      maxTo[i] = m;
    }
    idx.set(camera, { froms, maxTo });
  }
  holdIndex = idx;
}

function isHeld(seg: Seg): boolean {
  const h = holdIndex.get(seg.camera);
  if (h === undefined) return false;
  const froms = h.froms;
  let lo = 0;
  let hi = froms.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (froms[mid] < seg.end) lo = mid + 1;
    else hi = mid;
  }
  if (lo === 0) return false;
  return h.maxTo[lo - 1] > seg.start;
}

// ---------------------------------------------------------------------------
// Video scanning
// ---------------------------------------------------------------------------

function compareSegs(a: Seg, b: Seg): number {
  if (a.start !== b.start) return a.start - b.start;
  if (a.camera !== b.camera) return a.camera < b.camera ? -1 : 1;
  if (a.end !== b.end) return a.end - b.end;
  return a.name < b.name ? -1 : a.name > b.name ? 1 : 0;
}

async function mapLimit<T>(items: T[], limit: number, fn: (item: T) => Promise<void>): Promise<void> {
  let next = 0;
  const count = Math.min(limit, items.length);
  const workers: Promise<void>[] = [];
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

// Stream entries instead of materialising a Dirent array, so one camera with
// tens of thousands of files does not spike memory.
async function eachEntry(dirPath: string, cb: (e: any) => Promise<void>): Promise<void> {
  let dir: any;
  try {
    dir = await fsp.opendir(dirPath);
  } catch {
    return;
  }
  try {
    for await (const e of dir) {
      await cb(e);
    }
  } catch {
    // Stop reading this camera on error; its already-seen entries stay.
  } finally {
    try {
      await dir.close();
    } catch {
      // already closed
    }
  }
}

function isDirEntry(d: any): boolean | null {
  if (d.isDirectory()) return true;
  if (
    d.isSymbolicLink() ||
    d.isFile() ||
    d.isFIFO() ||
    d.isSocket() ||
    d.isBlockDevice() ||
    d.isCharacterDevice()
  ) {
    return false;
  }
  return null; // unknown type: decide with lstat
}

function isFileEntry(e: any): boolean | null {
  if (e.isFile()) return true;
  if (
    e.isSymbolicLink() ||
    e.isDirectory() ||
    e.isFIFO() ||
    e.isSocket() ||
    e.isBlockDevice() ||
    e.isCharacterDevice()
  ) {
    return false;
  }
  return null; // unknown type: decide with lstat
}

async function scanOnce(): Promise<void> {
  const gen = segGen + 1;
  const oldSegs = segs;
  segGen = gen;

  const out: Seg[] = [];
  const seenCameras = new Set<string>();
  let created = 0;

  let root: any[] | null = null;
  try {
    root = await fsp.readdir(VIDEO_DIR, { withFileTypes: true });
  } catch {
    root = null;
  }

  if (root === null) {
    // The video tree cannot be read; report nothing rather than acting on
    // stale paths.
    segs = [];
    byCamera = new Map();
    scanAt = performance.now();
    return;
  }

  const cameras: { name: string; entry: any }[] = [];
  for (const d of root) {
    const name = d.name;
    if (!CAMERA_RE.test(name)) continue;
    cameras.push({ name, entry: d });
  }

  await mapLimit(cameras, 16, async (c) => {
    let isDir = isDirEntry(c.entry);
    if (isDir === null) {
      const st = await lstatSafe(path.join(VIDEO_DIR, c.name));
      isDir = st !== null && st.isDirectory();
    }
    if (!isDir) return;

    seenCameras.add(c.name);
    let map = byCamera.get(c.name);
    if (map === undefined) {
      map = new Map<string, Seg>();
      byCamera.set(c.name, map);
    }
    const camMap = map;

    await eachEntry(path.join(VIDEO_DIR, c.name), async (e) => {
      const parsed = parseSegName(e.name);
      if (parsed === null) return;

      let isFile = isFileEntry(e);
      if (isFile === null) {
        const st = await lstatSafe(path.join(VIDEO_DIR, c.name, e.name));
        isFile = st !== null && st.isFile();
      }
      if (!isFile) return;

      const end = parsed.start + parsed.length;
      let s = camMap.get(e.name);
      if (s !== undefined && s.start === parsed.start && s.end === end) {
        s.gen = gen;
      } else {
        s = { camera: c.name, start: parsed.start, end, name: e.name, size: -1, gen };
        camMap.set(e.name, s);
        created = created + 1;
      }
      out.push(s);
    });
  });

  // Drop segments that are no longer present (and their camera maps). Only
  // remove the map entry if it still points at the stale object, so a segment
  // that reappeared under the same name is not thrown away.
  for (const s of oldSegs) {
    if (s.gen !== gen) {
      const m = byCamera.get(s.camera);
      if (m !== undefined && m.get(s.name) === s) m.delete(s.name);
    }
  }
  for (const cam of byCamera.keys()) {
    if (!seenCameras.has(cam)) byCamera.delete(cam);
  }

  out.sort(compareSegs);
  segs = out;
  if (created > 0) {
    segEpoch = segEpoch + 1;
    sizesAt = Number.NEGATIVE_INFINITY;
  }
  scanAt = performance.now();
}

async function ensureScan(maxAge: number): Promise<void> {
  if (performance.now() - scanAt <= maxAge) return;
  if (scanPromise !== null) {
    await scanPromise;
    return;
  }
  scanPromise = scanOnce()
    .catch(() => {
      // Keep the previous snapshot; retry on the next pass.
    })
    .finally(() => {
      scanPromise = null;
    });
  await scanPromise;
}

async function updateSizes(): Promise<void> {
  const list = segs;
  const epoch = segEpoch;
  let next = 0;
  const count = Math.min(64, list.length);
  const workers: Promise<void>[] = [];
  for (let w = 0; w < count; w++) {
    workers.push(
      (async () => {
        while (true) {
          const i = next;
          next = next + 1;
          if (i >= list.length) return;
          const s = list[i];
          const st = await lstatSafe(path.join(VIDEO_DIR, s.camera, s.name));
          s.size = st !== null && st.isFile() ? st.size : 0;
        }
      })(),
    );
  }
  await Promise.all(workers);
  // A scan that added segments during this pass invalidated the sizes we
  // just collected; leave sizesAt stale so they are refreshed again.
  if (segEpoch === epoch) sizesAt = performance.now();
}

async function ensureSizes(maxAge: number): Promise<void> {
  if (performance.now() - sizesAt <= maxAge) return;
  if (sizePromise !== null) {
    await sizePromise;
    return;
  }
  sizePromise = updateSizes()
    .catch(() => {
      // keep whatever sizes are known
    })
    .finally(() => {
      sizePromise = null;
    });
  await sizePromise;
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
  const count = Math.min(limit, items.length);
  const workers: Promise<void>[] = [];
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

async function runAge(p: Policy, snap: Seg[], effNow: number): Promise<void> {
  const version = policyVersion;
  const expired: Seg[] = [];
  for (const seg of snap) {
    if (isHeld(seg)) continue;
    const r = ruleFor(p, seg.camera);
    if (effNow - seg.end > r.max * 1000) expired.push(seg);
  }
  if (expired.length === 0) return;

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

  const snap = segs;
  // Phase 0: segments that ended more than their camera's min ago, oldest
  // first. Phase 1: everything left, also oldest first.
  for (let phase = 0; phase < 2; phase++) {
    for (const seg of snap) {
      if (policyVersion !== version || damaged) return;
      const cp = policy;
      if (cp === null) return;
      if (free >= cp.reserve) return;
      if (isHeld(seg)) continue;

      if (phase === 0) {
        if (!clockValid || effNow === null) continue;
        const r = ruleFor(cp, seg.camera);
        if (!(effNow - seg.end > r.min * 1000)) continue;
      }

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

    const free0 = await getFree();
    let short = false;
    if (free0 !== null && policy !== null) short = free0 < policy.reserve;

    // Space first: start correcting within the half-second budget even if a
    // directory scan happens to be slow.
    await ensureScan(short ? SCAN_SHORT_MS : SCAN_IDLE_MS);
    if (damaged || policy === null) return;

    const p = policy;
    const snap = segs;
    const clock = readClock();

    let effNow: number | null = null;
    if (clock !== null && snap.length > 0) {
      let newest = Number.NEGATIVE_INFINITY;
      for (const s of snap) {
        if (s.end > newest) newest = s.end;
      }
      const cap = newest + TEN_MINUTES;
      effNow = clock < cap ? clock : cap;
    }

    if (short) {
      const f = await getFree();
      if (f !== null && f < p.reserve) {
        await runSpace(p, clock !== null && effNow !== null, effNow, f);
      }
    }

    if (damaged || policy === null) return;
    if (clock !== null && effNow !== null) {
      const pAge = policy;
      if (pAge !== null) await runAge(pAge, snap, effNow);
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
    await sleep(TICK_MS);
  }
}

// ---------------------------------------------------------------------------
// Status
// ---------------------------------------------------------------------------

async function buildStatus(): Promise<{
  state: string;
  free: number;
  segments: number;
  bytes: number;
  held: number;
}> {
  await ensureScan(STATUS_SCAN_MS);
  await ensureSizes(STATUS_SIZE_MS);
  const snap = segs;

  let bytes = 0;
  for (const s of snap) {
    if (s.size > 0) bytes = bytes + s.size;
  }

  let held = 0;
  for (const s of snap) {
    if (isHeld(s)) held = held + 1;
  }

  const fresh = await getFree();
  const free = fresh === null ? (lastFree === null ? 0 : lastFree) : fresh;

  let state = 'stopped';
  const p = policy;
  if (!damaged && p !== null) {
    state = free < p.reserve ? 'short' : 'ok';
  }

  return { state, free, segments: snap.length, bytes, held };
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

// The port may still be held briefly by the process that was just killed;
// retry for a while so a restart always ends up listening.
async function listen(server: http.Server, port: number): Promise<void> {
  const deadline = performance.now() + 9000;
  while (true) {
    try {
      await new Promise<void>((resolve, reject) => {
        const onError = (err: Error) => {
          server.off('listening', onListening);
          reject(err);
        };
        const onListening = () => {
          server.off('error', onError);
          resolve();
        };
        server.once('error', onError);
        server.once('listening', onListening);
        server.listen(port, '127.0.0.1');
      });
      return;
    } catch (e) {
      if (performance.now() >= deadline) throw e;
      await sleep(50);
    }
  }
}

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

  await listen(server, PORT);

  void loop();
}

main().catch(() => {
  // Nothing useful can be done without a listening socket.
});
