import * as http from 'node:http';
import * as fs from 'node:fs';
import * as fsp from 'node:fs/promises';
import * as path from 'node:path';
import * as crypto from 'node:crypto';
import { performance } from 'node:perf_hooks';

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

const VIDEO_DIR = process.env.VIDEO_DIR ?? '';
const STATE_DIR = process.env.STATE_DIR ?? '';
const CLOCK_FILE = process.env.CLOCK_FILE ?? '';
const PORT = Number(process.env.PORT);

const STATE_FILE = path.join(STATE_DIR, 'state.dat');
const TMP_FILE = path.join(STATE_DIR, 'state.tmp');
const MAX_BODY = 8 * 1024 * 1024;
const CLOCK_CAP_MS = 10 * 60 * 1000;
const TICK_MS = 250;
// A full rescan of 60k segments allocates a fresh map. Doing that four times a
// second keeps V8's heap needlessly large, so scan on a slower cadence and
// force a fresh scan sooner only while the disk is actually short.
const SCAN_MS = 1000;
const STATUS_MAX_AGE_MS = 2000;
const STAT_BATCH = 128;

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

type CamPolicy = { min: number; max: number };
type Policy = { reserve: number; cameras: Record<string, CamPolicy> };
type Hold = { id: string; camera: string; from: number; to: number };
type Segment = { cam: string; start: number; length: number; size: number };
type Interval = { from: number; to: number };
type Result = [number, unknown];

// ---------------------------------------------------------------------------
// Constants / regexes
// ---------------------------------------------------------------------------

// Camera names and hold ids share the same alphabet.
const NAME_RE = /^[a-z0-9-]{1,40}$/;
// 13 digit start, length 1..60000 with no leading zero, exact .mp4 suffix.
const SEG_RE = /^([0-9]{13})-([1-9][0-9]{0,4})\.mp4$/;

// ---------------------------------------------------------------------------
// Mutable service state
// ---------------------------------------------------------------------------

let policy: Policy | null = null;
let holds: Hold[] = [];
let damaged = false;

// Segment index, keyed by camera/start-length. Sizes are cached so a rescan of
// an unchanged directory does not need one stat per file.
let index = new Map<string, Segment>();
let indexTime = -Infinity;
let scanPromise: Promise<boolean> | null = null;

// Holds merged into disjoint intervals per camera, for O(log n) overlap tests.
let merged = new Map<string, Interval[]>();

// One async mutex serialises deletion passes with policy/hold changes, so a
// hold answered 200 can never be overtaken by an in-flight delete.
let lockChain: Promise<void> = Promise.resolve();

async function withLock<T>(fn: () => Promise<T>): Promise<T> {
  const previous = lockChain;
  let release: () => void = () => {};
  lockChain = new Promise<void>((resolve) => {
    release = resolve;
  });
  await previous;
  try {
    return await fn();
  } finally {
    release();
  }
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

function isPlainObject(value: unknown): boolean {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

// The brief asks for integers, not merely integers that fit exactly in a
// double. A large reserve (or a huge min/max) is still a whole number and must
// be accepted; rejecting it would leave the service stopped.
function isWholeNumber(value: unknown): boolean {
  return typeof value === 'number' && Number.isInteger(value);
}

// `$` in JavaScript also matches just before a trailing line terminator, so a
// name like "cam\n" would pass /^[a-z0-9-]+$/. Requiring the match to cover the
// whole string makes these names exact.
function fullMatch(re: RegExp, text: string): RegExpExecArray | null {
  const match = re.exec(text);
  return match !== null && match[0] === text ? match : null;
}

function hasOwn(obj: object, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

function compareIds(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function sha256(text: string): string {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

function segmentKey(cam: string, start: number, length: number): string {
  return cam + '/' + start + '-' + length;
}

function segmentPath(seg: Segment): string {
  // start is always rendered as exactly 13 digits, which reproduces the
  // on-disk name even when the original had leading zeroes.
  const name = String(seg.start).padStart(13, '0') + '-' + seg.length + '.mp4';
  return path.join(VIDEO_DIR, seg.cam, name);
}

function cameraPolicy(pol: Policy, cam: string): CamPolicy {
  if (hasOwn(pol.cameras, cam)) return pol.cameras[cam];
  return pol.cameras['*'];
}

// ---------------------------------------------------------------------------
// Clock and free space
// ---------------------------------------------------------------------------

// Read the clock file every time; never use the system clock for age decisions.
function readClock(): number | null {
  let text: string;
  try {
    text = fs.readFileSync(CLOCK_FILE, 'utf8');
  } catch {
    return null;
  }
  const trimmed = text.trim();
  // A whole number, possibly negative. Values too large to represent exactly
  // are still readable: tick() caps the effective time at ten minutes past the
  // newest segment end, so an absurdly large clock cannot make us over-delete.
  if (!fullMatch(/^-?[0-9]+$/, trimmed)) return null;
  const value = Number(trimmed);
  if (Number.isNaN(value)) return null;
  return value;
}

// Bytes an ordinary user can still write to the video disk.
function freeBytes(): number | null {
  try {
    const st = fs.statfsSync(VIDEO_DIR);
    // bavail is what an unprivileged user may still allocate, counted in
    // bsize blocks. Clamp away platform oddities that report a negative
    // figure for reserved space.
    return Math.max(0, Number(st.bavail) * Number(st.bsize));
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Hold interval index
// ---------------------------------------------------------------------------

function rebuildMergedHolds(): void {
  const byCamera = new Map<string, Interval[]>();
  for (const hold of holds) {
    let list = byCamera.get(hold.camera);
    if (!list) {
      list = [];
      byCamera.set(hold.camera, list);
    }
    list.push({ from: hold.from, to: hold.to });
  }
  const out = new Map<string, Interval[]>();
  for (const [cam, list] of byCamera) {
    list.sort((a, b) => a.from - b.from || a.to - b.to);
    const mergedList: Interval[] = [];
    for (const interval of list) {
      const last = mergedList[mergedList.length - 1];
      if (last && interval.from <= last.to) {
        if (interval.to > last.to) last.to = interval.to;
      } else {
        mergedList.push({ from: interval.from, to: interval.to });
      }
    }
    out.set(cam, mergedList);
  }
  merged = out;
}

function isHeld(seg: Segment): boolean {
  const list = merged.get(seg.cam);
  if (!list || list.length === 0) return false;
  const end = seg.start + seg.length;
  // Last interval whose from is before the segment end is the only one that
  // can overlap, because the merged list is disjoint and ordered.
  let lo = 0;
  let hi = list.length - 1;
  let found = -1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (list[mid].from < end) {
      found = mid;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  if (found < 0) return false;
  return list[found].to > seg.start;
}

// ---------------------------------------------------------------------------
// Directory scan
// ---------------------------------------------------------------------------

async function doScan(): Promise<boolean> {
  let root: fs.Dirent[];
  try {
    root = await fsp.readdir(VIDEO_DIR, { withFileTypes: true });
  } catch {
    // Cannot see the video disk: be conservative and delete nothing.
    return false;
  }

  const old = index;
  const next = new Map<string, Segment>();

  const cameraNames: string[] = [];
  for (const dirEntry of root) {
    if (!fullMatch(NAME_RE, dirEntry.name)) continue;
    if (dirEntry.isSymbolicLink() || dirEntry.isFile()) continue;

    const cameraDir = path.join(VIDEO_DIR, dirEntry.name);
    // A dirent that already says "directory" is a real directory (a symlink
    // reports isSymbolicLink instead). Only fall back to lstat when the type
    // is unknown, and never follow a link.
    if (!dirEntry.isDirectory()) {
      try {
        const dirStat = await fsp.lstat(cameraDir);
        if (!dirStat.isDirectory()) continue;
      } catch {
        continue;
      }
    }
    cameraNames.push(dirEntry.name);
  }
  // The camera dirents are no longer needed; release them before the per-file
  // work so a very wide video directory does not inflate the scan's peak.
  root.length = 0;

  const scanCamera = async (cam: string): Promise<void> => {
    const cameraDir = path.join(VIDEO_DIR, cam);
    let dir: fs.Dir;
    try {
      // Stream a camera's entries in bounded chunks instead of materialising
      // one Dirent per file: with 60k files in one camera that array is the
      // single largest allocation of the whole scan.
      dir = await fsp.opendir(cameraDir, { bufferSize: 1024 });
    } catch {
      return;
    }

    // Keep only a bounded batch of not-yet-stat'ed names in memory too.
    let pending: { start: number; length: number; key: string; full: string }[] = [];

    const flush = async (): Promise<void> => {
      if (pending.length === 0) return;
      const chunk = pending;
      pending = [];
      const stats = await Promise.all(
        chunk.map((item) => fsp.lstat(item.full).catch(() => null)),
      );
      for (let j = 0; j < chunk.length; j++) {
        const stat = stats[j];
        if (!stat || !stat.isFile()) continue;
        const item = chunk[j];
        next.set(item.key, {
          cam,
          start: item.start,
          length: item.length,
          size: stat.size,
        });
      }
    };

    try {
      for await (const fileEntry of dir) {
        const match = fullMatch(SEG_RE, fileEntry.name);
        if (!match) continue;
        const length = Number(match[2]);
        if (length < 1 || length > 60000) continue;
        if (fileEntry.isDirectory() || fileEntry.isSymbolicLink()) continue;

        const start = Number(match[1]);
        const key = segmentKey(cam, start, length);

        if (fileEntry.isFile() && old.has(key)) {
          // Reuse the cached entry (and its size) for an unchanged file.
          next.set(key, old.get(key) as Segment);
        } else {
          pending.push({
            start,
            length,
            key,
            full: path.join(cameraDir, fileEntry.name),
          });
          if (pending.length >= STAT_BATCH) await flush();
        }
      }
    } catch {
      // A read error part-way through keeps whatever was already seen.
    } finally {
      try {
        await dir.close();
      } catch {
        // already closed
      }
    }
    await flush();
  };

  // A little concurrency keeps a scan fast when there are many cameras, while
  // staying low enough that the open-directory and Dirent peaks stay small.
  let cursor = 0;
  const worker = async (): Promise<void> => {
    for (;;) {
      const i = cursor++;
      if (i >= cameraNames.length) return;
      await scanCamera(cameraNames[i]);
    }
  };
  const workers = Math.min(16, cameraNames.length);
  await Promise.all(Array.from({ length: workers }, () => worker()));

  index = next;
  indexTime = performance.now();
  return true;
}

function refreshIndex(): Promise<boolean> {
  if (scanPromise) return scanPromise;
  scanPromise = doScan().finally(() => {
    scanPromise = null;
  });
  return scanPromise;
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

function validatePolicyBody(value: unknown): Policy | null {
  if (!isPlainObject(value)) return null;
  const body = value as Record<string, unknown>;

  const reserve = body.reserve;
  if (!isWholeNumber(reserve) || (reserve as number) < 0) return null;

  const cameras = body.cameras;
  if (!isPlainObject(cameras)) return null;
  const cameraObj = cameras as Record<string, unknown>;
  if (!hasOwn(cameraObj, '*')) return null;

  const out: Record<string, CamPolicy> = {};
  for (const key of Object.keys(cameraObj)) {
    if (key !== '*' && !fullMatch(NAME_RE, key)) return null;
    const raw = cameraObj[key];
    if (!isPlainObject(raw)) return null;
    const entry = raw as Record<string, unknown>;
    const min = entry.min;
    const max = entry.max;
    if (!isWholeNumber(min) || !isWholeNumber(max)) return null;
    if ((min as number) < 0 || (min as number) > (max as number)) return null;
    out[key] = { min: min as number, max: max as number };
  }

  return { reserve: reserve as number, cameras: out };
}

function validateHoldBody(value: unknown): Hold | null {
  if (!isPlainObject(value)) return null;
  const body = value as Record<string, unknown>;

  const id = body.id;
  const camera = body.camera;
  const from = body.from;
  const to = body.to;

  if (typeof id !== 'string' || !fullMatch(NAME_RE, id)) return null;
  if (typeof camera !== 'string' || !fullMatch(NAME_RE, camera)) return null;
  if (!isWholeNumber(from) || !isWholeNumber(to)) return null;
  if ((from as number) < 0 || (to as number) <= (from as number)) return null;

  return {
    id,
    camera,
    from: from as number,
    to: to as number,
  };
}

function validateLoadedPolicy(value: unknown): Policy | null | undefined {
  if (value === null) return null;
  if (!isPlainObject(value)) return undefined;
  const body = value as Record<string, unknown>;

  const reserve = body.reserve;
  if (!isWholeNumber(reserve) || (reserve as number) < 0) return undefined;

  const cameras = body.cameras;
  if (!isPlainObject(cameras)) return undefined;
  const cameraObj = cameras as Record<string, unknown>;
  if (!hasOwn(cameraObj, '*')) return undefined;

  const out: Record<string, CamPolicy> = {};
  for (const key of Object.keys(cameraObj)) {
    if (key !== '*' && !fullMatch(NAME_RE, key)) return undefined;
    const raw = cameraObj[key];
    if (!isPlainObject(raw)) return undefined;
    const entry = raw as Record<string, unknown>;
    const min = entry.min;
    const max = entry.max;
    if (!isWholeNumber(min) || !isWholeNumber(max)) return undefined;
    if ((min as number) < 0 || (min as number) > (max as number)) return undefined;
    out[key] = { min: min as number, max: max as number };
  }

  return { reserve: reserve as number, cameras: out };
}

function validateLoadedHolds(value: unknown): Hold[] | undefined {
  if (!Array.isArray(value)) return undefined;
  const seen = new Set<string>();
  const out: Hold[] = [];
  for (const raw of value) {
    if (!isPlainObject(raw)) return undefined;
    const body = raw as Record<string, unknown>;
    const id = body.id;
    const camera = body.camera;
    const from = body.from;
    const to = body.to;
    if (typeof id !== 'string' || !fullMatch(NAME_RE, id)) return undefined;
    if (seen.has(id)) return undefined;
    if (typeof camera !== 'string' || !fullMatch(NAME_RE, camera)) return undefined;
    if (!isWholeNumber(from) || !isWholeNumber(to)) return undefined;
    if ((from as number) < 0 || (to as number) <= (from as number)) return undefined;
    seen.add(id);
    out.push({ id, camera, from: from as number, to: to as number });
  }
  out.sort((a, b) => compareIds(a.id, b.id));
  return out;
}

function policyEquals(a: Policy, b: Policy): boolean {
  if (a.reserve !== b.reserve) return false;
  const aKeys = Object.keys(a.cameras);
  const bKeys = Object.keys(b.cameras);
  if (aKeys.length !== bKeys.length) return false;
  for (const key of aKeys) {
    if (!hasOwn(b.cameras, key)) return false;
    const av = a.cameras[key];
    const bv = b.cameras[key];
    if (av.min !== bv.min || av.max !== bv.max) return false;
  }
  return true;
}

// ---------------------------------------------------------------------------
// Durable state
// ---------------------------------------------------------------------------

function buildPayload(pol: Policy | null, list: Hold[]): string {
  const cameras: Record<string, CamPolicy> = {};
  if (pol) {
    for (const key of Object.keys(pol.cameras).sort()) {
      const value = pol.cameras[key];
      cameras[key] = { min: value.min, max: value.max };
    }
  }
  const sortedHolds = list
    .slice()
    .sort((a, b) => compareIds(a.id, b.id))
    .map((hold) => ({
      id: hold.id,
      camera: hold.camera,
      from: hold.from,
      to: hold.to,
    }));
  return JSON.stringify({
    v: 1,
    policy: pol ? { reserve: pol.reserve, cameras } : null,
    holds: sortedHolds,
  });
}

// Force the directory entry. Some platforms do not allow fsync on a directory
// (it returns EINVAL); that is not a storage failure, so errors are ignored.
function syncStateDir(): void {
  let fd: number | undefined;
  try {
    fd = fs.openSync(STATE_DIR, 'r');
    fs.fsyncSync(fd);
  } catch {
    // ignore
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore
      }
    }
  }
}

// Returns 0 on success, 507 when the state disk is full, 503 otherwise.
function writeState(pol: Policy | null, list: Hold[]): number {
  const payload = buildPayload(pol, list);
  const text = 'RETENTION1\n' + sha256(payload) + '\n' + payload + '\n';
  const buf = Buffer.from(text, 'utf8');

  let fd: number | undefined;
  try {
    fd = fs.openSync(TMP_FILE, 'w');
    let offset = 0;
    while (offset < buf.length) {
      const written = fs.writeSync(fd, buf, offset, buf.length - offset);
      if (written <= 0) throw new Error('short write');
      offset += written;
    }
    // Force the record itself before the rename makes it visible, then force
    // the temporary file's directory entry, so a crash cannot leave a rename
    // pointing at an inode whose entry was never written.
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    syncStateDir();

    fs.renameSync(TMP_FILE, STATE_FILE);

    // The rename is the commit point. Force the directory so an acknowledged
    // change survives a power cut even if the filesystem reorders metadata.
    syncStateDir();
    return 0;
  } catch (error) {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore
      }
    }
    try {
      fs.unlinkSync(TMP_FILE);
    } catch {
      // ignore
    }
    const code = (error as { code?: string } | null)?.code;
    if (code === 'ENOSPC' || code === 'EDQUOT') return 507;
    return 503;
  }
}

type Decoded = { policy: Policy | null; holds: Hold[] };

function decodeState(content: string): Decoded | null {
  // A complete record ends in a newline and has exactly three lines.
  if (!content.endsWith('\n')) return null;
  const parts = content.slice(0, -1).split('\n');
  if (parts.length !== 3) return null;
  if (parts[0] !== 'RETENTION1') return null;

  const expectedHash = parts[1];
  const payload = parts[2];
  if (!fullMatch(/^[0-9a-f]{64}$/, expectedHash)) return null;
  if (sha256(payload) !== expectedHash) return null;

  let obj: unknown;
  try {
    obj = JSON.parse(payload);
  } catch {
    return null;
  }
  if (!isPlainObject(obj)) return null;
  const body = obj as Record<string, unknown>;
  if (body.v !== 1) return null;

  const pol = validateLoadedPolicy(body.policy);
  if (pol === undefined) return null;
  const loadedHolds = validateLoadedHolds(body.holds);
  if (loadedHolds === undefined) return null;

  return { policy: pol, holds: loadedHolds };
}

function loadState(): void {
  let content: string;
  try {
    content = fs.readFileSync(STATE_FILE, 'utf8');
  } catch (error) {
    const code = (error as { code?: string } | null)?.code;
    policy = null;
    holds = [];
    // A missing file simply means no policy has been set yet. Anything else
    // means the records cannot be read, so we must stop deleting.
    damaged = code !== 'ENOENT';
    return;
  }

  const decoded = decodeState(content);
  if (!decoded) {
    policy = null;
    holds = [];
    damaged = true;
    return;
  }

  policy = decoded.policy;
  holds = decoded.holds;
  damaged = false;
}

// ---------------------------------------------------------------------------
// Deletion
// ---------------------------------------------------------------------------

async function deleteSegment(seg: Segment): Promise<boolean> {
  const cameraDir = path.join(VIDEO_DIR, seg.cam);
  const full = segmentPath(seg);
  const key = segmentKey(seg.cam, seg.start, seg.length);

  // Re-check the camera immediately before touching the file: if the camera
  // directory has been swapped for a link since the scan, do not follow it.
  try {
    const dirStat = await fsp.lstat(cameraDir);
    if (!dirStat.isDirectory()) {
      index.delete(key);
      return false;
    }
  } catch (error) {
    const code = (error as { code?: string } | null)?.code;
    if (code === 'ENOENT') index.delete(key);
    return false;
  }

  try {
    // lstat does not follow links; anything that is not a regular file is not
    // a segment and must not be unlinked.
    const stat = await fsp.lstat(full);
    if (!stat.isFile()) {
      index.delete(key);
      return false;
    }
  } catch (error) {
    const code = (error as { code?: string } | null)?.code;
    if (code === 'ENOENT') index.delete(key);
    return false;
  }

  try {
    await fsp.unlink(full);
    index.delete(key);
    return true;
  } catch (error) {
    const code = (error as { code?: string } | null)?.code;
    if (code === 'ENOENT') index.delete(key);
    // Rule 5: a file that cannot be deleted never stops the others.
    return false;
  }
}

function byOldest(a: Segment, b: Segment): number {
  return (
    a.start - b.start ||
    (a.cam < b.cam ? -1 : a.cam > b.cam ? 1 : 0) ||
    a.length - b.length
  );
}

// ---------------------------------------------------------------------------
// Maintenance
// ---------------------------------------------------------------------------

let ticking = false;

async function tick(): Promise<void> {
  if (ticking) return;
  ticking = true;
  try {
    // Rescan on a steady cadence while a policy is active (age deletion needs
    // to see new files within 3 s). While the disk is short, rescan every
    // tick so newly arrived segments are found and being short is put right
    // within half a second. With no policy the index only feeds /status, so
    // it can be much older.
    const active = policy !== null && !damaged;
    const sinceScan = performance.now() - indexTime;
    let needScan = sinceScan >= (active ? SCAN_MS : STATUS_MAX_AGE_MS);
    if (active && !needScan && sinceScan >= TICK_MS) {
      const pol = policy as Policy;
      const measured = freeBytes();
      if (measured !== null && measured < pol.reserve) needScan = true;
    }
    if (needScan) {
      const scanned = await refreshIndex();
      // If the video disk cannot be read at all, delete nothing.
      if (!scanned) return;
    }

    await withLock(async () => {
      // Rule 6: before a policy exists, or when records are damaged, nothing
      // is deleted.
      if (damaged) return;
      const pol = policy;
      if (!pol) return;

      const segments = Array.from(index.values());

      // Rule 4: effective time is capped at 10 minutes past the end of the
      // newest segment. If the clock is unreadable, age deletion is disabled
      // and every segment counts as inside its min.
      const clock = readClock();
      let nowMs: number | null = null;
      if (clock !== null) {
        let newestEnd = -Infinity;
        for (const seg of segments) {
          const end = seg.start + seg.length;
          if (end > newestEnd) newestEnd = end;
        }
        nowMs =
          newestEnd === -Infinity
            ? clock
            : Math.min(clock, newestEnd + CLOCK_CAP_MS);
      }

      // Rule 3: age deletion, never touching held segments.
      if (nowMs !== null) {
        for (const seg of segments) {
          if (isHeld(seg)) continue;
          const maxMs = cameraPolicy(pol, seg.cam).max * 1000;
          if (nowMs - (seg.start + seg.length) > maxMs) {
            await deleteSegment(seg);
          }
        }
      }

      // Rule 2: space deletion.
      let free = freeBytes();
      if (free === null) return;
      if (free >= pol.reserve) return;

      const eligible: Segment[] = [];
      const rest: Segment[] = [];
      for (const seg of index.values()) {
        if (isHeld(seg)) continue;
        if (nowMs === null) {
          // Every segment counts as inside its min.
          rest.push(seg);
          continue;
        }
        const minMs = cameraPolicy(pol, seg.cam).min * 1000;
        if (nowMs - (seg.start + seg.length) > minMs) eligible.push(seg);
        else rest.push(seg);
      }
      eligible.sort(byOldest);
      rest.sort(byOldest);

      // Oldest first among segments past their min...
      for (const seg of eligible) {
        if (free >= pol.reserve) break;
        if (isHeld(seg)) continue;
        if (await deleteSegment(seg)) {
          const updated = freeBytes();
          // If free space cannot be measured, stop deleting rather than carry
          // on without knowing whether the reserve has been reached.
          if (updated === null) return;
          free = updated;
        }
      }
      if (free >= pol.reserve) return;

      // ...then the rest, also oldest first.
      for (const seg of rest) {
        if (free >= pol.reserve) break;
        if (isHeld(seg)) continue;
        if (await deleteSegment(seg)) {
          const updated = freeBytes();
          if (updated === null) return;
          free = updated;
        }
      }
    });
  } finally {
    ticking = false;
  }
}

async function loop(): Promise<void> {
  const started = performance.now();
  try {
    await tick();
  } catch {
    // Keep the maintenance loop alive.
  }
  const elapsed = performance.now() - started;
  setTimeout(() => {
    void loop();
  }, Math.max(0, TICK_MS - elapsed));
}

// ---------------------------------------------------------------------------
// API handlers
// ---------------------------------------------------------------------------

async function handlePolicy(value: unknown): Promise<Result> {
  const nextPolicy = validatePolicyBody(value);
  if (!nextPolicy) return [400, { error: 'malformed policy' }];

  return withLock(async () => {
    if (damaged) return [503, { error: 'state damaged' }];
    if (policy && policyEquals(policy, nextPolicy)) return [200, {}];

    const code = writeState(nextPolicy, holds);
    if (code !== 0) return [code, { error: 'cannot store state' }];

    policy = nextPolicy;
    return [200, {}];
  });
}

async function handlePutHold(value: unknown): Promise<Result> {
  const nextHold = validateHoldBody(value);
  if (!nextHold) return [400, { error: 'malformed hold' }];

  return withLock(async () => {
    if (damaged) return [503, { error: 'state damaged' }];

    const existing = holds.find((hold) => hold.id === nextHold.id);
    if (existing) {
      const same =
        existing.camera === nextHold.camera &&
        existing.from === nextHold.from &&
        existing.to === nextHold.to;
      return same ? [200, {}] : [409, { error: 'hold id conflict' }];
    }

    const nextHolds = holds
      .concat([nextHold])
      .sort((a, b) => compareIds(a.id, b.id));

    const code = writeState(policy, nextHolds);
    if (code !== 0) return [code, { error: 'cannot store state' }];

    holds = nextHolds;
    rebuildMergedHolds();
    return [200, {}];
  });
}

async function handleDeleteHold(id: string): Promise<Result> {
  return withLock(async () => {
    if (damaged) return [503, { error: 'state damaged' }];

    const position = holds.findIndex((hold) => hold.id === id);
    if (position < 0) return [404, { error: 'not found' }];

    const nextHolds = holds.slice();
    nextHolds.splice(position, 1);

    const code = writeState(policy, nextHolds);
    if (code !== 0) return [code, { error: 'cannot store state' }];

    holds = nextHolds;
    rebuildMergedHolds();
    return [200, {}];
  });
}

function handleGetHolds(): Result {
  if (damaged) return [503, { error: 'state damaged' }];
  const list = holds.map((hold) => ({
    id: hold.id,
    camera: hold.camera,
    from: hold.from,
    to: hold.to,
  }));
  return [200, { holds: list }];
}

async function handleStatus(): Promise<Result> {
  // Keep the reported segment snapshot within the 3 second freshness bound.
  if (performance.now() - indexTime > STATUS_MAX_AGE_MS) {
    try {
      await refreshIndex();
    } catch {
      // Fall back to whatever we already have.
    }
  }

  let segments = 0;
  let bytes = 0;
  let held = 0;
  for (const seg of index.values()) {
    segments += 1;
    bytes += seg.size;
    if (isHeld(seg)) held += 1;
  }

  const measured = freeBytes();
  const free = measured === null ? 0 : measured;

  let state: string;
  if (damaged || !policy) {
    state = 'stopped';
  } else if (free < policy.reserve) {
    state = 'short';
  } else {
    state = 'ok';
  }

  return [200, { state, free, segments, bytes, held }];
}

// ---------------------------------------------------------------------------
// HTTP plumbing
// ---------------------------------------------------------------------------

function readBody(req: http.IncomingMessage): Promise<Buffer | null> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    let size = 0;
    let tooLarge = false;
    let done = false;

    const finish = (): void => {
      if (done) return;
      done = true;
      resolve(tooLarge ? null : Buffer.concat(chunks));
    };

    req.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size > MAX_BODY) {
        tooLarge = true;
        chunks.length = 0;
      } else if (!tooLarge) {
        chunks.push(chunk);
      }
    });
    req.on('end', finish);
    // An aborted request never emits "end"; "close" settles the promise so the
    // handler and its buffers are not left waiting.
    req.on('close', finish);
    req.on('error', () => {
      done = true;
      resolve(null);
    });
  });
}

function parseJson(buf: Buffer): { ok: true; value: unknown } | { ok: false } {
  let text = buf.toString('utf8');
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
  try {
    return { ok: true, value: JSON.parse(text) };
  } catch {
    return { ok: false };
  }
}

function send(
  res: http.ServerResponse,
  code: number,
  body: unknown,
  allow?: string,
): void {
  let text: string;
  try {
    text = JSON.stringify(body);
  } catch {
    text = '{"error":"internal"}';
    code = 500;
  }
  const headers: Record<string, string> = {
    'content-type': 'application/json',
    'content-length': String(Buffer.byteLength(text)),
  };
  if (allow) headers.allow = allow;
  try {
    res.writeHead(code, headers);
    res.end(text);
  } catch {
    try {
      res.destroy();
    } catch {
      // ignore
    }
  }
}

function methodNotAllowed(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  allow: string,
): void {
  req.resume();
  send(res, 405, { error: 'method not allowed' }, allow);
}

async function handle(
  req: http.IncomingMessage,
  res: http.ServerResponse,
): Promise<void> {
  const rawUrl = req.url ?? '/';
  const queryAt = rawUrl.indexOf('?');
  const pathname = queryAt >= 0 ? rawUrl.slice(0, queryAt) : rawUrl;
  const method = (req.method ?? '').toUpperCase();

  if (pathname === '/policy') {
    if (method !== 'PUT') {
      methodNotAllowed(req, res, 'PUT');
      return;
    }
    const body = await readBody(req);
    if (body === null) {
      send(res, 400, { error: 'malformed body' });
      return;
    }
    const parsed = parseJson(body);
    if (!parsed.ok) {
      send(res, 400, { error: 'malformed json' });
      return;
    }
    const result = await handlePolicy(parsed.value);
    send(res, result[0], result[1]);
    if (result[0] === 200) tick().catch(() => {});
    return;
  }

  if (pathname === '/hold') {
    if (method !== 'PUT') {
      methodNotAllowed(req, res, 'PUT');
      return;
    }
    const body = await readBody(req);
    if (body === null) {
      send(res, 400, { error: 'malformed body' });
      return;
    }
    const parsed = parseJson(body);
    if (!parsed.ok) {
      send(res, 400, { error: 'malformed json' });
      return;
    }
    const result = await handlePutHold(parsed.value);
    send(res, result[0], result[1]);
    return;
  }

  if (pathname === '/holds') {
    if (method !== 'GET') {
      methodNotAllowed(req, res, 'GET');
      return;
    }
    req.resume();
    const result = handleGetHolds();
    send(res, result[0], result[1]);
    return;
  }

  if (pathname === '/status') {
    if (method !== 'GET') {
      methodNotAllowed(req, res, 'GET');
      return;
    }
    req.resume();
    const result = await handleStatus();
    send(res, result[0], result[1]);
    return;
  }

  if (pathname.startsWith('/hold/')) {
    const rawId = pathname.slice('/hold/'.length);
    if (rawId.length === 0 || rawId.includes('/')) {
      req.resume();
      send(res, 404, { error: 'not found' });
      return;
    }
    if (method !== 'DELETE') {
      methodNotAllowed(req, res, 'DELETE');
      return;
    }
    req.resume();
    let id: string;
    try {
      id = decodeURIComponent(rawId);
    } catch {
      send(res, 400, { error: 'malformed path' });
      return;
    }
    const result = await handleDeleteHold(id);
    send(res, result[0], result[1]);
    if (result[0] === 200) tick().catch(() => {});
    return;
  }

  req.resume();
  send(res, 404, { error: 'not found' });
}

// ---------------------------------------------------------------------------
// Startup
// ---------------------------------------------------------------------------

function main(): void {
  try {
    fs.mkdirSync(STATE_DIR, { recursive: true });
  } catch {
    // If it cannot be created, reads and writes will fail conservatively.
  }

  loadState();
  rebuildMergedHolds();

  const server = http.createServer((req, res) => {
    handle(req, res).catch(() => {
      if (!res.headersSent) {
        send(res, 500, { error: 'internal' });
      } else {
        try {
          res.destroy();
        } catch {
          // ignore
        }
      }
    });
  });

  // Listen immediately so a restart is accepting connections right away;
  // scanning and maintenance happen afterwards.
  server.on('error', (error: { code?: string }) => {
    // A process that was just killed may take a moment to release the port.
    if (error && error.code === 'EADDRINUSE') {
      setTimeout(() => {
        try {
          server.listen(PORT, '127.0.0.1');
        } catch {
          // ignore; the next retry or the test's restart will try again
        }
      }, 100);
    }
  });
  server.listen(PORT, '127.0.0.1');

  setTimeout(() => {
    void loop();
  }, 0);
}

main();
