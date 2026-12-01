import { createServer } from 'node:http';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { Dirent } from 'node:fs';
import {
  readFileSync,
  writeFileSync,
  openSync,
  closeSync,
  fsyncSync,
  renameSync,
  unlinkSync,
  lstatSync,
  statSync,
  statfsSync,
  mkdirSync,
} from 'node:fs';
import { readdir as readdirAsync, lstat as lstatAsync } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { join } from 'node:path';

/* ------------------------------------------------------------------ *
 * Configuration
 * ------------------------------------------------------------------ */

const PORT_TEXT = process.env.PORT ?? '';
const PORT = Number(PORT_TEXT);
const VIDEO_DIR = process.env.VIDEO_DIR ?? '';
const STATE_DIR = process.env.STATE_DIR ?? '';
const CLOCK_FILE = process.env.CLOCK_FILE ?? '';

const STATE_FILE = join(STATE_DIR, 'retention.state');
const STATE_TMP = join(STATE_DIR, 'retention.state.tmp');

const MAX_BODY = 8 << 20;          // generous for a large camera policy
const SIZE_REFRESH_MS = 2000;      // re-stat a file at most this often
const SCAN_EVERY_MS = 500;
const MAINTAIN_EVERY_MS = 100;
const STATUS_MAX_AGE_MS = 2500;
const CLOCK_CLAMP_MS = 600000;     // 10 minutes
const STAT_CHUNK = 256;            // synchronous stats between event-loop yields
const NAME_YIELD_EVERY = 2048;     // directory entries between yields
const INTEGRITY_FULL_EVERY_MS = 2000;

const CAM_RE = /^[a-z0-9-]{1,40}$/;
const ID_RE = /^[a-z0-9-]{1,40}$/;
const SEG_RE = /^([0-9]{13})-([1-9][0-9]{0,4})\.mp4$/;

/* ------------------------------------------------------------------ *
 * In-memory model
 * ------------------------------------------------------------------ */

type CameraPolicy = { min: number; max: number };
type Policy = { reserve: number; cameras: Record<string, CameraPolicy> };
type Hold = { id: string; camera: string; from: number; to: number };
type Seg = {
  key: string;
  cam: string;
  name: string;
  start: number;
  length: number;
  end: number;
  size: number;
  sizeAt: number;
  seenGen: number;
};

let policy: Policy | null = null;
let holds: Map<string, Hold> = new Map();
let holdsByCam = new Map<string, Hold[]>();
let damaged = false;
let stateHash: string | null = null;   // SHA-256 of the state file we expect
let stateMeta: { size: number; mtimeMs: number; ino: number } | null = null;
let lastIntegrityFullAt = -Infinity;

const segments = new Map<string, Seg>();

let scanInFlight: Promise<void> | null = null;
let statsInFlight: Promise<void> | null = null;
let lastScanAt = -Infinity;
let scanReady = false;          // true once a full listing has been indexed
let scanGeneration = 0;
let maintainInFlight = false;

/* ------------------------------------------------------------------ *
 * Small helpers
 * ------------------------------------------------------------------ */

function errCode(e: unknown): string | undefined {
  if (typeof e === 'object' && e !== null) {
    const c = (e as { code?: unknown }).code;
    if (typeof c === 'string') return c;
  }
  return undefined;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function policyFor(p: Policy, cam: string): CameraPolicy {
  const exact = p.cameras[cam];
  if (exact !== undefined) return exact;
  return p.cameras['*'];
}

function rebuildHoldsIndex(): void {
  const m = new Map<string, Hold[]>();
  for (const h of holds.values()) {
    let arr = m.get(h.camera);
    if (arr === undefined) {
      arr = [];
      m.set(h.camera, arr);
    }
    arr.push(h);
  }
  holdsByCam = m;
}

function isHeld(s: Seg): boolean {
  const hs = holdsByCam.get(s.cam);
  if (hs === undefined) return false;
  for (const h of hs) {
    if (s.start < h.to && h.from < s.end) return true;
  }
  return false;
}

function compareSeg(a: Seg, b: Seg): number {
  if (a.start !== b.start) return a.start - b.start;
  if (a.cam !== b.cam) return a.cam < b.cam ? -1 : 1;
  if (a.name !== b.name) return a.name < b.name ? -1 : 1;
  return 0;
}

function parseSegName(name: string): { start: number; length: number } | null {
  const m = SEG_RE.exec(name);
  if (!m) return null;
  const length = Number(m[2]);
  if (length < 1 || length > 60000) return null;
  const start = Number(m[1]);
  if (!Number.isSafeInteger(start)) return null;
  return { start, length };
}

function sha256hex(buf: Buffer): string {
  return createHash('sha256').update(buf).digest('hex');
}

// Remember the state file's identity so the frequent integrity check can
// notice a change with a single stat instead of re-reading and re-hashing.
function recordStateMeta(): void {
  try {
    const st = statSync(STATE_FILE);
    stateMeta = { size: st.size, mtimeMs: st.mtimeMs, ino: st.ino };
  } catch {
    stateMeta = null;
  }
}

/* ------------------------------------------------------------------ *
 * Durable state file
 *
 * Format:  "RETENTION1\n" + payload + "\n" + sha256(payload) + "\nEND\n"
 * The checksum and the exact trailer make every byte significant, so a
 * changed byte, a truncation, or an empty file is detected on startup.
 * ------------------------------------------------------------------ */

function encodeState(p: Policy | null, h: Map<string, Hold>): Buffer {
  const holdsArr = Array.from(h.values()).sort((a, b) =>
    a.id < b.id ? -1 : a.id > b.id ? 1 : 0,
  );
  const payload = JSON.stringify({ v: 1, policy: p, holds: holdsArr });
  const body = Buffer.from(payload, 'utf8');
  const hash = createHash('sha256').update(body).digest('hex');
  return Buffer.concat([
    Buffer.from('RETENTION1\n', 'utf8'),
    body,
    Buffer.from('\n' + hash + '\nEND\n', 'utf8'),
  ]);
}

function validatePolicyShape(v: unknown): Policy | null {
  if (!isPlainObject(v)) return null;
  const reserve = v.reserve;
  if (typeof reserve !== 'number' || !Number.isInteger(reserve) || reserve < 0) {
    return null;
  }
  const camsRaw = v.cameras;
  if (!isPlainObject(camsRaw)) return null;
  const keys = Object.keys(camsRaw);
  if (!keys.includes('*')) return null;
  const cameras: Record<string, CameraPolicy> = Object.create(null);
  for (const k of keys) {
    if (k !== '*' && !CAM_RE.test(k)) return null;
    const e = camsRaw[k];
    if (!isPlainObject(e)) return null;
    const mn = e.min;
    const mx = e.max;
    if (typeof mn !== 'number' || !Number.isInteger(mn) || mn < 0) return null;
    if (typeof mx !== 'number' || !Number.isInteger(mx)) return null;
    if (mn > mx) return null;
    cameras[k] = { min: mn, max: mx };
  }
  return { reserve, cameras };
}

function validateHoldShape(v: unknown): Hold | null {
  if (!isPlainObject(v)) return null;
  const id = v.id;
  const camera = v.camera;
  const from = v.from;
  const to = v.to;
  if (typeof id !== 'string' || !ID_RE.test(id)) return null;
  if (typeof camera !== 'string' || !CAM_RE.test(camera)) return null;
  if (typeof from !== 'number' || !Number.isInteger(from) || from < 0) return null;
  if (typeof to !== 'number' || !Number.isInteger(to) || to < 0) return null;
  if (!(from < to)) return null;
  return { id, camera, from, to };
}

function validateStateObject(
  obj: unknown,
): { policy: Policy | null; holds: Hold[] } | null {
  if (!isPlainObject(obj)) return null;
  if (obj.v !== 1) return null;

  let p: Policy | null = null;
  if (obj.policy !== null) {
    const pp = validatePolicyShape(obj.policy);
    if (pp === null) return null;
    p = pp;
  }

  if (!Array.isArray(obj.holds)) return null;
  const out: Hold[] = [];
  const ids = new Set<string>();
  for (const raw of obj.holds) {
    const h = validateHoldShape(raw);
    if (h === null || ids.has(h.id)) return null;
    ids.add(h.id);
    out.push(h);
  }
  return { policy: p, holds: out };
}

function decodeState(buf: Buffer): { policy: Policy | null; holds: Hold[] } | null {
  const magic = Buffer.from('RETENTION1\n', 'utf8');
  const tail = Buffer.from('\nEND\n', 'utf8');
  if (buf.length < magic.length + tail.length + 65) return null;
  if (!buf.subarray(0, magic.length).equals(magic)) return null;
  if (!buf.subarray(buf.length - tail.length).equals(tail)) return null;

  const rest = buf.subarray(magic.length, buf.length - tail.length);
  if (rest.length < 65) return null;
  const hashStart = rest.length - 64;
  if (rest[hashStart - 1] !== 0x0a) return null;

  const hash = rest.subarray(hashStart).toString('latin1');
  if (!/^[0-9a-f]{64}$/.test(hash)) return null;

  const body = rest.subarray(0, hashStart - 1);
  const actual = createHash('sha256').update(body).digest('hex');
  if (actual !== hash) return null;

  let obj: unknown;
  try {
    obj = JSON.parse(body.toString('utf8'));
  } catch {
    return null;
  }
  return validateStateObject(obj);
}

function persistState(p: Policy | null, h: Map<string, Hold>): boolean {
  let buf: Buffer;
  try {
    buf = encodeState(p, h);
  } catch {
    return false;
  }

  let fd = -1;
  try {
    fd = openSync(STATE_TMP, 'w', 0o600);
    writeFileSync(fd, buf);
    fsyncSync(fd);
    closeSync(fd);
    fd = -1;
    renameSync(STATE_TMP, STATE_FILE);
  } catch {
    if (fd >= 0) {
      try {
        closeSync(fd);
      } catch {}
    }
    try {
      unlinkSync(STATE_TMP);
    } catch {}
    return false;
  }

  // The data file was fsynced before the rename; fsyncing the directory is
  // what makes the rename itself durable. If that cannot be shown, do not
  // answer 200: a power cut could otherwise lose an answered change. A
  // filesystem that simply cannot fsync directories is treated as safe.
  let durable = false;
  try {
    const dfd = openSync(STATE_DIR, 'r');
    try {
      fsyncSync(dfd);
      durable = true;
    } catch (e) {
      const c = errCode(e);
      if (c === 'EINVAL' || c === 'ENOTSUP' || c === 'EOPNOTSUPP') durable = true;
    } finally {
      try {
        closeSync(dfd);
      } catch {}
    }
  } catch (e) {
    const c = errCode(e);
    if (c === 'EINVAL' || c === 'ENOTSUP' || c === 'EOPNOTSUPP' || c === 'EISDIR') {
      durable = true;
    }
  }

  // Whatever the outcome, the state file now holds these bytes, so keep the
  // expected checksum in step with what is on disk.
  stateHash = sha256hex(buf);
  recordStateMeta();
  lastIntegrityFullAt = performance.now();
  return durable;
}

function loadState(): void {
  try {
    unlinkSync(STATE_TMP);
  } catch {}

  let buf: Buffer;
  try {
    buf = readFileSync(STATE_FILE);
  } catch (e) {
    policy = null;
    holds = new Map();
    damaged = errCode(e) !== 'ENOENT';
    stateHash = null;
    stateMeta = null;
    return;
  }

  let parsed: { policy: Policy | null; holds: Hold[] } | null;
  try {
    parsed = decodeState(buf);
  } catch {
    parsed = null;
  }
  if (parsed === null) {
    policy = null;
    holds = new Map();
    damaged = true;
    stateHash = null;
    stateMeta = null;
    return;
  }
  policy = parsed.policy;
  const loaded = new Map<string, Hold>();
  for (const h of parsed.holds) loaded.set(h.id, h);
  holds = loaded;
  damaged = false;
  stateHash = sha256hex(buf);
  recordStateMeta();
  lastIntegrityFullAt = performance.now();
}

// The state file is written only by us, so any difference from the bytes we
// last wrote means the records were changed behind our back: stop trusting
// them, stop deleting, and answer changes 503.
function checkStateIntegrity(): boolean {
  if (damaged) return false;

  let st: { size: number; mtimeMs: number; ino: number };
  try {
    st = statSync(STATE_FILE);
  } catch (e) {
    // Before the first successful write there is legitimately no file.
    if (errCode(e) === 'ENOENT' && stateHash === null) return true;
    damaged = true;
    return false;
  }

  if (stateHash === null) {
    damaged = true;
    return false;
  }

  const now = performance.now();
  const metaChanged =
    stateMeta === null ||
    stateMeta.size !== st.size ||
    stateMeta.mtimeMs !== st.mtimeMs ||
    stateMeta.ino !== st.ino;
  if (!metaChanged && now - lastIntegrityFullAt < INTEGRITY_FULL_EVERY_MS) {
    return true;
  }

  // The file's identity changed, or a periodic full check is due: verify the
  // bytes themselves so a single changed byte is still caught.
  let buf: Buffer;
  try {
    buf = readFileSync(STATE_FILE);
  } catch {
    damaged = true;
    return false;
  }
  lastIntegrityFullAt = now;
  if (sha256hex(buf) !== stateHash) {
    damaged = true;
    return false;
  }
  stateMeta = { size: st.size, mtimeMs: st.mtimeMs, ino: st.ino };
  return true;
}

/* ------------------------------------------------------------------ *
 * Clock and disk
 * ------------------------------------------------------------------ */

function readClock(): number | null {
  let text: string;
  try {
    text = readFileSync(CLOCK_FILE, 'utf8');
  } catch {
    return null;
  }
  const t = text.trim();
  if (!/^[+-]?[0-9]+$/.test(t)) return null;
  const n = Number(t);
  if (!Number.isSafeInteger(n)) return null;
  return n;
}

function effectiveNow(clock: number | null): { valid: boolean; now: number } {
  if (clock === null) return { valid: false, now: 0 };
  let newest = -Infinity;
  for (const s of segments.values()) {
    if (s.end > newest) newest = s.end;
  }
  const cap = newest === -Infinity ? Infinity : newest + CLOCK_CLAMP_MS;
  return { valid: true, now: clock < cap ? clock : cap };
}

function diskFree(): number | null {
  try {
    const st = statfsSync(VIDEO_DIR);
    return Number(st.bavail) * Number(st.bsize);
  } catch {
    return null;
  }
}

/* ------------------------------------------------------------------ *
 * Directory scan
 * ------------------------------------------------------------------ */

async function mapLimit<T>(
  items: T[],
  limit: number,
  fn: (item: T) => Promise<void>,
): Promise<void> {
  let next = 0;
  const workers: Promise<void>[] = [];
  const n = Math.min(limit, items.length);
  for (let w = 0; w < n; w++) {
    workers.push(
      (async () => {
        for (;;) {
          const i = next++;
          if (i >= items.length) return;
          try {
            await fn(items[i]);
          } catch {
            // A single entry must not abort the whole listing.
          }
        }
      })(),
    );
  }
  await Promise.all(workers);
}

// Refresh sizes for the segments a listing collected. This runs detached
// from the listing so /status and deletion never wait for 60,000 stats.
// Synchronous lstat in bounded chunks is much cheaper than one promise per
// file, and the yields keep requests and deletion responsive.
async function runStats(list: Seg[]): Promise<void> {
  for (let i = 0; i < list.length; i += STAT_CHUNK) {
    const end = Math.min(i + STAT_CHUNK, list.length);
    for (let j = i; j < end; j++) {
      const s = list[j];
      if (segments.get(s.key) !== s) continue; // gone or replaced meanwhile
      let st: { size: number; isFile(): boolean; isSymbolicLink(): boolean };
      try {
        st = lstatSync(join(VIDEO_DIR, s.cam, s.name));
      } catch (e) {
        // Only a file that is really gone leaves the index; a transient
        // error keeps it so a later attempt can still delete it.
        if (errCode(e) === 'ENOENT') segments.delete(s.key);
        continue;
      }
      if (!st.isFile() || st.isSymbolicLink()) {
        segments.delete(s.key);
        continue;
      }
      s.size = st.size;
      s.sizeAt = performance.now();
    }
    if (end < list.length) await yieldNow();
  }
}

async function scanNames(): Promise<void> {
  let top: Dirent[];
  try {
    top = await readdirAsync(VIDEO_DIR, { withFileTypes: true });
  } catch {
    // Cannot read the video directory: keep the previous index rather than
    // forgetting about files that may still exist.
    return;
  }

  const cams: string[] = [];
  for (const d of top) {
    const cam = d.name;
    if (!CAM_RE.test(cam)) continue;
    if (d.isSymbolicLink()) continue;
    let isDir = d.isDirectory();
    if (!isDir) {
      if (d.isFile()) continue;
      try {
        const st = await lstatAsync(join(VIDEO_DIR, cam));
        if (!st.isDirectory() || st.isSymbolicLink()) continue;
      } catch {
        continue;
      }
      isDir = true;
    }
    if (isDir) cams.push(cam);
  }

  const gen = ++scanGeneration;
  const camFailed = new Set<string>();
  const toStat: Seg[] = [];
  const started = performance.now();

  await mapLimit(cams, 8, async (cam) => {
    const dir = join(VIDEO_DIR, cam);
    let entries: Dirent[];
    try {
      entries = await readdirAsync(dir, { withFileTypes: true });
    } catch {
      camFailed.add(cam);
      return;
    }

    let seen = 0;
    for (const e of entries) {
      if (((++seen) & (NAME_YIELD_EVERY - 1)) === 0) await yieldNow();

      const nm = e.name;
      const parsed = parseSegName(nm);
      if (parsed === null) continue;
      if (e.isSymbolicLink() || e.isDirectory()) continue;

      let ok = e.isFile();
      if (!ok) {
        // d_type was unavailable; lstat without following links.
        try {
          const st = await lstatAsync(join(dir, nm));
          ok = st.isFile() && !st.isSymbolicLink();
        } catch {
          continue;
        }
      }
      if (!ok) continue;

      const key = cam + '/' + nm;
      let s = segments.get(key);
      if (s === undefined) {
        s = {
          key,
          cam,
          name: nm,
          start: parsed.start,
          length: parsed.length,
          end: parsed.start + parsed.length,
          size: 0,
          sizeAt: -1,
          seenGen: gen,
        };
        segments.set(key, s);
      } else {
        s.seenGen = gen;
      }

      if (s.sizeAt < 0 || started - s.sizeAt > SIZE_REFRESH_MS) {
        toStat.push(s);
      }
    }
  });

  // All names are now known, so the global "oldest first" order is
  // meaningful and deletion can start; sizes catch up in the background.
  scanReady = true;

  // Entries not seen in this generation are gone. Cameras whose listing
  // failed are left alone; a camera that vanished from the top level is not
  // in camFailed, so its entries are removed.
  for (const [key, s] of segments) {
    if (camFailed.has(s.cam)) continue;
    if (s.seenGen !== gen) segments.delete(key);
  }

  if (statsInFlight === null && toStat.length > 0) {
    // New files first so a just-created segment gets its size promptly.
    const fresh: Seg[] = [];
    const stale: Seg[] = [];
    for (const s of toStat) {
      if (s.sizeAt < 0) fresh.push(s);
      else stale.push(s);
    }
    const list = fresh.concat(stale);
    statsInFlight = runStats(list)
      .catch(() => {})
      .finally(() => {
        statsInFlight = null;
      });
  }
}

function scanOnce(): Promise<void> {
  if (scanInFlight !== null) return scanInFlight;
  const p = scanNames()
    .catch(() => {})
    .finally(() => {
      lastScanAt = performance.now();
      scanInFlight = null;
    });
  scanInFlight = p;
  return p;
}

/* ------------------------------------------------------------------ *
 * Deletion
 * ------------------------------------------------------------------ */

function tryDelete(s: Seg): 'deleted' | 'gone' | 'failed' {
  // Re-check that the camera is still a real directory and not a link, so a
  // swapped-in symlink can never make us unlink something outside VIDEO_DIR.
  try {
    const cst = lstatSync(join(VIDEO_DIR, s.cam));
    if (!cst.isDirectory() || cst.isSymbolicLink()) return 'gone';
  } catch (e) {
    return errCode(e) === 'ENOENT' ? 'gone' : 'failed';
  }

  const p = join(VIDEO_DIR, s.cam, s.name);
  try {
    const st = lstatSync(p);
    if (!st.isFile() || st.isSymbolicLink()) return 'gone';
  } catch (e) {
    return errCode(e) === 'ENOENT' ? 'gone' : 'failed';
  }
  try {
    unlinkSync(p);
    return 'deleted';
  } catch (e) {
    return errCode(e) === 'ENOENT' ? 'gone' : 'failed';
  }
}

function yieldNow(): Promise<void> {
  return new Promise<void>((resolve) => {
    setImmediate(resolve);
  });
}

async function deleteForSpace(
  p: Policy,
  eff: { valid: boolean; now: number },
): Promise<void> {
  const attempted = new Set<string>();
  let lastYield = performance.now();

  for (;;) {
    if (policy !== p || damaged) return;

    const free0 = diskFree();
    if (free0 === null) return;
    if (!(free0 < p.reserve)) return;

    const eligible: Seg[] = [];
    const rest: Seg[] = [];
    for (const s of segments.values()) {
      if (attempted.has(s.key)) continue;
      if (isHeld(s)) continue;
      const pol = policyFor(p, s.cam);
      if (eff.valid && eff.now - s.end > pol.min * 1000) eligible.push(s);
      else rest.push(s);
    }
    if (eligible.length === 0 && rest.length === 0) return;

    eligible.sort(compareSeg);
    rest.sort(compareSeg);
    const ordered = eligible.concat(rest);

    let progress = false;
    for (const s of ordered) {
      attempted.add(s.key);
      if (policy !== p || damaged) return;
      if (!segments.has(s.key)) {
        progress = true;
        continue;
      }
      if (isHeld(s)) continue;

      const r = tryDelete(s);
      if (r !== 'failed') {
        segments.delete(s.key);
        progress = true;
      }

      const f = diskFree();
      if (f === null) return;
      if (!(f < p.reserve)) return;

      if (performance.now() - lastYield > 20) {
        await yieldNow();
        lastYield = performance.now();
        if (policy !== p || damaged) return;
      }
    }

    if (!progress) return;
  }
}

async function deleteAged(
  p: Policy,
  eff: { valid: boolean; now: number },
): Promise<void> {
  if (!eff.valid) return;

  let lastYield = performance.now();
  const snapshot = Array.from(segments.values());

  for (const s of snapshot) {
    if (policy !== p || damaged) return;
    if (!segments.has(s.key)) continue;
    if (isHeld(s)) continue;

    const pol = policyFor(p, s.cam);
    if (eff.now - s.end > pol.max * 1000) {
      const r = tryDelete(s);
      if (r !== 'failed') segments.delete(s.key);
    }

    if (performance.now() - lastYield > 15) {
      await yieldNow();
      lastYield = performance.now();
      if (policy !== p || damaged) return;
    }
  }
}

async function maintain(): Promise<void> {
  if (maintainInFlight) return;
  maintainInFlight = true;
  try {
    if (!checkStateIntegrity()) return;
    if (!scanReady) return;
    const p = policy;
    if (p === null) return;

    // Space first: being short must start being corrected promptly.
    const effSpace = effectiveNow(readClock());
    await deleteForSpace(p, effSpace);
    if (policy !== p || damaged) return;

    // Re-read the clock for age so a long space sweep cannot age it.
    const effAge = effectiveNow(readClock());
    await deleteAged(p, effAge);
  } catch {
    // Never let maintenance crash the process.
  } finally {
    maintainInFlight = false;
  }
}

/* ------------------------------------------------------------------ *
 * HTTP
 * ------------------------------------------------------------------ */

function send(
  res: ServerResponse,
  code: number,
  body: unknown,
  headers?: Record<string, string>,
): void {
  let json: string;
  try {
    json = JSON.stringify(body);
  } catch {
    json = '{}';
  }
  const buf = Buffer.from(json, 'utf8');
  const h: Record<string, string | number> = {
    'Content-Type': 'application/json',
    'Content-Length': buf.length,
  };
  if (headers !== undefined) {
    for (const k of Object.keys(headers)) h[k] = headers[k];
  }
  try {
    res.writeHead(code, h);
    res.end(buf);
  } catch {}
}

function methodNotAllowed(
  req: IncomingMessage,
  res: ServerResponse,
  allow: string,
): void {
  req.resume();
  send(res, 405, {}, { Allow: allow });
}

function readBody(req: IncomingMessage): Promise<Buffer | null> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    let len = 0;
    let tooBig = false;
    let done = false;
    const finish = (v: Buffer | null): void => {
      if (done) return;
      done = true;
      resolve(v);
    };
    req.on('data', (c: Buffer) => {
      len += c.length;
      if (len > MAX_BODY) {
        tooBig = true;
        chunks.length = 0;
      } else if (!tooBig) {
        chunks.push(c);
      }
    });
    req.on('end', () => finish(tooBig ? null : Buffer.concat(chunks)));
    req.on('error', () => finish(null));
    req.on('aborted', () => finish(null));
    req.on('close', () => {
      if (!req.complete) finish(null);
    });
  });
}

function parseJsonBody(buf: Buffer | null): unknown {
  if (buf === null || buf.length === 0) return undefined;
  try {
    return JSON.parse(buf.toString('utf8'));
  } catch {
    return undefined;
  }
}

async function handlePolicy(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const body = parseJsonBody(await readBody(req));
  const p = validatePolicyShape(body);
  if (p === null) {
    send(res, 400, {});
    return;
  }
  if (damaged) {
    send(res, 503, {});
    return;
  }
  if (!checkStateIntegrity()) {
    send(res, 503, {});
    return;
  }
  if (!persistState(p, holds)) {
    send(res, 507, {});
    return;
  }
  policy = p;
  send(res, 200, {});
}

async function handlePutHold(
  req: IncomingMessage,
  res: ServerResponse,
): Promise<void> {
  const body = parseJsonBody(await readBody(req));
  const h = validateHoldShape(body);
  if (h === null) {
    send(res, 400, {});
    return;
  }
  if (damaged) {
    send(res, 503, {});
    return;
  }
  if (!checkStateIntegrity()) {
    send(res, 503, {});
    return;
  }

  const cur = holds.get(h.id);
  if (cur !== undefined) {
    if (cur.camera === h.camera && cur.from === h.from && cur.to === h.to) {
      send(res, 200, {});
    } else {
      send(res, 409, {});
    }
    return;
  }

  const next = new Map(holds);
  next.set(h.id, h);
  if (!persistState(policy, next)) {
    send(res, 507, {});
    return;
  }
  holds = next;
  rebuildHoldsIndex();
  send(res, 200, {});
}

function handleDeleteHold(res: ServerResponse, rawId: string): void {
  let id: string;
  try {
    id = decodeURIComponent(rawId);
  } catch {
    id = rawId;
  }
  if (!ID_RE.test(id)) {
    send(res, 404, {});
    return;
  }
  if (damaged) {
    send(res, 503, {});
    return;
  }
  if (!checkStateIntegrity()) {
    send(res, 503, {});
    return;
  }
  if (!holds.has(id)) {
    send(res, 404, {});
    return;
  }

  const next = new Map(holds);
  next.delete(id);
  if (!persistState(policy, next)) {
    send(res, 507, {});
    return;
  }
  holds = next;
  rebuildHoldsIndex();
  send(res, 200, {});
}

function holdsSorted(): Hold[] {
  return Array.from(holds.values())
    .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
    .map((h) => ({ id: h.id, camera: h.camera, from: h.from, to: h.to }));
}

async function handleStatus(res: ServerResponse): Promise<void> {
  checkStateIntegrity();

  // Either finish the scan already in progress or start one if the index has
  // gone stale, so segment/byte figures are never more than a few seconds old.
  if (scanInFlight !== null || performance.now() - lastScanAt > STATUS_MAX_AGE_MS) {
    try {
      await scanOnce();
    } catch {}
  }

  const free = diskFree();
  let bytes = 0;
  let heldCount = 0;
  for (const s of segments.values()) {
    bytes += s.size;
    if (isHeld(s)) heldCount++;
  }

  let state = 'stopped';
  if (!damaged && policy !== null) {
    const f = free === null ? 0 : free;
    state = f < policy.reserve ? 'short' : 'ok';
  }

  send(res, 200, {
    state,
    free: free === null ? 0 : free,
    segments: segments.size,
    bytes,
    held: heldCount,
  });
}

async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
  let pathname: string;
  try {
    const u = new URL(req.url ?? '/', 'http://127.0.0.1');
    pathname = u.pathname;
  } catch {
    send(res, 400, {});
    return;
  }
  const method = (req.method ?? '').toUpperCase();

  if (pathname === '/policy') {
    if (method !== 'PUT') {
      methodNotAllowed(req, res, 'PUT');
      return;
    }
    await handlePolicy(req, res);
    return;
  }

  if (pathname === '/hold') {
    if (method !== 'PUT') {
      methodNotAllowed(req, res, 'PUT');
      return;
    }
    await handlePutHold(req, res);
    return;
  }

  if (pathname === '/holds') {
    if (method !== 'GET') {
      methodNotAllowed(req, res, 'GET');
      return;
    }
    req.resume();
    send(res, 200, { holds: holdsSorted() });
    return;
  }

  if (pathname === '/status') {
    if (method !== 'GET') {
      methodNotAllowed(req, res, 'GET');
      return;
    }
    req.resume();
    await handleStatus(res);
    return;
  }

  if (pathname.startsWith('/hold/')) {
    const rest = pathname.slice('/hold/'.length);
    if (rest.length > 0 && !rest.includes('/')) {
      if (method !== 'DELETE') {
        methodNotAllowed(req, res, 'DELETE');
        return;
      }
      req.resume();
      handleDeleteHold(res, rest);
      return;
    }
    req.resume();
    send(res, 404, {});
    return;
  }

  req.resume();
  send(res, 404, {});
}

/* ------------------------------------------------------------------ *
 * Startup
 * ------------------------------------------------------------------ */

function validConfig(): boolean {
  if (PORT_TEXT.trim().length === 0) return false;
  if (!Number.isInteger(PORT) || PORT < 0 || PORT > 65535) return false;
  if (VIDEO_DIR.length === 0) return false;
  if (STATE_DIR.length === 0) return false;
  if (CLOCK_FILE.length === 0) return false;
  return true;
}

if (!validConfig()) {
  console.error('retention: PORT, VIDEO_DIR, STATE_DIR and CLOCK_FILE are required');
  process.exit(1);
}

loadState();
rebuildHoldsIndex();

const server = createServer((req, res) => {
  handle(req, res).catch(() => {
    try {
      if (!res.headersSent) send(res, 500, {});
      else res.end();
    } catch {}
  });
});

server.on('error', () => {
  process.exit(1);
});

server.listen(PORT, '127.0.0.1');

// Initial population, then steady scans and deletion sweeps.
scanOnce().catch(() => {});
setInterval(() => {
  scanOnce().catch(() => {});
}, SCAN_EVERY_MS);

function maintainLoop(): void {
  maintain()
    .catch(() => {})
    .finally(() => {
      setTimeout(maintainLoop, MAINTAIN_EVERY_MS);
    });
}

maintainLoop();
