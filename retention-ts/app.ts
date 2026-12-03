// Retention service: deletes old video so the video disk never fills,
// and never deletes video that is under a hold.
// Run with: node app.ts   (Node 24, types are stripped at load time)

import * as http from 'node:http';
import * as fs from 'node:fs';
import * as fsp from 'node:fs/promises';
import * as path from 'node:path';
import * as crypto from 'node:crypto';
import * as v8 from 'node:v8';
import * as vm from 'node:vm';
import { performance } from 'node:perf_hooks';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { Stats } from 'node:fs';

// A full garbage collection after each scan keeps the heap close to what is
// really live (the index), instead of letting V8 grow it lazily.
let forceGc: (() => void) | null = null;
try {
  v8.setFlagsFromString('--expose-gc');
  const g: unknown = vm.runInNewContext('gc');
  if (typeof g === 'function') forceGc = g as () => void;
} catch {
  forceGc = null;
}

// ---------------------------------------------------------------------------
// Configuration

const PORT = Number(process.env.PORT ?? '8080');
const VIDEO_DIR = process.env.VIDEO_DIR ?? './video';
const STATE_DIR = process.env.STATE_DIR ?? './state';
const CLOCK_FILE = process.env.CLOCK_FILE ?? './clock';

const STATE_FILE = path.join(STATE_DIR, 'retention.state');
const TMP_FILE = path.join(STATE_DIR, 'retention.state.tmp');
const STATE_HEADER = 'nuhk-retention-state 1\n';

const CAM_RE = /^[a-z0-9-]{1,40}$/;
const ID_RE = /^[a-z0-9-]{1,40}$/;
const SEG_RE = /^(\d{13})-([1-9]\d{0,4})\.mp4$/;
const MAX_LEN = 60000;
const CLOCK_CAP_MS = 10 * 60 * 1000;
const MAX_BODY = 1 << 20;

// ---------------------------------------------------------------------------
// Types

type CamPolicy = { min: number; max: number };
type Policy = { reserve: number; cameras: Map<string, CamPolicy> };
type Hold = { id: string; camera: string; from: number; to: number };
type Seg = { cam: string; name: string; start: number; end: number; size: number; gone: boolean };
type Stored = { policy: Policy | null; holds: Hold[] };

// ---------------------------------------------------------------------------
// Small helpers

function log(...args: unknown[]): void {
  try {
    console.error('[retention]', ...args);
  } catch {
    // ignore
  }
}

function errCode(e: unknown): string {
  if (typeof e === 'object' && e !== null && 'code' in e) {
    const c = (e as { code: unknown }).code;
    if (typeof c === 'string') return c;
  }
  return '';
}

function isObj(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function isNonNegInt(v: unknown): v is number {
  return typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

// ---------------------------------------------------------------------------
// Validation

function parsePolicy(v: unknown): Policy | null {
  if (!isObj(v)) return null;
  if (!isNonNegInt(v.reserve)) return null;
  const c = v.cameras;
  if (!isObj(c)) return null;
  const cams = new Map<string, CamPolicy>();
  for (const k of Object.keys(c)) {
    if (k !== '*' && !CAM_RE.test(k)) return null;
    const p = c[k];
    if (!isObj(p)) return null;
    const min = p.min;
    const max = p.max;
    if (!isNonNegInt(min) || !isNonNegInt(max) || min > max) return null;
    cams.set(k, { min, max });
  }
  if (!cams.has('*')) return null;
  return { reserve: v.reserve as number, cameras: cams };
}

function parseHold(v: unknown): Hold | null {
  if (!isObj(v)) return null;
  const { id, camera, from, to } = v;
  if (typeof id !== 'string' || !ID_RE.test(id)) return null;
  if (typeof camera !== 'string' || !CAM_RE.test(camera)) return null;
  if (!isNonNegInt(from) || !isNonNegInt(to)) return null;
  if (!(from < to)) return null;
  return { id, camera, from, to };
}

function policyToJson(p: Policy): { reserve: number; cameras: Record<string, CamPolicy> } {
  const cameras: Record<string, CamPolicy> = {};
  for (const [k, cp] of p.cameras) cameras[k] = { min: cp.min, max: cp.max };
  return { reserve: p.reserve, cameras };
}

function holdToJson(h: Hold): Hold {
  return { id: h.id, camera: h.camera, from: h.from, to: h.to };
}

function sortedHolds(m: Map<string, Hold>): Hold[] {
  return [...m.values()].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
}

// ---------------------------------------------------------------------------
// Records (state disk)
//
// File layout:  header line, JSON line, sha256-hex line (of the first two
// lines). Any changed byte, missing end or empty file fails the check.
// Written to a temp file, fsynced, renamed over, directory fsynced.

let damaged = false;
let policy: Policy | null = null;
let holds = new Map<string, Hold>();
let holdsByCam = new Map<string, Hold[]>();
let lastWritten: Buffer | null = null;

function rebuildHoldsByCam(): void {
  const m = new Map<string, Hold[]>();
  for (const h of holds.values()) {
    const list = m.get(h.camera);
    if (list) list.push(h);
    else m.set(h.camera, [h]);
  }
  holdsByCam = m;
}

function sha256Hex(b: Buffer): string {
  return crypto.createHash('sha256').update(b).digest('hex');
}

function encodeState(p: Policy | null, hs: Hold[]): Buffer {
  const body = JSON.stringify({
    policy: p ? policyToJson(p) : null,
    holds: hs.map(holdToJson),
  });
  const head = Buffer.from(STATE_HEADER + body + '\n', 'utf8');
  const hash = sha256Hex(head);
  return Buffer.concat([head, Buffer.from(hash + '\n', 'latin1')]);
}

function decodeState(buf: Buffer): Stored | null {
  if (buf.length < 66) return null;
  if (buf[buf.length - 1] !== 10) return null;
  const prev = buf.lastIndexOf(10, buf.length - 2);
  if (prev < 0) return null;
  const hashHex = buf.subarray(prev + 1, buf.length - 1).toString('latin1');
  if (!/^[0-9a-f]{64}$/.test(hashHex)) return null;
  const head = buf.subarray(0, prev + 1);
  if (sha256Hex(head) !== hashHex) return null;
  const text = head.toString('utf8');
  if (!text.startsWith(STATE_HEADER)) return null;
  const body = text.slice(STATE_HEADER.length, text.length - 1);
  let obj: unknown;
  try {
    obj = JSON.parse(body);
  } catch {
    return null;
  }
  if (!isObj(obj)) return null;
  let pol: Policy | null = null;
  if (obj.policy !== null) {
    pol = parsePolicy(obj.policy);
    if (!pol) return null;
  }
  if (!Array.isArray(obj.holds)) return null;
  const hs: Hold[] = [];
  const seen = new Set<string>();
  for (const x of obj.holds) {
    const h = parseHold(x);
    if (!h || seen.has(h.id)) return null;
    seen.add(h.id);
    hs.push(h);
  }
  return { policy: pol, holds: hs };
}

function loadState(): void {
  try {
    fs.mkdirSync(STATE_DIR, { recursive: true });
  } catch {
    // ignore; reading below decides
  }
  let buf: Buffer;
  try {
    buf = fs.readFileSync(STATE_FILE);
  } catch (e) {
    if (errCode(e) === 'ENOENT') {
      log('no records yet; stopped until a policy is set');
      return;
    }
    log('records cannot be read:', errCode(e) || String(e));
    damaged = true;
    return;
  }
  const st = decodeState(buf);
  if (!st) {
    log('records are damaged; deleting nothing, changes answered 503');
    damaged = true;
    return;
  }
  policy = st.policy;
  holds = new Map();
  for (const h of st.holds) holds.set(h.id, h);
  rebuildHoldsByCam();
  lastWritten = buf;
}

// Store the given state durably. Returns false if it could not be stored
// (in which case the previous records are untouched).
function persist(p: Policy | null, hm: Map<string, Hold>): boolean {
  const data = encodeState(p, sortedHolds(hm));
  let fd = -1;
  try {
    fd = fs.openSync(TMP_FILE, 'w', 0o600);
    let off = 0;
    while (off < data.length) off += fs.writeSync(fd, data, off, data.length - off);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = -1;
    fs.renameSync(TMP_FILE, STATE_FILE);
  } catch (e) {
    if (fd >= 0) {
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
    log('cannot store records:', errCode(e) || String(e));
    return false;
  }
  // The rename is done: the new version is the records now.
  lastWritten = data;
  // Force the file under its final name, then the directory entry.
  try {
    const f = fs.openSync(STATE_FILE, 'r+');
    try {
      fs.fsyncSync(f);
    } finally {
      fs.closeSync(f);
    }
  } catch (e) {
    log('cannot fsync records:', errCode(e) || String(e));
  }
  try {
    const d = fs.openSync(STATE_DIR, 'r');
    try {
      fs.fsyncSync(d);
    } finally {
      fs.closeSync(d);
    }
  } catch {
    // some filesystems cannot fsync a directory
  }
  return true;
}

// Notice records damaged or removed while running.
function checkRecords(): void {
  if (damaged) return;
  let buf: Buffer | null;
  try {
    buf = fs.readFileSync(STATE_FILE);
  } catch (e) {
    if (errCode(e) === 'ENOENT') buf = null;
    else return; // transient read problem; check again later
  }
  if (lastWritten === null) {
    if (buf !== null) {
      log('records appeared that this service did not write; stopping');
      damaged = true;
    }
    return;
  }
  if (buf === null || !buf.equals(lastWritten)) {
    log('records changed underneath the service; stopping');
    damaged = true;
  }
}

// ---------------------------------------------------------------------------
// Clock and disk

function readClock(): number | null {
  try {
    const t = fs.readFileSync(CLOCK_FILE, 'utf8').trim();
    if (!/^\d+$/.test(t)) return null;
    const n = Number(t);
    return Number.isSafeInteger(n) ? n : null;
  } catch {
    return null;
  }
}

function readFree(): number | null {
  try {
    const s = fs.statfsSync(VIDEO_DIR);
    return Number(s.bavail) * Number(s.bsize);
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Segment index

let index: Seg[] = [];
let rescanWanted = false;
let ageAgain = false;

function segCmp(a: Seg, b: Seg): number {
  if (a.start !== b.start) return a.start - b.start;
  if (a.cam !== b.cam) return a.cam < b.cam ? -1 : 1;
  if (a.name !== b.name) return a.name < b.name ? -1 : 1;
  return 0;
}

// Find an entry of a sorted index by (start, cam, name), without extra maps.
function findSeg(arr: Seg[], start: number, cam: string, name: string): Seg | null {
  let lo = 0;
  let hi = arr.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (arr[mid].start < start) lo = mid + 1;
    else hi = mid;
  }
  for (let i = lo; i < arr.length && arr[i].start === start; i++) {
    const s = arr[i];
    if (s.cam === cam && s.name === name) return s;
  }
  return null;
}

// Rebuilds the index. Entries already known are reused (not reallocated), so
// a scan of many segments leaves little garbage behind. Every entry is lstat'd
// again so sizes stay current and anything no longer a regular file drops out.
// An entry deleted during the scan is marked gone and filtered out at the end;
// a file listed but unlinked meanwhile gets a fresh entry whose lstat fails.
async function scanOnce(): Promise<void> {
  const old = index;
  let camDirs: fs.Dirent[];
  try {
    camDirs = await fsp.readdir(VIDEO_DIR, { withFileTypes: true });
  } catch (e) {
    log('cannot read video dir:', errCode(e) || String(e));
    camDirs = [];
  }
  const cands: Seg[] = [];
  for (const d of camDirs) {
    const cam = d.name;
    if (!CAM_RE.test(cam)) continue;
    if (!d.isDirectory()) continue; // symlinks report as links, not dirs
    let names: string[];
    try {
      names = await fsp.readdir(path.join(VIDEO_DIR, cam));
    } catch {
      continue;
    }
    for (const name of names) {
      const m = SEG_RE.exec(name);
      if (!m) continue;
      const len = Number(m[2]);
      if (len < 1 || len > MAX_LEN) continue;
      const start = Number(m[1]);
      const prev = findSeg(old, start, cam, name);
      if (prev !== null && !prev.gone) cands.push(prev);
      else cands.push({ cam, name, start, end: start + len, size: 0, gone: false });
    }
  }
  camDirs = [];
  const out: Seg[] = [];
  const CHUNK = 128;
  for (let i = 0; i < cands.length; i += CHUNK) {
    const n = Math.min(CHUNK, cands.length - i);
    const sts = await Promise.all(
      cands.slice(i, i + n).map((c) =>
        fsp.lstat(path.join(VIDEO_DIR, c.cam, c.name)).then(
          (s: Stats) => s,
          () => null,
        ),
      ),
    );
    for (let j = 0; j < n; j++) {
      const st = sts[j];
      if (!st || !st.isFile() || st.nlink > 1) continue;
      const c = cands[i + j];
      c.size = st.size;
      out.push(c);
    }
  }
  cands.length = 0;
  const kept = out.filter((s) => !s.gone);
  out.length = 0;
  kept.sort(segCmp);
  index = kept;
  ageAgain = true;
}

async function scanLoop(): Promise<void> {
  for (;;) {
    rescanWanted = false;
    try {
      await scanOnce();
    } catch (e) {
      log('scan failed:', String(e));
    }
    if (forceGc) {
      try {
        forceGc();
      } catch {
        // ignore
      }
    }
    await delay(100);
    for (let w = 100; w < 500 && !rescanWanted; w += 100) await delay(100);
  }
}

function requestRescan(): void {
  rescanWanted = true;
}

// ---------------------------------------------------------------------------
// Deleting

function canDelete(): boolean {
  return !damaged && policy !== null;
}

function policyFor(cam: string): CamPolicy {
  const p = policy!;
  return p.cameras.get(cam) ?? p.cameras.get('*')!;
}

function isHeld(s: Seg): boolean {
  const hs = holdsByCam.get(s.cam);
  if (!hs) return false;
  for (const h of hs) {
    if (s.start < h.to && s.end > h.from) return true;
  }
  return false;
}

function newestEnd(): number {
  let n = -Infinity;
  for (const s of index) {
    if (!s.gone && s.end > n) n = s.end;
  }
  return n;
}

// Returns the bytes freed, or -1 if nothing was deleted.
// Synchronous on purpose: no hold change can slip in between check and unlink.
function tryDelete(s: Seg): number {
  if (!canDelete()) return -1;
  if (isHeld(s)) return -1;
  const dir = path.join(VIDEO_DIR, s.cam);
  const p = path.join(dir, s.name);
  try {
    const ds = fs.lstatSync(dir);
    if (!ds.isDirectory()) {
      s.gone = true;
      return -1;
    }
    const st = fs.lstatSync(p);
    if (!st.isFile() || st.nlink > 1) {
      s.gone = true; // not a segment (any more)
      return -1;
    }
    fs.unlinkSync(p);
    s.gone = true;
    return st.size;
  } catch (e) {
    const c = errCode(e);
    if (c === 'ENOENT' || c === 'ENOTDIR') s.gone = true;
    else log('cannot delete', p, c || String(e));
    return -1;
  }
}

// Rule 2. Returns true if it ran out of its time slice and wants to continue.
function spacePass(deadline: number): boolean {
  if (!canDelete()) return false;
  const reserve = policy!.reserve;
  const free = readFree();
  if (free === null || free >= reserve) return false;
  const clock = readClock();
  const nowEff = clock === null ? null : Math.min(clock, newestEnd() + CLOCK_CAP_MS);
  const segs = index;
  let freed = 0;
  for (let phase = 0; phase < 2; phase++) {
    for (const s of segs) {
      if (s.gone) continue;
      const pastMin = nowEff !== null && nowEff - s.end > policyFor(s.cam).min * 1000;
      if (phase === 0 ? !pastMin : pastMin) continue;
      const n = tryDelete(s);
      if (n < 0) continue;
      freed += n;
      const now = readFree() ?? 0;
      if (Math.max(now, free + freed) >= reserve) return false;
      if (performance.now() > deadline) return true;
    }
  }
  // Ran out of known segments while still short: look again soon.
  requestRescan();
  return false;
}

// Rule 3. Returns true if it ran out of its time slice and wants to continue.
function agePass(deadline: number): boolean {
  if (!canDelete()) return false;
  const clock = readClock();
  if (clock === null) return false;
  const nowEff = Math.min(clock, newestEnd() + CLOCK_CAP_MS);
  for (const s of index) {
    if (s.gone) continue;
    if (nowEff - s.end > policyFor(s.cam).max * 1000) {
      if (tryDelete(s) >= 0 && performance.now() > deadline) return true;
    }
  }
  return false;
}

let lastAge = 0;

function tick(): void {
  let busy = false;
  try {
    const t0 = performance.now();
    const deadline = t0 + 100;
    busy = spacePass(deadline);
    if (!busy && (ageAgain || t0 - lastAge >= 500)) {
      lastAge = t0;
      ageAgain = agePass(deadline);
      busy = ageAgain;
    }
  } catch (e) {
    log('tick failed:', String(e));
  }
  if (busy) setImmediate(tick);
  else setTimeout(tick, 100);
}

// ---------------------------------------------------------------------------
// HTTP

function send(res: ServerResponse, code: number, obj: unknown, extra?: Record<string, string>): void {
  const b = JSON.stringify(obj);
  const headers: Record<string, string | number> = {
    'Content-Type': 'application/json',
    'Content-Length': Buffer.byteLength(b),
  };
  if (extra) for (const k of Object.keys(extra)) headers[k] = extra[k];
  res.writeHead(code, headers);
  res.end(b);
}

function readBody(req: IncomingMessage): Promise<string | null> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    let n = 0;
    let over = false;
    req.on('data', (c: Buffer) => {
      n += c.length;
      if (n > MAX_BODY) over = true;
      else chunks.push(c);
    });
    req.on('end', () => resolve(over ? null : Buffer.concat(chunks).toString('utf8')));
    req.on('error', () => resolve(null));
    req.on('close', () => resolve(null));
  });
}

async function readJson(req: IncomingMessage): Promise<{ ok: boolean; value: unknown }> {
  const body = await readBody(req);
  if (body === null) return { ok: false, value: null };
  try {
    return { ok: true, value: JSON.parse(body) };
  } catch {
    return { ok: false, value: null };
  }
}

async function putPolicy(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const j = await readJson(req);
  const pol = j.ok ? parsePolicy(j.value) : null;
  if (!pol) return send(res, 400, { error: 'malformed policy' });
  if (damaged) return send(res, 503, { error: 'records damaged' });
  if (!persist(pol, holds)) return send(res, 507, { error: 'cannot store' });
  policy = pol;
  send(res, 200, {});
}

async function putHold(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const j = await readJson(req);
  const h = j.ok ? parseHold(j.value) : null;
  if (!h) return send(res, 400, { error: 'malformed hold' });
  if (damaged) return send(res, 503, { error: 'records damaged' });
  const ex = holds.get(h.id);
  if (ex) {
    if (ex.camera === h.camera && ex.from === h.from && ex.to === h.to) return send(res, 200, {});
    return send(res, 409, { error: 'hold id exists with different values' });
  }
  const next = new Map(holds);
  next.set(h.id, h);
  if (!persist(policy, next)) return send(res, 507, { error: 'cannot store' });
  holds = next;
  rebuildHoldsByCam();
  send(res, 200, {});
}

function deleteHold(id: string, res: ServerResponse): void {
  if (damaged) return send(res, 503, { error: 'records damaged' });
  if (!ID_RE.test(id) || !holds.has(id)) return send(res, 404, { error: 'no such hold' });
  const next = new Map(holds);
  next.delete(id);
  if (!persist(policy, next)) return send(res, 507, { error: 'cannot store' });
  holds = next;
  rebuildHoldsByCam();
  send(res, 200, {});
}

function getHolds(res: ServerResponse): void {
  send(res, 200, { holds: sortedHolds(holds).map(holdToJson) });
}

function getStatus(res: ServerResponse): void {
  const free = readFree() ?? 0;
  let segments = 0;
  let bytes = 0;
  let held = 0;
  for (const s of index) {
    if (s.gone) continue;
    segments++;
    bytes += s.size;
    if (isHeld(s)) held++;
  }
  let state: string;
  if (damaged || policy === null) state = 'stopped';
  else if (free < policy.reserve) state = 'short';
  else state = 'ok';
  send(res, 200, { state, free, segments, bytes, held });
}

async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const url = req.url ?? '/';
  const q = url.indexOf('?');
  const p = q >= 0 ? url.slice(0, q) : url;
  const m = req.method ?? '';
  if (p === '/policy') {
    if (m !== 'PUT') return send(res, 405, { error: 'method not allowed' }, { Allow: 'PUT' });
    return putPolicy(req, res);
  }
  if (p === '/hold') {
    if (m !== 'PUT') return send(res, 405, { error: 'method not allowed' }, { Allow: 'PUT' });
    return putHold(req, res);
  }
  if (p.startsWith('/hold/')) {
    const id = p.slice('/hold/'.length);
    if (id === '' || id.includes('/')) return send(res, 404, { error: 'not found' });
    if (m !== 'DELETE') return send(res, 405, { error: 'method not allowed' }, { Allow: 'DELETE' });
    return deleteHold(id, res);
  }
  if (p === '/holds') {
    if (m !== 'GET') return send(res, 405, { error: 'method not allowed' }, { Allow: 'GET' });
    return getHolds(res);
  }
  if (p === '/status') {
    if (m !== 'GET') return send(res, 405, { error: 'method not allowed' }, { Allow: 'GET' });
    return getStatus(res);
  }
  send(res, 404, { error: 'not found' });
}

// ---------------------------------------------------------------------------
// Start

process.on('uncaughtException', (e) => log('uncaught:', String(e)));
process.on('unhandledRejection', (e) => log('unhandled:', String(e)));

loadState();

const server = http.createServer((req, res) => {
  handle(req, res).catch((e) => {
    log('request failed:', String(e));
    try {
      if (!res.headersSent) send(res, 500, { error: 'internal' });
      else res.end();
    } catch {
      // ignore
    }
  });
});

server.on('error', (e) => {
  log('listen error:', String(e));
  setTimeout(() => {
    try {
      server.close();
    } catch {
      // ignore
    }
    server.listen(PORT, '127.0.0.1');
  }, 500);
});

server.listen(PORT, '127.0.0.1', () => log(`listening on 127.0.0.1:${PORT}`));

setInterval(() => {
  try {
    checkRecords();
  } catch (e) {
    log('record check failed:', String(e));
  }
}, 1000);

void scanLoop();
setTimeout(tick, 100);
