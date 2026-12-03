// Retention service. Run with: node app.ts (Node 24, types are stripped).
// Only erasable TypeScript syntax is used: no enum, namespace or parameter properties.

import * as fs from 'node:fs';
import * as http from 'node:http';
import * as path from 'node:path';
import * as crypto from 'node:crypto';
import * as v8 from 'node:v8';
import * as vm from 'node:vm';
import type { IncomingMessage, ServerResponse } from 'node:http';

// A full garbage collection after each scan keeps the heap close to the live set
// (V8 otherwise lets it grow far past what 60,000 segments need).
let forceGc: (() => void) | null = null;
try {
  v8.setFlagsFromString('--expose-gc');
  const g = vm.runInNewContext('gc');
  if (typeof g === 'function') forceGc = g as () => void;
} catch {
  forceGc = null;
}

const PORT = Number(process.env.PORT ?? '8080');
const VIDEO_DIR = process.env.VIDEO_DIR ?? '.';
const STATE_DIR = process.env.STATE_DIR ?? '.';
const CLOCK_FILE = process.env.CLOCK_FILE ?? '';

const NAME_RE = /^[a-z0-9-]{1,40}$/;
const SEG_RE = /^(\d{13})-([1-9]\d{0,4})\.mp4$/;
const RECORD_FILE = path.join(STATE_DIR, 'retention.rec');
const TMP_FILE = path.join(STATE_DIR, 'retention.rec.tmp');
const MAGIC = 'NUHK-RETENTION-RECORDS-1\n';
const CLOCK_CAP_MS = 10 * 60 * 1000;
const SCAN_GAP_MS = 1000;
const SPACE_TICK_MS = 100;
const MIN_RESCAN_GAP_MS = 400;
const MAX_BODY = 1024 * 1024;

type Limits = { min: number; max: number };
type Policy = { reserve: number; cameras: Map<string, Limits> };
type Hold = { id: string; camera: string; from: number; to: number };
type Segment = { cam: string; name: string; start: number; end: number; size: number; gone: boolean; gen: number };
type CamIndex = { name: string; segs: Map<string, Segment> };

// ---------------------------------------------------------------- state

let policy: Policy | null = null;
let holds = new Map<string, Hold>();
let holdsByCam = new Map<string, Hold[]>();
let damaged = false; // records unreadable or damaged: delete nothing, refuse changes
let expected: Buffer | null = null; // exact bytes of the records file as last written/loaded

let segs: Segment[] = [];
// Segment objects are kept between scans (camera -> file name -> segment) so a scan
// only allocates for new files instead of rebuilding 60,000 objects every second.
const camIndex = new Map<string, CamIndex>();
let scanGen = 0;
let segCount = 0;
let segBytes = 0;
let heldCount = 0;
let newestEnd: number | null = null;
let lastFree: number | null = null;
let lastScanAt = -Infinity;

function monoMs(): number {
  return Number(process.hrtime.bigint() / 1000000n);
}

function log(msg: string): void {
  try {
    process.stderr.write(`retention: ${msg}\n`);
  } catch {
    // ignore
  }
}

// ---------------------------------------------------------------- validation

function isObj(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function isUint(v: unknown): v is number {
  return typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;
}

function parsePolicy(v: unknown): Policy | null {
  if (!isObj(v)) return null;
  const reserve = v.reserve;
  const cams = v.cameras;
  if (!isUint(reserve) || !isObj(cams)) return null;
  const map = new Map<string, Limits>();
  for (const key of Object.keys(cams)) {
    if (key !== '*' && !NAME_RE.test(key)) return null;
    const lim = cams[key];
    if (!isObj(lim)) return null;
    const min = lim.min;
    const max = lim.max;
    if (!isUint(min) || !isUint(max) || min > max) return null;
    map.set(key, { min, max });
  }
  if (!map.has('*')) return null;
  return { reserve, cameras: map };
}

function parseHold(v: unknown): Hold | null {
  if (!isObj(v)) return null;
  const { id, camera, from, to } = v;
  if (typeof id !== 'string' || !NAME_RE.test(id)) return null;
  if (typeof camera !== 'string' || !NAME_RE.test(camera)) return null;
  if (!isUint(from) || !isUint(to) || from >= to) return null;
  return { id, camera, from, to };
}

// ---------------------------------------------------------------- records

function cmpStr(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function sha256hex(b: Buffer): string {
  return crypto.createHash('sha256').update(b).digest('hex');
}

// Layout: MAGIC, one line of JSON, one line with the sha256 (hex) of everything before it.
function serialize(p: Policy | null, hs: Map<string, Hold>): Buffer {
  let pol: unknown = null;
  if (p) {
    const cams: Record<string, Limits> = {};
    for (const k of [...p.cameras.keys()].sort(cmpStr)) {
      const l = p.cameras.get(k)!;
      cams[k] = { min: l.min, max: l.max };
    }
    pol = { reserve: p.reserve, cameras: cams };
  }
  const list = [...hs.values()]
    .sort((a, b) => cmpStr(a.id, b.id))
    .map((h) => ({ id: h.id, camera: h.camera, from: h.from, to: h.to }));
  const head = Buffer.from(MAGIC + JSON.stringify({ policy: pol, holds: list }) + '\n', 'utf8');
  return Buffer.concat([head, Buffer.from(sha256hex(head) + '\n', 'latin1')]);
}

function decode(buf: Buffer): { p: Policy | null; hs: Map<string, Hold> } | null {
  if (buf.length < MAGIC.length + 4) return null;
  if (buf[buf.length - 1] !== 10) return null;
  const body = buf.subarray(0, buf.length - 1);
  const idx = body.lastIndexOf(10);
  if (idx < 0) return null;
  const head = buf.subarray(0, idx + 1);
  const hash = body.subarray(idx + 1).toString('latin1');
  if (hash !== sha256hex(head)) return null;
  const text = head.toString('utf8');
  if (!text.startsWith(MAGIC)) return null;
  let obj: unknown;
  try {
    obj = JSON.parse(text.slice(MAGIC.length, text.length - 1));
  } catch {
    return null;
  }
  if (!isObj(obj)) return null;
  let p: Policy | null = null;
  if (obj.policy !== null) {
    p = parsePolicy(obj.policy);
    if (!p) return null;
  }
  if (!Array.isArray(obj.holds)) return null;
  const hs = new Map<string, Hold>();
  for (const raw of obj.holds) {
    const h = parseHold(raw);
    if (!h || hs.has(h.id)) return null;
    hs.set(h.id, h);
  }
  // Exact round trip: anything we would not have written ourselves is damage.
  if (!serialize(p, hs).equals(buf)) return null;
  return { p, hs };
}

function loadRecords(): void {
  let buf: Buffer;
  try {
    buf = fs.readFileSync(RECORD_FILE);
  } catch (e: any) {
    if (e && e.code === 'ENOENT') {
      // A power cut after the temp file was synced but before its rename reached the disk
      // leaves a complete temp file and no records file: finish that save.
      let tb: Buffer | null = null;
      try {
        tb = fs.readFileSync(TMP_FILE);
      } catch {
        tb = null;
      }
      const td = tb ? decode(tb) : null;
      if (tb && td && persist(tb)) {
        policy = td.p;
        holds = td.hs;
        rebuildHoldIndex();
        log('finished an interrupted save');
        return;
      }
      log('no records yet; stopped until a policy is set');
      return;
    }
    damaged = true;
    log(`records cannot be read (${e && e.code}); stopped`);
    return;
  }
  const d = decode(buf);
  if (!d) {
    damaged = true;
    log('records are damaged; stopped, changes refused, records left as they are');
    return;
  }
  policy = d.p;
  holds = d.hs;
  expected = buf;
  rebuildHoldIndex();
  try {
    fs.unlinkSync(TMP_FILE);
  } catch {
    // usually absent
  }
}

// True if the records on disk are still exactly what we last wrote.
function checkRecords(): boolean {
  if (damaged) return false;
  if (expected === null) return true;
  try {
    const b = fs.readFileSync(RECORD_FILE);
    if (!b.equals(expected)) {
      damaged = true;
      log('records changed on disk; stopped, changes refused');
      return false;
    }
  } catch (e: any) {
    damaged = true;
    log(`records cannot be read (${e && e.code}); stopped`);
    return false;
  }
  return true;
}

// Durably replace the records file. On failure nothing changes.
function persist(buf: Buffer): boolean {
  let fd = -1;
  try {
    fd = fs.openSync(TMP_FILE, 'w', 0o600);
    let off = 0;
    while (off < buf.length) off += fs.writeSync(fd, buf, off, buf.length - off);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = -1;
    fs.renameSync(TMP_FILE, RECORD_FILE);
  } catch (e: any) {
    log(`cannot store records (${e && e.code})`);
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
    return false;
  }
  // The rename is done; make it durable: the file under its final name, then the directory.
  try {
    syncPath(RECORD_FILE);
  } catch (e: any) {
    log(`records fsync failed (${e && e.code})`);
  }
  try {
    syncPath(STATE_DIR);
  } catch (e: any) {
    log(`directory fsync failed (${e && e.code})`);
  }
  expected = buf;
  return true;
}

function syncPath(p: string): void {
  const fd = fs.openSync(p, 'r');
  try {
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

// ---------------------------------------------------------------- holds

function rebuildHoldIndex(): void {
  const m = new Map<string, Hold[]>();
  for (const h of holds.values()) {
    let a = m.get(h.camera);
    if (!a) {
      a = [];
      m.set(h.camera, a);
    }
    a.push(h);
  }
  holdsByCam = m;
}

function isHeld(s: Segment): boolean {
  const a = holdsByCam.get(s.cam);
  if (!a) return false;
  for (const h of a) {
    if (s.start < h.to && h.from < s.end) return true;
  }
  return false;
}

// ---------------------------------------------------------------- video

function statFree(): number | null {
  try {
    const s = fs.statfsSync(VIDEO_DIR);
    return Number(s.bavail) * Number(s.bsize);
  } catch {
    return null;
  }
}

function readClock(): number | null {
  try {
    const s = fs.readFileSync(CLOCK_FILE, 'utf8').trim();
    if (!/^\d{1,16}$/.test(s)) return null;
    const n = Number(s);
    return Number.isSafeInteger(n) ? n : null;
  } catch {
    return null;
  }
}

// The time used for rules 2 and 3, or null if the clock cannot be read.
function effectiveNow(): number | null {
  const c = readClock();
  if (c === null) return null;
  if (newestEnd !== null && c > newestEnd + CLOCK_CAP_MS) return newestEnd + CLOCK_CAP_MS;
  return c;
}

function limitsFor(cam: string): Limits {
  const p = policy!;
  return p.cameras.get(cam) ?? p.cameras.get('*')!;
}

function recount(): void {
  let n = 0;
  let b = 0;
  let h = 0;
  let ne: number | null = null;
  for (const s of segs) {
    if (s.gone) continue;
    n++;
    b += s.size;
    if (isHeld(s)) h++;
    if (ne === null || s.end > ne) ne = s.end;
  }
  segCount = n;
  segBytes = b;
  heldCount = h;
  newestEnd = ne;
}

function scan(): void {
  const gen = ++scanGen;
  const out: Segment[] = [];
  let cams: fs.Dirent[] = [];
  try {
    cams = fs.readdirSync(VIDEO_DIR, { withFileTypes: true });
  } catch (e: any) {
    log(`cannot read video dir (${e && e.code})`);
  }
  const seenCams = new Set<string>();
  for (const d of cams) {
    // Dirent types come from lstat semantics: a link to a directory is not a directory.
    if (!d.isDirectory() || !NAME_RE.test(d.name)) continue;
    const cdir = path.join(VIDEO_DIR, d.name);
    let names: string[];
    try {
      names = fs.readdirSync(cdir);
    } catch {
      continue;
    }
    let ci = camIndex.get(d.name);
    if (!ci) {
      ci = { name: d.name, segs: new Map<string, Segment>() };
      camIndex.set(d.name, ci);
    }
    seenCams.add(ci.name);
    const cam = ci.name;
    const known = ci.segs;
    for (const name of names) {
      const m = SEG_RE.exec(name);
      if (!m) continue;
      const len = Number(m[2]);
      if (len < 1 || len > 60000) continue;
      let st: fs.Stats | undefined;
      try {
        // lstat: a link is never followed and never counts as a segment.
        st = fs.lstatSync(path.join(cdir, name), { throwIfNoEntry: false });
      } catch {
        continue;
      }
      if (!st || !st.isFile()) continue;
      let s = known.get(name);
      if (s) {
        s.size = st.size;
        s.gone = false;
        s.gen = gen;
      } else {
        const start = Number(m[1]);
        s = { cam, name, start, end: start + len, size: st.size, gone: false, gen };
        known.set(name, s);
      }
      out.push(s);
    }
    for (const [k, s] of known) {
      if (s.gen !== gen) known.delete(k);
    }
  }
  for (const k of [...camIndex.keys()]) {
    if (!seenCams.has(k)) camIndex.delete(k);
  }
  out.sort((a, b) => a.start - b.start || cmpStr(a.cam, b.cam) || a.end - b.end);
  segs = out;
  lastScanAt = monoMs();
  recount();
}

function markGone(s: Segment): void {
  if (s.gone) return;
  s.gone = true;
  segCount--;
  segBytes -= s.size;
  if (isHeld(s)) heldCount--;
}

// Delete one segment if it is still a regular file in a real camera directory.
// Returns bytes expected to be freed, or -1 if nothing was deleted.
function safeDelete(s: Segment): number {
  if (isHeld(s)) return -1; // never, by anything
  try {
    const cdir = path.join(VIDEO_DIR, s.cam);
    const cs = fs.lstatSync(cdir, { throwIfNoEntry: false });
    if (!cs || !cs.isDirectory()) {
      markGone(s);
      return -1;
    }
    const p = path.join(cdir, s.name);
    const st = fs.lstatSync(p, { throwIfNoEntry: false });
    if (!st || !st.isFile()) {
      markGone(s);
      return -1;
    }
    fs.unlinkSync(p);
    markGone(s);
    if (st.nlink > 1) return 0;
    const alloc = typeof st.blocks === 'number' ? st.blocks * 512 : st.size;
    return alloc;
  } catch (e: any) {
    if (e && e.code === 'ENOENT') {
      markGone(s);
    } else {
      log(`cannot delete ${s.cam}/${s.name} (${e && e.code})`);
    }
    return -1;
  }
}

function active(): boolean {
  return policy !== null && !damaged;
}

// Rule 2: free space.
function spacePass(allowRescan: boolean): void {
  if (!active()) return;
  const startFree = statFree();
  if (startFree === null) return;
  lastFree = startFree;
  const reserve = policy!.reserve;
  if (startFree >= reserve) return;
  if (!checkRecords()) return;
  const now = effectiveNow();
  let freed = 0;
  let done = false;
  for (let phase = 0; phase < 2 && !done; phase++) {
    for (const s of segs) {
      if (s.gone || isHeld(s)) continue;
      const lim = limitsFor(s.cam);
      const outsideMin = now !== null && now - s.end > lim.min * 1000;
      if (phase === 0 ? !outsideMin : outsideMin) continue;
      const f = safeDelete(s);
      if (f < 0) continue;
      freed += f;
      const cur = statFree();
      // Some filesystems report freed space late; never over-delete because of that.
      const est = Math.max(cur ?? 0, startFree + freed);
      if (est >= reserve) {
        done = true;
        break;
      }
    }
  }
  const after = statFree();
  if (after !== null) lastFree = after;
  if (!done && allowRescan && monoMs() - lastScanAt >= MIN_RESCAN_GAP_MS) {
    scan();
    spacePass(false);
  }
}

// Rule 3: age.
function agePass(): void {
  if (!active()) return;
  if (!checkRecords()) return;
  const now = effectiveNow();
  if (now === null) return;
  for (const s of segs) {
    if (s.gone || isHeld(s)) continue;
    const lim = limitsFor(s.cam);
    if (now - s.end > lim.max * 1000) safeDelete(s);
  }
}

function scanLoop(): void {
  try {
    scan();
    agePass();
    spacePass(false);
  } catch (e: any) {
    log(`scan error: ${e && e.stack ? e.stack : e}`);
  }
  if (forceGc) {
    try {
      forceGc();
    } catch {
      // ignore
    }
  }
  setTimeout(scanLoop, SCAN_GAP_MS);
}

function spaceLoop(): void {
  try {
    spacePass(true);
  } catch (e: any) {
    log(`space error: ${e && e.stack ? e.stack : e}`);
  }
  setTimeout(spaceLoop, SPACE_TICK_MS);
}

// ---------------------------------------------------------------- HTTP

function send(res: ServerResponse, code: number, obj: unknown): void {
  const body = JSON.stringify(obj);
  res.writeHead(code, {
    'Content-Type': 'application/json',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(body);
}

function err(res: ServerResponse, code: number, msg: string): void {
  send(res, code, { error: msg });
}

function parseBody(raw: Buffer): unknown {
  try {
    return JSON.parse(raw.toString('utf8'));
  } catch {
    return undefined;
  }
}

function changesRefused(res: ServerResponse): boolean {
  if (!checkRecords()) {
    err(res, 503, 'records are damaged or unreadable');
    return true;
  }
  return false;
}

function handlePolicy(res: ServerResponse, raw: Buffer): void {
  if (changesRefused(res)) return;
  const p = parsePolicy(parseBody(raw));
  if (!p) return err(res, 400, 'malformed policy');
  const buf = serialize(p, holds);
  if (!(expected && buf.equals(expected))) {
    if (!persist(buf)) return err(res, 507, 'cannot store records');
  }
  policy = p;
  send(res, 200, {});
  setImmediate(() => {
    try {
      spacePass(true);
    } catch (e: any) {
      log(`space error: ${e}`);
    }
  });
}

function handlePutHold(res: ServerResponse, raw: Buffer): void {
  if (changesRefused(res)) return;
  const h = parseHold(parseBody(raw));
  if (!h) return err(res, 400, 'malformed hold');
  const old = holds.get(h.id);
  if (old) {
    if (old.camera === h.camera && old.from === h.from && old.to === h.to) return send(res, 200, {});
    return err(res, 409, 'hold exists with different values');
  }
  const next = new Map(holds);
  next.set(h.id, h);
  if (!persist(serialize(policy, next))) return err(res, 507, 'cannot store records');
  holds = next;
  rebuildHoldIndex();
  recount();
  send(res, 200, {});
}

function handleDeleteHold(res: ServerResponse, id: string): void {
  if (changesRefused(res)) return;
  if (!holds.has(id)) return err(res, 404, 'no such hold');
  const next = new Map(holds);
  next.delete(id);
  if (!persist(serialize(policy, next))) return err(res, 507, 'cannot store records');
  holds = next;
  rebuildHoldIndex();
  recount();
  send(res, 200, {});
}

function handleHolds(res: ServerResponse): void {
  if (!checkRecords()) return err(res, 503, 'records are damaged or unreadable');
  const list = [...holds.values()]
    .sort((a, b) => cmpStr(a.id, b.id))
    .map((h) => ({ id: h.id, camera: h.camera, from: h.from, to: h.to }));
  send(res, 200, { holds: list });
}

function handleStatus(res: ServerResponse): void {
  checkRecords();
  const f = statFree();
  if (f !== null) lastFree = f;
  const free = f ?? lastFree ?? 0;
  let state = 'ok';
  if (!active()) state = 'stopped';
  else if (free < policy!.reserve) state = 'short';
  send(res, 200, { state, free, segments: segCount, bytes: segBytes, held: heldCount });
}

function route(req: IncomingMessage, res: ServerResponse, raw: Buffer): void {
  const url = req.url ?? '/';
  const q = url.indexOf('?');
  const p = q >= 0 ? url.slice(0, q) : url;
  const m = req.method ?? 'GET';
  if (p === '/policy') {
    if (m !== 'PUT') return err(res, 405, 'method not allowed');
    return handlePolicy(res, raw);
  }
  if (p === '/hold') {
    if (m !== 'PUT') return err(res, 405, 'method not allowed');
    return handlePutHold(res, raw);
  }
  if (p.startsWith('/hold/')) {
    const id = p.slice('/hold/'.length);
    if (id.length === 0 || id.includes('/')) return err(res, 404, 'not found');
    if (m !== 'DELETE') return err(res, 405, 'method not allowed');
    if (!NAME_RE.test(id)) {
      if (changesRefused(res)) return;
      return err(res, 404, 'no such hold');
    }
    return handleDeleteHold(res, id);
  }
  if (p === '/holds') {
    if (m !== 'GET') return err(res, 405, 'method not allowed');
    return handleHolds(res);
  }
  if (p === '/status') {
    if (m !== 'GET') return err(res, 405, 'method not allowed');
    return handleStatus(res);
  }
  return err(res, 404, 'not found');
}

const server = http.createServer((req, res) => {
  const chunks: Buffer[] = [];
  let size = 0;
  let tooBig = false;
  req.on('data', (c: Buffer) => {
    size += c.length;
    if (size > MAX_BODY) {
      tooBig = true;
      return;
    }
    chunks.push(c);
  });
  req.on('end', () => {
    try {
      if (tooBig) return err(res, 400, 'body too large');
      route(req, res, Buffer.concat(chunks));
    } catch (e: any) {
      log(`request error: ${e && e.stack ? e.stack : e}`);
      try {
        if (!res.headersSent) err(res, 500, 'internal error');
        else res.end();
      } catch {
        // ignore
      }
    }
  });
  req.on('error', () => {
    try {
      res.destroy();
    } catch {
      // ignore
    }
  });
});

server.on('clientError', (_e, socket) => {
  try {
    socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
  } catch {
    // ignore
  }
});

process.on('uncaughtException', (e) => {
  log(`uncaught: ${e && (e as Error).stack ? (e as Error).stack : e}`);
});
process.on('unhandledRejection', (e) => {
  log(`unhandled rejection: ${e}`);
});
process.on('SIGTERM', () => process.exit(0));
process.on('SIGINT', () => process.exit(0));

// ---------------------------------------------------------------- start

loadRecords();
server.listen(PORT, '127.0.0.1', () => {
  log(`listening on 127.0.0.1:${PORT}; state ${active() ? 'active' : 'stopped'}`);
  setImmediate(scanLoop);
  setTimeout(spaceLoop, SPACE_TICK_MS);
});
