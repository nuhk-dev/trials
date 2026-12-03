// Retention service: deletes old video segments so the video disk never fills,
// and never deletes a segment that overlaps a hold.
// Runs as `node app.ts` (Node 24 type stripping: only erasable TypeScript syntax).

import * as fs from "node:fs";
import * as http from "node:http";
import * as crypto from "node:crypto";
import * as v8 from "node:v8";
import * as vm from "node:vm";
import { performance } from "node:perf_hooks";

// A way to run a full garbage collection now and then, so the heap (and RSS)
// stays small with tens of thousands of segments. Best effort.
let runGc: (() => void) | null = null;
try {
  v8.setFlagsFromString("--expose-gc");
  const g = vm.runInNewContext("gc");
  if (typeof g === "function") runGc = g as () => void;
} catch {
  runGc = null;
}
const GC_EVERY_MS = 2000;
let lastGcAt = 0;

// ---------------------------------------------------------------------------
// Configuration

const PORT = Number(process.env.PORT ?? "8080");
const VIDEO_DIR = stripSlash(process.env.VIDEO_DIR ?? "./video");
const STATE_DIR = stripSlash(process.env.STATE_DIR ?? "./state");
const CLOCK_FILE = process.env.CLOCK_FILE ?? "";

const STATE_FILE = STATE_DIR + "/records.json";
const STATE_TMP = STATE_DIR + "/records.json.tmp";

const CAM_RE = /^[a-z0-9-]{1,40}$/;
const ID_RE = /^[a-z0-9-]{1,40}$/;
const SEG_RE = /^(\d{13})-([1-9]\d{0,4})\.mp4$/;
const MAX_LEN = 60000;
const CLOCK_SLACK_MS = 10 * 60 * 1000;
const TICK_MS = 100;
const SCAN_EVERY_MS = 1000;
const SPACE_RESCAN_MS = 300;
const MAX_BODY = 1 << 20;

function stripSlash(p: string): string {
  while (p.length > 1 && p.endsWith("/")) p = p.slice(0, -1);
  return p;
}

// ---------------------------------------------------------------------------
// Types

interface Limits {
  min: number;
  max: number;
}

interface Policy {
  reserve: number;
  cameras: Map<string, Limits>;
}

interface Hold {
  id: string;
  camera: string;
  from: number;
  to: number;
}

interface Records {
  policy: Policy | null;
  holds: Map<string, Hold>;
}

interface Seg {
  cam: string;
  name: string;
  start: number;
  end: number;
  size: number;
  blocks: number;
  gone: boolean;
  seen: number;
}

// ---------------------------------------------------------------------------
// Validation helpers

function isInt(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v);
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function hasOwn(o: object, k: string): boolean {
  return Object.prototype.hasOwnProperty.call(o, k);
}

function parsePolicy(v: unknown): Policy | null {
  if (!isPlainObject(v)) return null;
  if (!hasOwn(v, "reserve") || !hasOwn(v, "cameras")) return null;
  const reserve = v.reserve;
  if (!isInt(reserve) || reserve < 0) return null;
  const cams = v.cameras;
  if (!isPlainObject(cams)) return null;
  const map = new Map<string, Limits>();
  for (const key of Object.keys(cams)) {
    if (key !== "*" && !CAM_RE.test(key)) return null;
    const lim = cams[key];
    if (!isPlainObject(lim)) return null;
    if (!hasOwn(lim, "min") || !hasOwn(lim, "max")) return null;
    const min = lim.min;
    const max = lim.max;
    if (!isInt(min) || !isInt(max)) return null;
    if (min < 0 || min > max) return null;
    map.set(key, { min, max });
  }
  if (!map.has("*")) return null;
  return { reserve, cameras: map };
}

function policyToJson(p: Policy): unknown {
  const cams: Record<string, Limits> = {};
  const keys = Array.from(p.cameras.keys()).sort();
  for (const k of keys) {
    const l = p.cameras.get(k) as Limits;
    Object.defineProperty(cams, k, {
      value: { min: l.min, max: l.max },
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return { reserve: p.reserve, cameras: cams };
}

function parseHold(v: unknown): Hold | null {
  if (!isPlainObject(v)) return null;
  const id = v.id;
  const camera = v.camera;
  const from = v.from;
  const to = v.to;
  if (typeof id !== "string" || !ID_RE.test(id)) return null;
  if (typeof camera !== "string" || !CAM_RE.test(camera)) return null;
  if (!isInt(from) || !isInt(to)) return null;
  if (from < 0 || to < 0 || from >= to) return null;
  return { id, camera, from, to };
}

function holdToJson(h: Hold): Hold {
  return { id: h.id, camera: h.camera, from: h.from, to: h.to };
}

function sortedHolds(holds: Map<string, Hold>): Hold[] {
  const arr = Array.from(holds.values());
  arr.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  return arr;
}

// ---------------------------------------------------------------------------
// Records (policy + holds), stored in STATE_DIR with a checksum.
// File format: <json on one line>\n<sha256 hex of the json>\n
// Written to a temp file, fsynced, renamed over the old one, directory fsynced.

let records: Records = { policy: null, holds: new Map() };
let holdsByCam = new Map<string, Hold[]>();
let loaded = false; // records were read successfully (or were absent: fresh start)
let damaged = false; // records cannot be read or are damaged
let lastBytes: Buffer | null = null; // what the state file must contain (null: absent)

function sha256(s: string): string {
  return crypto.createHash("sha256").update(s, "utf8").digest("hex");
}

function encodeRecords(r: Records): Buffer {
  const body = JSON.stringify({
    v: 1,
    policy: r.policy === null ? null : policyToJson(r.policy),
    holds: sortedHolds(r.holds).map(holdToJson),
  });
  return Buffer.from(body + "\n" + sha256(body) + "\n", "utf8");
}

function decodeRecords(buf: Buffer): Records | null {
  if (buf.length === 0) return null;
  const text = buf.toString("utf8");
  if (!Buffer.from(text, "utf8").equals(buf)) return null; // invalid UTF-8
  const m = /^([^\n]*)\n([0-9a-f]{64})\n$/.exec(text);
  if (m === null) return null;
  const body = m[1];
  if (sha256(body) !== m[2]) return null;
  let obj: unknown;
  try {
    obj = JSON.parse(body);
  } catch {
    return null;
  }
  if (!isPlainObject(obj) || obj.v !== 1) return null;
  if (!hasOwn(obj, "policy") || !hasOwn(obj, "holds")) return null;
  let policy: Policy | null = null;
  if (obj.policy !== null) {
    policy = parsePolicy(obj.policy);
    if (policy === null) return null;
  }
  if (!Array.isArray(obj.holds)) return null;
  const holds = new Map<string, Hold>();
  for (const hv of obj.holds) {
    const h = parseHold(hv);
    if (h === null || holds.has(h.id)) return null;
    holds.set(h.id, h);
  }
  return { policy, holds };
}

type FileRead =
  | { kind: "absent" }
  | { kind: "error" }
  | { kind: "bytes"; buf: Buffer };

function readStateFile(path: string = STATE_FILE): FileRead {
  try {
    const st = fs.lstatSync(path);
    if (!st.isFile()) return { kind: "error" };
    return { kind: "bytes", buf: fs.readFileSync(path) };
  } catch (e) {
    const code = (e as { code?: string }).code;
    if (code === "ENOENT") return { kind: "absent" };
    return { kind: "error" };
  }
}

function rebuildHoldIndex(): void {
  const m = new Map<string, Hold[]>();
  for (const h of records.holds.values()) {
    let arr = m.get(h.camera);
    if (arr === undefined) {
      arr = [];
      m.set(h.camera, arr);
    }
    arr.push(h);
  }
  holdsByCam = m;
}

function tryLoad(): void {
  const r = readStateFile();
  if (r.kind === "absent") {
    // A power cut can, on some file systems, lose the rename's target name.
    // A complete, checksummed temp file is then the latest saved records.
    const t = readStateFile(STATE_TMP);
    const rec = t.kind === "bytes" ? decodeRecords(t.buf) : null;
    if (t.kind === "bytes" && rec !== null) {
      records = rec;
      lastBytes = null;
      try {
        fs.renameSync(STATE_TMP, STATE_FILE);
        fsyncPath(STATE_FILE);
        fsyncPath(STATE_DIR);
        lastBytes = t.buf;
      } catch {
        // keep it in memory; the next change stores it under the real name
      }
    } else {
      records = { policy: null, holds: new Map() };
      lastBytes = null;
    }
    loaded = true;
    damaged = false;
  } else if (r.kind === "error") {
    damaged = true;
  } else {
    const rec = decodeRecords(r.buf);
    if (rec === null) {
      damaged = true;
      return;
    }
    records = rec;
    lastBytes = r.buf;
    loaded = true;
    damaged = false;
  }
  rebuildHoldIndex();
}

// Re-reads the state file and compares it with what was last written.
// Any difference (changed byte, truncation, removal, unreadable) means damaged.
function checkRecords(): void {
  if (!loaded) {
    tryLoad();
    return;
  }
  const r = readStateFile();
  if (r.kind === "absent") damaged = lastBytes !== null;
  else if (r.kind === "error") damaged = true;
  else damaged = lastBytes === null || !r.buf.equals(lastBytes);
}

// Forces a file or directory to the disk. Best effort; true when it worked.
function fsyncPath(p: string): boolean {
  let fd = -1;
  try {
    fd = fs.openSync(p, "r");
    fs.fsyncSync(fd);
    return true;
  } catch {
    return false;
  } finally {
    if (fd >= 0) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore
      }
    }
  }
}

// Stores the records durably. Returns false (and changes nothing) on failure.
function persist(next: Records): boolean {
  const buf = encodeRecords(next);
  let fd = -1;
  try {
    fd = fs.openSync(STATE_TMP, "w", 0o600);
    let off = 0;
    while (off < buf.length) {
      off += fs.writeSync(fd, buf, off, buf.length - off);
    }
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = -1;
    // Make the temp file's name durable too, then swap it in atomically.
    fsyncPath(STATE_DIR);
    fs.renameSync(STATE_TMP, STATE_FILE);
  } catch {
    if (fd >= 0) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore
      }
    }
    try {
      fs.unlinkSync(STATE_TMP);
    } catch {
      // ignore
    }
    return false;
  }
  // Force the file under its final name and the directory entry before answering.
  fsyncPath(STATE_FILE);
  fsyncPath(STATE_DIR);
  records = next;
  lastBytes = buf;
  rebuildHoldIndex();
  return true;
}

function stopped(): boolean {
  return !loaded || damaged || records.policy === null;
}

// ---------------------------------------------------------------------------
// Clock

function readClock(): number | null {
  if (CLOCK_FILE === "") return null;
  let s: string;
  try {
    s = fs.readFileSync(CLOCK_FILE, "utf8").trim();
  } catch {
    return null;
  }
  if (!/^[+-]?\d+$/.test(s)) return null;
  const n = Number(s);
  if (!Number.isSafeInteger(n)) return null;
  return n;
}

// Time used for rules 2 and 3; null when the clock cannot be read.
function effectiveNow(): number | null {
  const c = readClock();
  if (c === null) return null;
  if (newestEnd === null) return c;
  return Math.min(c, newestEnd + CLOCK_SLACK_MS);
}

// ---------------------------------------------------------------------------
// Segment index

let index: Seg[] = [];
let newestEnd: number | null = null;
let lastScanAt = -Infinity;

function cmpSeg(a: Seg, b: Seg): number {
  if (a.start !== b.start) return a.start - b.start;
  if (a.cam !== b.cam) return a.cam < b.cam ? -1 : 1;
  if (a.name !== b.name) return a.name < b.name ? -1 : 1;
  return 0;
}

// The index is kept between scans: one Seg per segment file, reused while the
// file exists, so a rescan allocates almost nothing that lives on. Directory
// entries are read one at a time (opendir) so they die young.
const camMaps = new Map<string, Map<string, Seg>>();
let scanGen = 0;
let indexDirty = false;

function scanCamera(cam: string, m: Map<string, Seg>, gen: number): number | null {
  const dir = VIDEO_DIR + "/" + cam;
  let newest: number | null = null;
  let d: fs.Dir;
  try {
    const ds = fs.lstatSync(dir);
    if (!ds.isDirectory()) return null;
    d = fs.opendirSync(dir);
  } catch {
    return null;
  }
  try {
    for (;;) {
      const fe = d.readSync();
      if (fe === null) break;
      if (fe.isDirectory() || fe.isSymbolicLink()) continue;
      const name = String(fe.name);
      let s = m.get(name);
      let start = 0;
      let len = 0;
      if (s === undefined) {
        const mm = SEG_RE.exec(name);
        if (mm === null) continue;
        len = Number(mm[2]);
        if (len < 1 || len > MAX_LEN) continue;
        start = Number(mm[1]);
      }
      let st: fs.Stats | undefined;
      try {
        st = fs.lstatSync(dir + "/" + name, { throwIfNoEntry: false });
      } catch {
        continue;
      }
      if (st === undefined || !st.isFile()) continue;
      const blocks = typeof st.blocks === "number" ? st.blocks : 0;
      if (s === undefined) {
        s = { cam, name, start, end: start + len, size: st.size, blocks, gone: false, seen: gen };
        m.set(name, s);
        indexDirty = true;
      } else {
        s.size = st.size;
        s.blocks = blocks;
        s.gone = false;
        s.seen = gen;
      }
      if (newest === null || s.end > newest) newest = s.end;
    }
  } catch {
    // directory vanished or unreadable mid-way: keep what was read
  } finally {
    try {
      d.closeSync();
    } catch {
      // ignore
    }
  }
  return newest;
}

function scan(): void {
  scanGen++;
  const gen = scanGen;
  let newest: number | null = null;
  const cams: string[] = [];
  try {
    for (const ce of fs.readdirSync(VIDEO_DIR, { withFileTypes: true })) {
      if (!ce.isDirectory()) continue; // symlinks are not directories here
      const cam = String(ce.name);
      if (CAM_RE.test(cam)) cams.push(cam);
    }
  } catch {
    // video dir unreadable: no segments
  }
  for (const cam of cams) {
    let m = camMaps.get(cam);
    if (m === undefined) {
      m = new Map<string, Seg>();
      camMaps.set(cam, m);
    }
    const n = scanCamera(cam, m, gen);
    if (n !== null && (newest === null || n > newest)) newest = n;
  }
  // Drop everything not seen in this scan.
  for (const [cam, m] of camMaps) {
    for (const [name, s] of m) {
      if (s.seen !== gen) {
        m.delete(name);
        indexDirty = true;
      }
    }
    if (m.size === 0) camMaps.delete(cam);
  }
  if (indexDirty) {
    const arr: Seg[] = [];
    for (const m of camMaps.values()) {
      for (const s of m.values()) arr.push(s);
    }
    arr.sort(cmpSeg);
    index = arr;
    indexDirty = false;
  }
  newestEnd = newest;
  lastScanAt = performance.now();
}

function isHeld(s: Seg): boolean {
  const hs = holdsByCam.get(s.cam);
  if (hs === undefined) return false;
  for (const h of hs) {
    if (s.start < h.to && h.from < s.end) return true;
  }
  return false;
}

function limitsFor(p: Policy, cam: string): Limits {
  const l = p.cameras.get(cam);
  if (l !== undefined) return l;
  return p.cameras.get("*") as Limits;
}

// Deletes one segment if it is still a regular file in a real camera directory
// and not under a hold. Never throws.
function tryDelete(s: Seg): boolean {
  if (s.gone || stopped() || isHeld(s)) return false;
  const dir = VIDEO_DIR + "/" + s.cam;
  const p = dir + "/" + s.name;
  try {
    const ds = fs.lstatSync(dir);
    if (!ds.isDirectory()) return false;
    const fst = fs.lstatSync(p);
    if (!fst.isFile()) return false;
    fs.unlinkSync(p);
    s.gone = true;
    return true;
  } catch (e) {
    const code = (e as { code?: string }).code;
    if (code === "ENOENT") s.gone = true;
    return false;
  }
}

function getFree(): number | null {
  try {
    const st = fs.statfsSync(VIDEO_DIR);
    return Number(st.bavail) * Number(st.bsize);
  } catch {
    return null;
  }
}

let lastFree = 0;

// Rule 3: delete segments that ended more than their camera's max ago.
function agePass(): void {
  if (stopped()) return;
  const p = records.policy as Policy;
  const now = effectiveNow();
  if (now === null) return;
  for (const s of index) {
    if (s.gone) continue;
    if (now - s.end > limitsFor(p, s.cam).max * 1000) tryDelete(s);
  }
}

// Rule 2: when free is under reserve, delete oldest first until it is not.
function spacePass(): void {
  if (stopped()) return;
  const free0 = getFree();
  if (free0 === null) return;
  lastFree = free0;
  const reserve0 = (records.policy as Policy).reserve;
  if (free0 >= reserve0) return;
  checkRecords();
  if (stopped()) return;
  if (performance.now() - lastScanAt > SPACE_RESCAN_MS) scan();
  const p = records.policy as Policy;
  const now = effectiveNow();
  let startFree = getFree();
  if (startFree === null) startFree = free0;
  let freed = 0;
  const enough = (): boolean => {
    const f = getFree();
    const cur = Math.max(f === null ? 0 : f, startFree + freed);
    if (f !== null) lastFree = f;
    return cur >= p.reserve;
  };
  for (let tier = 1; tier <= 2; tier++) {
    for (const s of index) {
      if (s.gone) continue;
      const pastMin = now !== null && now - s.end > limitsFor(p, s.cam).min * 1000;
      if ((tier === 1) !== pastMin) continue;
      if (isHeld(s)) continue;
      if (enough()) return;
      if (tryDelete(s)) freed += s.blocks * 512;
    }
  }
}

let busy = false;

function tick(): void {
  if (busy) return;
  busy = true;
  try {
    if (performance.now() - lastScanAt >= SCAN_EVERY_MS) {
      checkRecords();
      scan();
      agePass();
    }
    spacePass();
    const t = performance.now();
    if (runGc !== null && t - lastGcAt >= GC_EVERY_MS) {
      lastGcAt = t;
      runGc();
    }
  } catch (e) {
    console.error("tick error:", e);
  } finally {
    busy = false;
  }
}

// ---------------------------------------------------------------------------
// HTTP

function send(res: http.ServerResponse, code: number, body: unknown): void {
  const data = JSON.stringify(body);
  res.writeHead(code, {
    "Content-Type": "application/json",
    "Content-Length": Buffer.byteLength(data),
  });
  res.end(data);
}

const BAD = Symbol("bad");

async function readJson(req: http.IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  let n = 0;
  let tooBig = false;
  for await (const c of req) {
    const b = c as Buffer;
    n += b.length;
    if (n > MAX_BODY) tooBig = true;
    else chunks.push(b);
  }
  if (tooBig) return BAD;
  const text = Buffer.concat(chunks).toString("utf8");
  try {
    return JSON.parse(text);
  } catch {
    return BAD;
  }
}

function changeBlocked(res: http.ServerResponse): boolean {
  checkRecords();
  if (!loaded || damaged) {
    send(res, 503, { error: "records damaged or unreadable" });
    return true;
  }
  return false;
}

function statusBody(): unknown {
  const f = getFree();
  const free = f === null ? lastFree : f;
  if (f !== null) lastFree = f;
  let segments = 0;
  let bytes = 0;
  let held = 0;
  for (const s of index) {
    if (s.gone) continue;
    segments++;
    bytes += s.size;
    if (isHeld(s)) held++;
  }
  let state = "ok";
  if (stopped()) state = "stopped";
  else if (free < (records.policy as Policy).reserve) state = "short";
  return { state, free, segments, bytes, held };
}

async function handle(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
  const rawUrl = req.url ?? "/";
  const q = rawUrl.indexOf("?");
  const path = q >= 0 ? rawUrl.slice(0, q) : rawUrl;
  const method = req.method ?? "GET";

  if (path === "/policy") {
    if (method !== "PUT") return wrongMethod(req, res);
    const body = await readJson(req);
    const pol = body === BAD ? null : parsePolicy(body);
    if (pol === null) return send(res, 400, { error: "malformed" });
    if (changeBlocked(res)) return;
    const next: Records = { policy: pol, holds: records.holds };
    if (!persist(next)) return send(res, 507, { error: "cannot store" });
    return send(res, 200, {});
  }

  if (path === "/hold") {
    if (method !== "PUT") return wrongMethod(req, res);
    const body = await readJson(req);
    const h = body === BAD ? null : parseHold(body);
    if (h === null) return send(res, 400, { error: "malformed" });
    if (changeBlocked(res)) return;
    const old = records.holds.get(h.id);
    if (old !== undefined) {
      if (old.camera === h.camera && old.from === h.from && old.to === h.to) {
        return send(res, 200, {});
      }
      return send(res, 409, { error: "conflict" });
    }
    const holds = new Map(records.holds);
    holds.set(h.id, h);
    if (!persist({ policy: records.policy, holds })) {
      return send(res, 507, { error: "cannot store" });
    }
    return send(res, 200, {});
  }

  if (path.startsWith("/hold/")) {
    const id = path.slice("/hold/".length);
    if (!ID_RE.test(id)) {
      req.resume();
      return send(res, 404, { error: "not found" });
    }
    if (method !== "DELETE") return wrongMethod(req, res);
    req.resume();
    if (changeBlocked(res)) return;
    if (!records.holds.has(id)) return send(res, 404, { error: "no such hold" });
    const holds = new Map(records.holds);
    holds.delete(id);
    if (!persist({ policy: records.policy, holds })) {
      return send(res, 507, { error: "cannot store" });
    }
    return send(res, 200, {});
  }

  if (path === "/holds") {
    if (method !== "GET") return wrongMethod(req, res);
    req.resume();
    return send(res, 200, { holds: sortedHolds(records.holds).map(holdToJson) });
  }

  if (path === "/status") {
    if (method !== "GET") return wrongMethod(req, res);
    req.resume();
    checkRecords();
    return send(res, 200, statusBody());
  }

  req.resume();
  return send(res, 404, { error: "not found" });
}

function wrongMethod(req: http.IncomingMessage, res: http.ServerResponse): void {
  req.resume();
  send(res, 405, { error: "method not allowed" });
}

// ---------------------------------------------------------------------------
// Start

process.on("uncaughtException", (e) => {
  console.error("uncaught:", e);
});
process.on("unhandledRejection", (e) => {
  console.error("unhandled:", e);
});

try {
  fs.mkdirSync(STATE_DIR, { recursive: true });
} catch {
  // ignore; reading will report it
}

tryLoad();

const server = http.createServer((req, res) => {
  handle(req, res).catch((e) => {
    console.error("request error:", e);
    try {
      if (!res.headersSent) send(res, 500, { error: "internal" });
      else res.end();
    } catch {
      // ignore
    }
  });
});

server.on("error", (e) => {
  console.error("server error:", e);
  if (server.listening) return;
  setTimeout(() => {
    if (!server.listening) server.listen(PORT, "127.0.0.1");
  }, 250);
});

server.listen(PORT, "127.0.0.1");

setInterval(tick, TICK_MS);
setTimeout(tick, 0);
