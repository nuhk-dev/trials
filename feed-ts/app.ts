import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { IncomingMessage, ServerResponse } from 'node:http';

const MAX_STR = 200; // max length for id and key
const MAX_DATA = 32768; // max length for data
const MAX_BODY = 256 * 1024; // max request body we will even read
const LOG_NAME = 'feed.log';
const IDX_NAME = 'feed.idx';

// Index file layout: page 0 holds a small meta block (the replay marker);
// after it two open-addressed hash tables of 32-byte slots, one keyed by the
// request key and one by the id. The file is sparse: only pages that hold a
// live entry ever take real blocks, so RAM stays flat while the feed grows.
const PAGE = 4096;
const ENTRY = 32;
const SLOT_BITS = 25;
const SLOT_COUNT = 2 ** SLOT_BITS; // 33,554,432 slots per table
const LOAD_LIMIT = Math.floor(SLOT_COUNT * 0.6);
const KEY_BASE = PAGE;
const REGION_SIZE = SLOT_COUNT * ENTRY;
const PRES_BASE = KEY_BASE + REGION_SIZE;
const IDX_SIZE = PRES_BASE + REGION_SIZE;
const META_MAGIC = 0x4eed1234;

// Errors that mean "no space for you" and should answer 507.
function isFullCode(code: string | undefined): boolean {
  return code === 'ENOSPC' || code === 'EDQUOT' || code === 'EFBIG';
}

type Op = 'put' | 'remove';

interface PendingOp {
  op: Op;
  id: string;
  data: string | undefined;
  k: string; // sha256 hex of the key
  r: string; // sha256 hex of the whole request
  hk: number; // 52-bit index hash of k
  hr: number; // 52-bit index hash of r
  hi: number; // 52-bit index hash of id
  res: ServerResponse;
}

interface Waiter {
  n: number;
  limit: number;
  res: ServerResponse;
  timer: ReturnType<typeof setTimeout>;
}

interface Deferred {
  res: ServerResponse;
  code: number;
  body: unknown;
}

interface Staged {
  item: PendingOp;
  n: number;
  offset: number;
  len: number;
}

interface Store {
  fd: number; // log file
  idxFd: number; // index file
  offsets: Float64Array; // offsets[i] = byte offset of change i+1
  offLen: number;
  last: number; // highest durable n
  cleanLen: number; // byte length of durable log (end of last whole record)
  markerN: number; // index applied through this n
  markerOff: number; // log byte offset just after record markerN
  keyCount: number; // live entries in the key table
  presCount: number; // live entries in the presence table
  idxBroken: boolean; // an index write failed; freeze the marker
  pending: PendingOp[];
  drainScheduled: boolean;
  waiters: Waiter[];
  page: Buffer; // one-page read buffer for the index
  pageView: Float64Array;
  pgLoaded: number; // file offset of the page currently in st.page, -1 = none
  ebuf: Buffer; // 32-byte slot write buffer
  ev: Float64Array;
  okKeys: Map<number, { hr: number; n: number }>; // recently acked, for fast + exact retry
  okPres: Map<number, boolean>;
  okOrder: { hk: number; hi: number }[]; // eviction order for the overlay
  metaBuf: Buffer;
  metaDV: DataView;
}

export interface Started {
  port: number;
  close: () => Promise<void>;
}

// k and r are stable 128-bit content hashes (four independent FNV passes =
// 32 hex chars): unique for practical purposes, recomputable byte-for-byte
// from the stored value during replay, and pure JS (no crypto/OpenSSL).
function fnv32(s: string, seed: number, rev: boolean): number {
  let h = seed >>> 0;
  if (!rev) {
    for (let i = 0; i < s.length; i++) {
      h ^= s.charCodeAt(i);
      h = Math.imul(h, 0x01000193) >>> 0;
    }
  } else {
    for (let i = s.length - 1; i >= 0; i--) {
      h ^= s.charCodeAt(i);
      h = Math.imul(h, 0x01000193) >>> 0;
    }
  }
  return h >>> 0;
}

function hex8(v: number): string {
  return (v >>> 0).toString(16).padStart(8, '0');
}

function digestHex(s: string): string {
  return (
    hex8(fnv32(s, 0x811c9dc5, false)) +
    hex8(fnv32(s, 0x9e3779b9, false)) +
    hex8(fnv32(s, 0x85ebca6b, false)) +
    hex8(fnv32(s, 0xc2b2ae35, true))
  );
}

// 52-bit hash, exactly representable as a double; recomputed identically from
// the stored k/r hex during replay. No allocation per call.
function fnv52(s: string): number {
  let h = 0x811c9dc5 >>> 0;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  let g = 0x9e3779b9 >>> 0;
  for (let i = s.length - 1; i >= 0; i--) {
    g ^= s.charCodeAt(i);
    g = Math.imul(g, 0x85ebca6b) >>> 0;
  }
  const v = (h % 0x40000000) * 0x400000 + (g % 0x400000); // 30 + 22 = 52 bits
  return v === 0 ? 1 : v;
}

function respond(res: ServerResponse, code: number, body: unknown): void {
  try {
    res.writeHead(code, { 'content-type': 'application/json' });
    res.end(JSON.stringify(body));
  } catch {
    /* socket already gone */
  }
}

// ---------- index (sparse file, open addressing) ----------

function readPage(st: Store, page: number): void {
  const b = st.page;
  let got = 0;
  while (got < PAGE) {
    let r = 0;
    try {
      r = fs.readSync(st.idxFd, b, got, PAGE - got, page + got);
    } catch {
      r = 0;
    }
    if (r <= 0) {
      b.fill(0, got);
      break;
    }
    got += r;
  }
}

// Ensure the page holding region slot `slot` is loaded; return its index inside the page.
function slotIn(st: Store, base: number, slot: number): number {
  const off = base + slot * ENTRY;
  const page = off - (off % PAGE); // arithmetic, not bitwise: offsets exceed int32 range
  if (page !== st.pgLoaded) {
    readPage(st, page);
    st.pgLoaded = page;
  }
  return (off - page) / 8; // slot index as float64 words
}

interface ProbeResult {
  found: boolean;
  slot: number;
}

// Linear probe by h1. Returns the slot whose h1 matches, or the first empty slot.
function idxProbe(st: Store, base: number, h1: number): ProbeResult {
  let i = h1 % SLOT_COUNT;
  let probes = 0;
  for (;;) {
    const w = slotIn(st, base, i);
    const e1 = st.pageView[w];
    if (e1 === 0) return { found: false, slot: i };
    if (e1 === h1) return { found: true, slot: i };
    i++;
    if (i === SLOT_COUNT) i = 0;
    if (++probes > 1 << 19) throw new Error('index full');
  }
}

function idxWriteSlot(st: Store, base: number, slot: number, a: number, b: number, c: number, d: number): void {
  const off = base + slot * ENTRY;
  const v = st.ev;
  v[0] = a;
  v[1] = b;
  v[2] = c;
  v[3] = d;
  let w = 0;
  while (w < ENTRY) {
    const r = fs.writeSync(st.idxFd, st.ebuf, w, ENTRY - w, off + w);
    if (r <= 0) throw new Error('index write');
    w += r;
  }
}

// state of a request with (hk, hr) w.r.t. the key table
function keyLookup(st: Store, hk: number, hr: number): { state: 'new' | 'same' | 'diff'; n: number } {
  const ov = st.okKeys.get(hk);
  if (ov !== undefined) return ov.hr === hr ? { state: 'same', n: ov.n } : { state: 'diff', n: 0 };
  const p = idxProbe(st, KEY_BASE, hk);
  if (!p.found) return { state: 'new', n: 0 };
  const w = slotIn(st, KEY_BASE, p.slot);
  const hrStored = st.pageView[w + 1];
  if (hrStored === hr) return { state: 'same', n: st.pageView[w + 2] };
  return { state: 'diff', n: 0 };
}

function idPresent(st: Store, hi: number): boolean {
  const ov = st.okPres.get(hi);
  if (ov !== undefined) return ov;
  const p = idxProbe(st, PRES_BASE, hi);
  if (!p.found) return false;
  const w = slotIn(st, PRES_BASE, p.slot);
  return st.pageView[w + 3] === 1;
}

function idxPutKeyIfAbsent(st: Store, hk: number, hr: number, n: number): void {
  const p = idxProbe(st, KEY_BASE, hk);
  if (p.found) return;
  if (st.keyCount >= LOAD_LIMIT) return; // table at cap; acked key is lost on restart only
  idxWriteSlot(st, KEY_BASE, p.slot, hk, hr, n, 1);
  st.keyCount++;
}

function idxSetPres(st: Store, hi: number, n: number, present: boolean): void {
  const p = idxProbe(st, PRES_BASE, hi);
  idxWriteSlot(st, PRES_BASE, p.slot, hi, 0, n, present ? 1 : 0);
  if (!p.found && st.presCount < LOAD_LIMIT) st.presCount++;
}

// ---------- replay marker (meta page) ----------

function fnv(buf: Buffer, len: number): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < len; i++) {
    h ^= buf[i];
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h >>> 0;
}

function metaEncode(st: Store): void {
  const dv = st.metaDV;
  dv.setUint32(0, META_MAGIC, true);
  dv.setUint32(4, 1, true);
  dv.setFloat64(8, st.markerN, true);
  dv.setFloat64(16, st.markerOff, true);
  dv.setFloat64(24, st.keyCount, true);
  dv.setFloat64(32, st.presCount, true);
  dv.setUint32(40, fnv(st.metaBuf, 40), true);
}

function metaDecode(st: Store): boolean {
  const dv = st.metaDV;
  if (dv.getUint32(0, true) !== META_MAGIC || dv.getUint32(4, true) !== 1) return false;
  if (dv.getUint32(40, true) !== fnv(st.metaBuf, 40)) return false;
  st.markerN = dv.getFloat64(8, true);
  st.markerOff = dv.getFloat64(16, true);
  st.keyCount = dv.getFloat64(24, true);
  st.presCount = dv.getFloat64(32, true);
  if (!Number.isInteger(st.markerN) || st.markerN < 0 || !Number.isInteger(st.markerOff) || st.markerOff < 0) return false;
  return true;
}

function writeMeta(st: Store): void {
  metaEncode(st);
  let w = 0;
  while (w < PAGE) {
    const r = fs.writeSync(st.idxFd, st.metaBuf, w, PAGE - w, w);
    if (r <= 0) throw new Error('meta write');
    w += r;
  }
}

// ---------- overlay of recently acked results ----------

function overlayPut(st: Store, hk: number, hr: number, n: number, hi: number, present: boolean): void {
  st.okKeys.set(hk, { hr, n });
  st.okPres.set(hi, present);
  st.okOrder.push({ hk, hi });
  if (st.okOrder.length > 16384) {
    // amortized O(1) trim of the oldest half
    const evicted = st.okOrder.slice(0, 8192);
    st.okOrder = st.okOrder.slice(8192);
    const keep = new Set<number>();
    for (const e of st.okOrder) {
      keep.add(e.hk);
      keep.add(e.hi);
    }
    for (const e of evicted) {
      if (!keep.has(e.hk)) st.okKeys.delete(e.hk);
      if (!keep.has(e.hi)) st.okPres.delete(e.hi);
    }
  }
}

// ---------- log ----------

function truncateTo(st: Store, len: number): void {
  try {
    fs.ftruncateSync(st.fd, len);
  } catch {
    /* best effort */
  }
}

function applyToIndex(st: Store, rec: any): void {
  idxPutKeyIfAbsent(st, fnv52(String(rec.k)), fnv52(String(rec.r)), rec.n);
  idxSetPres(st, fnv52(String(rec.id)), rec.n, rec.op === 'put');
}

// Scan the whole log. Every committed line gets its byte offset recorded in
// RAM (8 bytes per change). Lines at or past the marker are parsed, their
// numbering validated, and applied to the index; anything before the marker
// was validated by a previous run and needs only its offset. A torn or
// invalid tail is truncated away so numbering stays gapless.
function scanLog(st: Store): void {
  const CHUNK = 1 << 20;
  const buf = Buffer.allocUnsafe(CHUNK);
  let carry = Buffer.alloc(0);
  let lineStart = 0;
  let readPos = 0;
  let applying = true;
  for (;;) {
    let rd = 0;
    try {
      rd = fs.readSync(st.fd, buf, 0, CHUNK, readPos);
    } catch {
      break;
    }
    if (rd <= 0) break;
    readPos += rd;
    const data = carry.length > 0 ? Buffer.concat([carry, buf.subarray(0, rd)]) : buf.subarray(0, rd);
    let i = 0;
    for (;;) {
      const nl = data.indexOf(0x0a, i);
      if (nl < 0) break;
      const thisStart = lineStart;
      const lineFrom = i;
      lineStart += nl - i + 1;
      i = nl + 1;
      if (thisStart < st.markerOff) {
        // already-indexed region: just keep the offset
        offPush(st, thisStart);
        st.cleanLen = lineStart;
        continue;
      }
      let ok = false;
      let rec: any = null;
      const line = data.subarray(lineFrom, nl);
      if (line.length > 0) {
        try {
          rec = JSON.parse(line.toString('utf8'));
        } catch {
          rec = null;
        }
        const want = st.last + 1;
        if (
          rec &&
          typeof rec === 'object' &&
          rec.n === want &&
          (rec.op === 'put' || rec.op === 'remove') &&
          typeof rec.id === 'string' &&
          typeof rec.k === 'string' &&
          typeof rec.r === 'string' &&
          (rec.op === 'remove' || typeof rec.data === 'string')
        ) {
          ok = true;
        }
      }
      if (!ok) {
        truncateTo(st, thisStart);
        st.cleanLen = thisStart;
        return;
      }
      st.last = rec.n;
      st.cleanLen = lineStart;
      offPush(st, thisStart);
      if (applying) {
        try {
          applyToIndex(st, rec);
          st.markerN = rec.n;
          st.markerOff = lineStart;
        } catch {
          applying = false; // e.g. ENOSPC: stop applying, keep scanning for truth
          st.idxBroken = true;
        }
      }
    }
    carry = i < data.length ? Buffer.from(data.subarray(i)) : Buffer.alloc(0);
  }
  if (carry.length > 0) {
    truncateTo(st, lineStart); // unterminated tail
    st.cleanLen = lineStart;
  }
}

function openStore(dataDir: string): Store {
  fs.mkdirSync(dataDir, { recursive: true });
  const fd = fs.openSync(path.join(dataDir, LOG_NAME), fs.constants.O_RDWR | fs.constants.O_CREAT, 0o644);
  const idxFd = fs.openSync(path.join(dataDir, IDX_NAME), fs.constants.O_RDWR | fs.constants.O_CREAT, 0o644);
  try {
    if (fs.fstatSync(idxFd).size < IDX_SIZE) fs.ftruncateSync(idxFd, IDX_SIZE); // sparse
  } catch {
    /* a fs that cannot hold it will fail per-write; reads still work */
  }
  const page = Buffer.alloc(PAGE);
  const metaBuf = Buffer.alloc(PAGE);
  const ebuf = Buffer.alloc(ENTRY);
  const st: Store = {
    fd,
    idxFd,
    offsets: new Float64Array(4096),
    offLen: 0,
    last: 0,
    cleanLen: 0,
    markerN: 0,
    markerOff: 0,
    keyCount: 0,
    presCount: 0,
    idxBroken: false,
    pending: [],
    drainScheduled: false,
    waiters: [],
    page,
    pageView: new Float64Array(page.buffer, page.byteOffset, PAGE / 8),
    pgLoaded: -1,
    ebuf,
    ev: new Float64Array(ebuf.buffer, ebuf.byteOffset, ENTRY / 8),
    okKeys: new Map(),
    okPres: new Map(),
    okOrder: [],
    metaBuf,
    metaDV: new DataView(metaBuf.buffer, metaBuf.byteOffset, PAGE),
  };
  // read meta
  let g = 0;
  while (g < PAGE) {
    const r = fs.readSync(idxFd, metaBuf, g, PAGE - g, g);
    if (r <= 0) break;
    g += r;
  }
  if (!metaDecode(st)) {
    st.markerN = 0;
    st.markerOff = 0;
    st.keyCount = 0;
    st.presCount = 0;
  }
  // a marker ahead of the log means the log was cut: rebuild from 0
  try {
    const logSize = fs.fstatSync(fd).size;
    if (st.markerOff > logSize) {
      st.markerN = 0;
      st.markerOff = 0;
      st.keyCount = 0;
      st.presCount = 0;
    }
  } catch {
    /* ignore */
  }
  st.last = st.markerN;
  st.cleanLen = st.markerOff;
  scanLog(st);
  if (st.markerN > 0 || st.markerOff > 0 || st.keyCount > 0) {
    try {
      writeMeta(st);
      fs.fsyncSync(idxFd);
    } catch {
      /* meta can wait; a restart will re-apply the tail */
    }
  }
  return st;
}

// ---------- log reads ----------

function offPush(st: Store, v: number): void {
  if (st.offLen === st.offsets.length) {
    const nf = new Float64Array(st.offsets.length * 2);
    nf.set(st.offsets);
    st.offsets = nf;
  }
  st.offsets[st.offLen++] = v;
}

function readChange(st: Store, n: number): { n: number; id: string; op: Op; data?: string } {
  const off = st.offsets[n - 1];
  let cap = 2048;
  let buf = Buffer.allocUnsafe(cap);
  let len = 0;
  for (;;) {
    let r = 0;
    try {
      r = fs.readSync(st.fd, buf, len, cap - len, off + len);
    } catch {
      r = 0;
    }
    if (r <= 0) break;
    const nl = buf.indexOf(0x0a, len);
    len += r;
    if (nl >= 0 && nl < len) {
      const rec = JSON.parse(buf.subarray(0, nl).toString('utf8'));
      const out: { n: number; id: string; op: Op; data?: string } = { n: rec.n, id: rec.id, op: rec.op };
      if (rec.op === 'put') out.data = rec.data;
      return out;
    }
    if (len === cap) {
      if (cap >= 1 << 21) throw new Error('record too long');
      const nb = Buffer.allocUnsafe(cap * 2);
      buf.copy(nb, 0, 0, len);
      buf = nb;
      cap = buf.length;
    }
  }
  throw new Error('torn record');
}

// ---------- write path (group commit) ----------

function scheduleDrain(st: Store): void {
  if (!st.drainScheduled) {
    st.drainScheduled = true;
    setImmediate(() => {
      try {
        drain(st);
      } catch {
        /* never let the loop die; pending responses were already failed */
      }
    });
  }
}

function drain(st: Store): void {
  st.drainScheduled = false;
  const batch = st.pending;
  st.pending = [];
  if (batch.length === 0) return;
  const startClean = st.cleanLen;
  const staged: Staged[] = [];
  const deferred: Deferred[] = [];
  const batchKeys = new Map<number, { hr: number; n: number }>();
  const batchPres = new Map<number, boolean>(); // effective presence within this batch
  let committed = false;
  let bi = 0; // index of the item being processed; on failure, bi..end are unanswered
  try {
    let pos = startClean;
    for (; bi < batch.length; bi++) {
      const item = batch[bi];
      const bk = batchKeys.get(item.hk);
      if (bk !== undefined) {
        if (bk.hr === item.hr) deferred.push({ res: item.res, code: 200, body: { n: bk.n } });
        else deferred.push({ res: item.res, code: 409, body: { error: 'key conflict' } });
        continue;
      }
      const kk = keyLookup(st, item.hk, item.hr);
      if (kk.state === 'same') {
        batchKeys.set(item.hk, { hr: item.hr, n: kk.n });
        deferred.push({ res: item.res, code: 200, body: { n: kk.n } });
        continue;
      }
      if (kk.state === 'diff') {
        deferred.push({ res: item.res, code: 409, body: { error: 'key conflict' } });
        continue;
      }
      if (item.op === 'remove') {
        const exists = batchPres.has(item.hi) ? batchPres.get(item.hi) === true : idPresent(st, item.hi);
        if (!exists) {
          deferred.push({ res: item.res, code: 404, body: { error: 'no such id' } });
          continue;
        }
        batchPres.set(item.hi, false);
      } else {
        batchPres.set(item.hi, true);
      }
      if (st.keyCount + staged.length >= LOAD_LIMIT) {
        deferred.push({ res: item.res, code: 507, body: { error: 'storage full' } });
        continue;
      }
      const n = st.last + staged.length + 1;
      const rec: Record<string, unknown> = { n, op: item.op, id: item.id, k: item.k, r: item.r };
      if (item.op === 'put') rec.data = item.data;
      const line = Buffer.from(JSON.stringify(rec) + '\n', 'utf8');
      let off = 0;
      while (off < line.length) {
        const w = fs.writeSync(st.fd, line, off, line.length - off, pos + off);
        if (w <= 0) throw new Error('short write');
        off += w;
      }
      staged.push({ item, n, offset: pos, len: line.length });
      batchKeys.set(item.hk, { hr: item.hr, n });
      pos += line.length;
    }
    if (staged.length > 0) fs.fsyncSync(st.fd);
    committed = true;
    for (const s of staged) {
      offPush(st, s.offset);
      st.last = s.n;
      st.cleanLen = s.offset + s.len;
    }
  } catch (err) {
    // Nothing of this batch is durable: roll the file back to the last
    // committed record and fail everything (reads keep working, and the next
    // batch retries the same numbers once space returns).
    if (!committed) truncateTo(st, startClean);
    const code = (err as NodeJS.ErrnoException).code;
    process.stderr.write(`feed: write failed: ${code || String(err)}\n`);
    const full = isFullCode(code);
    for (const s of staged) {
      deferred.push({ res: s.item.res, code: full ? 507 : 500, body: { error: full ? 'storage full' : 'internal error' } });
    }
    staged.length = 0;
    // the item that threw and everything after it never got an answer
    for (let i = bi; i < batch.length; i++) {
      deferred.push({ res: batch[i].res, code: full ? 507 : 500, body: { error: full ? 'storage full' : 'internal error' } });
    }
  }
  for (const d of deferred) respond(d.res, d.code, d.body);
  for (const s of staged) respond(s.item.res, 200, { n: s.n });
  if (staged.length > 0) {
    notifyWaiters(st);
    // Index and marker follow the acked log writes. If they fail (e.g. the
    // disk filled), the acked records are still true: the frozen marker makes
    // the next restart re-apply them into the index, and the in-process
    // overlay answers retries meanwhile.
    let dirty = st.idxBroken;
    for (const s of staged) {
      const it = s.item;
      try {
        idxPutKeyIfAbsent(st, it.hk, it.hr, s.n);
        idxSetPres(st, it.hi, s.n, it.op === 'put');
      } catch {
        dirty = true;
      }
      overlayPut(st, it.hk, it.hr, s.n, it.hi, it.op === 'put');
    }
    if (!dirty) {
      st.markerN = st.last;
      st.markerOff = st.cleanLen;
    }
    st.idxBroken = dirty;
    try {
      writeMeta(st);
      fs.fsyncSync(st.idxFd);
    } catch {
      /* meta can lag; worst case a restart replays the tail */
    }
  }
}

// ---------- read path ----------

// Stream the answer record by record so a page of 1000 large changes never
// becomes one huge string in memory.
function respondSince(st: Store, res: ServerResponse, n: number, limit: number): void {
  try {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.write('{"changes":[');
    const end = Math.min(st.last, n + limit);
    for (let i = n + 1; i <= end; i++) {
      if (i > n + 1) res.write(',');
      res.write(JSON.stringify(readChange(st, i)));
    }
    res.write('],"last":' + st.last + '}');
    res.end();
  } catch {
    respond(res, 500, { error: 'unreadable record' });
  }
}

function notifyWaiters(st: Store): void {
  if (st.waiters.length === 0) return;
  const keep: Waiter[] = [];
  for (const w of st.waiters) {
    if (w.n < st.last) {
      clearTimeout(w.timer);
      try {
        respondSince(st, w.res, w.n, w.limit);
      } catch {
        respond(w.res, 500, { error: 'internal error' });
      }
    } else {
      keep.push(w);
    }
  }
  st.waiters = keep;
}

function removeWaiter(st: Store, w: Waiter): void {
  const i = st.waiters.indexOf(w);
  if (i >= 0) st.waiters.splice(i, 1);
}

const UINT = /^\d+$/;

function handleSince(st: Store, res: ServerResponse, u: URL): void {
  const nS = u.searchParams.get('n');
  if (nS === null || !UINT.test(nS)) return respond(res, 400, { error: 'n is required and must be a non-negative integer' });
  const n = Number(nS);
  let limit = 100;
  const limS = u.searchParams.get('limit');
  if (limS !== null) {
    if (!UINT.test(limS)) return respond(res, 400, { error: 'bad limit' });
    limit = Number(limS);
    if (limit < 1 || limit > 1000) return respond(res, 400, { error: 'limit out of range' });
  }
  let waitMs = 0;
  const wS = u.searchParams.get('wait_ms');
  if (wS !== null) {
    if (!UINT.test(wS)) return respond(res, 400, { error: 'bad wait_ms' });
    waitMs = Number(wS);
    if (waitMs > 30000) return respond(res, 400, { error: 'wait_ms out of range' });
  }
  if (n > st.last) return respond(res, 410, { error: 'n above the end of the feed' });
  if (n < st.last) return respondSince(st, res, n, limit);
  if (waitMs === 0) return respondSince(st, res, n, limit);
  const w: Waiter = {
    n,
    limit,
    res,
    timer: setTimeout(() => {
      removeWaiter(st, w);
      try {
        respondSince(st, res, n, limit);
      } catch {
        respond(res, 500, { error: 'internal error' });
      }
    }, waitMs),
  };
  res.on('close', () => {
    clearTimeout(w.timer);
    removeWaiter(st, w);
  });
  st.waiters.push(w);
}

function readBody(req: IncomingMessage): Promise<Buffer | 'big' | 'err'> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    let size = 0;
    let done = false;
    req.on('data', (c: Buffer) => {
      if (done) return;
      size += c.length;
      if (size > MAX_BODY) {
        done = true;
        resolve('big');
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      if (!done) {
        done = true;
        resolve(Buffer.concat(chunks));
      }
    });
    req.on('error', () => {
      if (!done) {
        done = true;
        resolve('err');
      }
    });
  });
}

async function handle(st: Store, req: IncomingMessage, res: ServerResponse): Promise<void> {
  try {
    let u: URL;
    try {
      u = new URL(req.url ?? '/', 'http://127.0.0.1');
    } catch {
      return respond(res, 400, { error: 'bad url' });
    }
    const p = u.pathname;
    const method = req.method ?? 'GET';
    if (p !== '/put' && p !== '/remove' && p !== '/since') {
      return respond(res, 404, { error: 'not found' });
    }
    if (method !== (p === '/since' ? 'GET' : 'POST')) {
      return respond(res, 405, { error: 'method not allowed' });
    }
    if (p === '/since') return handleSince(st, res, u);

    const body = await readBody(req);
    if (body === 'big') return respond(res, 413, { error: 'request body too large' });
    if (body === 'err') return respond(res, 400, { error: 'unreadable body' });
    let j: any;
    try {
      j = JSON.parse(body.toString('utf8'));
    } catch {
      return respond(res, 400, { error: 'invalid json' });
    }
    if (j === null || typeof j !== 'object' || Array.isArray(j)) {
      return respond(res, 400, { error: 'body must be an object' });
    }
    const id = j.id;
    const key = j.key;
    if (typeof id !== 'string' || id.length < 1 || id.length > MAX_STR) {
      return respond(res, 400, { error: 'bad id' });
    }
    if (typeof key !== 'string' || key.length < 1 || key.length > MAX_STR) {
      return respond(res, 400, { error: 'bad key' });
    }
    let data: string | undefined;
    if (p === '/put') {
      if (typeof j.data !== 'string') return respond(res, 400, { error: 'bad data' });
      if (j.data.length > MAX_DATA) return respond(res, 413, { error: 'data too long' });
      data = j.data;
    }
    // k and r identify the key and the exact request; they go into the log,
    // so they must be stable forever. The identity string is length-prefixed
    // so different (id, key, data) splits cannot collide.
    const k = digestHex('key\n' + key);
    const r = digestHex(
      p +
        '\n' +
        id.length +
        ':' +
        id +
        '\n' +
        key.length +
        ':' +
        key +
        '\n' +
        (data === undefined ? '\u0000-' : '\u0000' + data.length + ':' + data)
    );
    st.pending.push({
      op: p === '/put' ? 'put' : 'remove',
      id,
      data,
      k,
      r,
      hk: fnv52(k),
      hr: fnv52(r),
      hi: fnv52(id),
      res,
    });
    scheduleDrain(st);
  } catch {
    respond(res, 500, { error: 'internal error' });
  }
}

// ---------- server ----------

let sigxfszHandled = false;

export function start(opts: { dataDir: string; port?: number; host?: string }): Promise<Started> {
  if (!sigxfszHandled) {
    sigxfszHandled = true;
    // With a file-size rlimit, writes past the limit raise SIGXFSZ (whose
    // default action kills the process) and then fail with EFBIG. Stay alive
    // so the failure surfaces as a retryable 507, like a full disk.
    try {
      process.on('SIGXFSZ', () => {});
    } catch {
      /* ignore */
    }
  }
  const st = openStore(opts.dataDir);
  const host = opts.host ?? '127.0.0.1';
  const server = http.createServer((req, res) => {
    void handle(st, req, res);
  });
  return new Promise<Started>((resolve, reject) => {
    server.once('error', (err) => {
      try {
        fs.closeSync(st.fd);
      } catch {
        /* ignore */
      }
      try {
        fs.closeSync(st.idxFd);
      } catch {
        /* ignore */
      }
      reject(err);
    });
    server.listen(opts.port ?? 0, host, () => {
      const a = server.address();
      const port = typeof a === 'object' && a !== null ? a.port : opts.port ?? 0;
      resolve({
        port,
        close: async () => {
          for (const w of st.waiters) clearTimeout(w.timer);
          st.waiters = [];
          server.closeAllConnections?.();
          await new Promise<void>((r) => server.close(() => r()));
          try {
            fs.closeSync(st.fd);
          } catch {
            /* ignore */
          }
          try {
            fs.closeSync(st.idxFd);
          } catch {
            /* ignore */
          }
        },
      });
    });
  });
}

const argv1 = process.argv[1];
const isMain = argv1 !== undefined && path.resolve(argv1) === fileURLToPath(import.meta.url);
if (isMain) {
  const port = Number(process.env.PORT) > 0 ? Number(process.env.PORT) : 3000;
  const dataDir = process.env.DATA_DIR !== undefined && process.env.DATA_DIR.length > 0 ? process.env.DATA_DIR : '.';
  start({ dataDir, port }).then(
    (s) => {
      console.log(`feed-ts listening on 127.0.0.1:${s.port}, data dir ${dataDir}`);
    },
    (err) => {
      console.error('failed to start:', err);
      process.exit(1);
    }
  );
}
