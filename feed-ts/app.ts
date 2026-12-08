'use strict';

// Change feed HTTP service.
//
// One append-only log of numbered changes lives in $DATA_DIR/feed.log. The
// sequence number of a record is its position in the log (1-based), so numbers
// start at 1, rise by exactly 1 and never gap. A change is returned 200 only
// after its record has been fsynced, so an answered change is durable. On
// restart the log is replayed and a torn tail (bad length/crc) is truncated.

const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const crypto = require('node:crypto');

const LOG_NAME = 'feed.log';
const HEADER_SIZE = 8;
const MAGIC = 0x464c4731; // 'FLG1'
const VERSION = 1;
const MAX_KEY = 200;
const MAX_ID = 200;
const MAX_DATA = 32768;
const MAX_PAYLOAD = 40000; // a valid payload is <= ~33000 bytes

// ---- crc32 (IEEE) ----
const _CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    t[n] = c >>> 0;
  }
  return t;
})();
function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = _CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

// sha256 truncated to two unsigned 32-bit halves, used as a 64-bit key.
function keyHashOf(buf) {
  const d = crypto.createHash('sha256').update(buf).digest();
  return { lo: d.readUInt32LE(0) >>> 0, hi: d.readUInt32LE(4) >>> 0 };
}

// ---- 64-bit open-addressing dedup table (permanent, no deletions) ----
class KeyTable {
  constructor() { this.reset(1 << 12); }
  reset(cap) {
    this.cap = cap;
    this.size = 0;
    this.khLo = new Uint32Array(cap);
    this.khHi = new Uint32Array(cap);
    this.shLo = new Uint32Array(cap);
    this.shHi = new Uint32Array(cap);
    this.n = new Uint32Array(cap);
    this.full = new Uint8Array(cap);
  }
  _pos(kLo, kHi) { return (((kLo * 2654435761) ^ (kHi * 40503)) >>> 0) & (this.cap - 1); }
  _ins(kLo, kHi, sLo, sHi, nv) {
    let p = this._pos(kLo, kHi);
    while (this.full[p]) {
      if (this.khLo[p] === kLo && this.khHi[p] === kHi) {
        this.shLo[p] = sLo; this.shHi[p] = sHi; this.n[p] = nv; return;
      }
      p = (p + 1) & (this.cap - 1);
    }
    this.full[p] = 1;
    this.khLo[p] = kLo; this.khHi[p] = kHi;
    this.shLo[p] = sLo; this.shHi[p] = sHi;
    this.n[p] = nv;
    this.size++;
  }
  _grow() {
    const nc = this.cap * 2;
    const oh = this.khLo, ooh = this.khHi, osh = this.shLo, oosh = this.shHi, on = this.n, of = this.full;
    this.reset(nc);
    for (let i = 0; i < of.length; i++) { if (!of[i]) continue; this._ins(oh[i], ooh[i], osh[i], oosh[i], on[i]); }
  }
  set(kLo, kHi, sLo, sHi, nv) {
    if (this.size + 1 > this.cap * 0.75) this._grow();
    this._ins(kLo, kHi, sLo, sHi, nv);
  }
  probe(kLo, kHi, sLo, sHi) {
    let p = this._pos(kLo, kHi);
    while (this.full[p]) {
      if (this.khLo[p] === kLo && this.khHi[p] === kHi) {
        return (this.shLo[p] === sLo && this.shHi[p] === sHi) ? this.n[p] : -2;
      }
      p = (p + 1) & (this.cap - 1);
    }
    return -1;
  }
}

// ---- present set (supports deletion so ids can be removed and re-added) ----
class PresentTable {
  constructor() { this.reset(1 << 12); }
  reset(cap) {
    this.cap = cap;
    this.size = 0;
    this.del = 0;
    this.idLo = new Uint32Array(cap);
    this.idHi = new Uint32Array(cap);
    this.state = new Uint8Array(cap); // 0 empty, 1 set, 2 tombstone
  }
  _pos(kLo, kHi) { return (((kLo * 2654435761) ^ (kHi * 40503)) >>> 0) & (this.cap - 1); }
  has(kLo, kHi) {
    let p = this._pos(kLo, kHi);
    while (this.state[p] !== 0) {
      if (this.state[p] === 1 && this.idLo[p] === kLo && this.idHi[p] === kHi) return true;
      p = (p + 1) & (this.cap - 1);
    }
    return false;
  }
  add(kLo, kHi) {
    if ((this.size + 1 + this.del) + 1 > this.cap * 0.75) this._grow();
    let p = this._pos(kLo, kHi);
    while (this.state[p] !== 0) {
      if (this.state[p] === 1 && this.idLo[p] === kLo && this.idHi[p] === kHi) return;
      p = (p + 1) & (this.cap - 1);
    }
    this.state[p] = 1;
    this.idLo[p] = kLo;
    this.idHi[p] = kHi;
    this.size++;
  }
  remove(kLo, kHi) {
    let p = this._pos(kLo, kHi);
    while (this.state[p] !== 0) {
      if (this.state[p] === 1 && this.idLo[p] === kLo && this.idHi[p] === kHi) {
        this.state[p] = 2;
        this.del++;
        this.size--;
        return;
      }
      p = (p + 1) & (this.cap - 1);
    }
  }
  _grow() {
    const nc = this.cap * 2;
    const oi = this.idLo, oih = this.idHi, os = this.state;
    this.reset(nc);
    for (let i = 0; i < os.length; i++) {
      if (os[i] === 1) {
        let p = this._pos(oi[i], oih[i]);
        while (this.state[p] !== 0) p = (p + 1) & (this.cap - 1);
        this.state[p] = 1;
        this.idLo[p] = oi[i];
        this.idHi[p] = oih[i];
        this.size++;
      }
    }
  }
}

// ---- global state ----
let logFile = '';
const state = {
  offsets: new Uint32Array(4096),
  offsetsLen: 0,
  committedEnd: HEADER_SIZE,
  keyTable: new KeyTable(),
  present: new PresentTable(),
  waiters: new Set(),
  appendFd: -1,
  readFd: -1,
};

function pushOffset(off) {
  if (state.offsetsLen === state.offsets.length) {
    const ng = new Uint32Array(state.offsets.length * 2);
    ng.set(state.offsets, 0);
    state.offsets = ng;
  }
  state.offsets[state.offsetsLen++] = off;
}

function writeHeader(fd) {
  const h = Buffer.alloc(HEADER_SIZE);
  h.writeUInt32LE(MAGIC, 0);
  h.writeUInt32LE(VERSION, 4);
  fs.writeSync(fd, h, 0, HEADER_SIZE, 0);
  fs.fsyncSync(fd);
}

function rebuild() {
  const st = fs.fstatSync(state.readFd);
  if (st.size < HEADER_SIZE) {
    fs.ftruncateSync(state.readFd, 0);
    writeHeader(state.readFd);
    return;
  }
  const hdr = Buffer.alloc(HEADER_SIZE);
  const n = fs.readSync(state.readFd, hdr, 0, HEADER_SIZE, 0);
  if (n < HEADER_SIZE || hdr.readUInt32LE(0) !== MAGIC) {
    fs.ftruncateSync(state.readFd, 0);
    writeHeader(state.readFd);
    return;
  }
  let filePos = HEADER_SIZE;
  let committedEndCur = HEADER_SIZE;
  let recNo = 0;
  let carry = Buffer.alloc(0);
  let carryAbs = HEADER_SIZE;
  const CH = 1 << 20;
  while (filePos < st.size) {
    const want = Math.min(CH, st.size - filePos);
    const chunk = Buffer.alloc(want);
    fs.readSync(state.readFd, chunk, 0, want, filePos);
    filePos += want;
    let data;
    let baseAbs;
    if (carry.length) { data = Buffer.concat([carry, chunk]); baseAbs = carryAbs; }
    else { data = chunk; baseAbs = filePos - want; }
    let i = 0;
    let torn = false;
    while (i + 4 <= data.length) {
      const len = data.readUInt32LE(i);
      if (len > MAX_PAYLOAD) { torn = true; break; }
      const recTotal = 4 + len + 4;
      if (i + recTotal > data.length) { carry = data.subarray(i); carryAbs = baseAbs + i; break; }
      const crcStored = data.readUInt32LE(i + 4 + len);
      const crcCalc = crc32(data.subarray(i + 4, i + 4 + len));
      if (crcStored !== crcCalc) { torn = true; break; }
      const payload = data.subarray(i + 4, i + 4 + len);
      const idLen = payload.readUInt16LE(1);
      const dataLen = payload.readUInt16LE(3);
      const op = payload[0];
      const kLo = payload.readUInt32LE(5);
      const kHi = payload.readUInt32LE(9);
      const sLo = payload.readUInt32LE(13);
      const sHi = payload.readUInt32LE(17);
      state.keyTable.set(kLo, kHi, sLo, sHi, ++recNo);
      if (op === 0) {
        const id = payload.toString('utf8', 21, 21 + idLen);
        const idh = keyHashOf(Buffer.from(id, 'utf8'));
        state.present.add(idh.lo, idh.hi);
      }
      committedEndCur = baseAbs + i + recTotal;
      pushOffset(baseAbs + i);
      i += recTotal;
    }
    if (torn) break;
    if (!carry.length) { /* nothing pending */ }
  }
  if (committedEndCur !== st.size) {
    fs.ftruncateSync(state.readFd, committedEndCur);
    fs.fsyncSync(state.readFd);
  }
  state.committedEnd = committedEndCur;
}

function appendFsync(framed) {
  return new Promise((resolve, reject) => {
    let pos = 0;
    const writeNext = () => {
      fs.write(state.appendFd, framed, pos, framed.length - pos, -1, (err, written) => {
        if (err) return reject(err);
        pos += written || 0;
        if (pos < framed.length) return writeNext();
        fs.fsync(state.appendFd, (err) => (err ? reject(err) : resolve()));
      });
    };
    writeNext();
  });
}

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(body);
}

function readBody(req, cap) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let big = false;
    req.on('data', (c) => {
      if (big) return;
      size += c.length;
      if (size > cap) { big = true; reject(Object.assign(new Error('too big'), { code: 'TOOBIG' })); return; }
      chunks.push(c);
    });
    req.on('end', () => { if (big) return; resolve(Buffer.concat(chunks)); });
    req.on('error', reject);
  });
}

function parseObject(buf) {
  let body;
  try { body = JSON.parse(buf.toString('utf8')); }
  catch { return null; }
  if (typeof body !== 'object' || body === null || Array.isArray(body)) return null;
  return body;
}

function strField(v, max) {
  return typeof v === 'string' && v.length >= 1 && v.length <= max;
}

// ---- dedup table probe + commit, serialized ----
let writeTail = Promise.resolve();
function runExclusive(fn) {
  const result = writeTail.then(fn, fn);
  writeTail = result.then(() => {}, () => {});
  return result;
}

async function commitChange(op, id, data, kh, ch) {
  const idBuf = Buffer.from(id, 'utf8');
  const dataBuf = Buffer.from(data, 'utf8');
  const payload = Buffer.alloc(21 + idBuf.length + dataBuf.length);
  let o = 0;
  payload[o++] = op;
  payload.writeUInt16LE(idBuf.length, o); o += 2;
  payload.writeUInt16LE(dataBuf.length, o); o += 2;
  payload.writeUInt32LE(kh.lo, o); o += 4;
  payload.writeUInt32LE(kh.hi, o); o += 4;
  payload.writeUInt32LE(ch.lo, o); o += 4;
  payload.writeUInt32LE(ch.hi, o); o += 4;
  idBuf.copy(payload, o); o += idBuf.length;
  dataBuf.copy(payload, o); o += dataBuf.length;
  const framed = Buffer.alloc(4 + payload.length + 4);
  framed.writeUInt32LE(payload.length, 0);
  payload.copy(framed, 4);
  framed.writeUInt32LE(crc32(payload), 4 + payload.length);
  await appendFsync(framed);
  const startOff = state.committedEnd;
  pushOffset(startOff);
  state.committedEnd = startOff + framed.length;
  state.keyTable.set(kh.lo, kh.hi, ch.lo, ch.hi, state.offsetsLen);
  return state.offsetsLen;
}

function contentHash(op, id, data) {
  const h = crypto.createHash('sha256');
  h.update(Buffer.from([op]));
  h.update(Buffer.from(id, 'utf8'));
  if (op === 0) h.update(Buffer.from(data, 'utf8'));
  const d = h.digest();
  return { lo: d.readUInt32LE(0) >>> 0, hi: d.readUInt32LE(4) >>> 0 };
}

function keyHash(buf) { return keyHashOf(buf); }

async function handlePut(req, res) {
  const buf = await readBody(req, 1 << 20);
  if (buf.length === 0) return sendJson(res, 400, { error: 'empty body' });
  const body = parseObject(buf);
  if (!body) return sendJson(res, 400, { error: 'bad body' });
  const id = body.id, data = body.data, key = body.key;
  if (!strField(id, MAX_ID)) return sendJson(res, 400, { error: 'bad id' });
  if (!strField(key, MAX_KEY)) return sendJson(res, 400, { error: 'bad key' });
  if (typeof data !== 'string') return sendJson(res, 400, { error: 'bad data' });
  if (data.length > MAX_DATA) return sendJson(res, 413, { error: 'data too large' });
  const kh = keyHash(Buffer.from(key, 'utf8'));
  const ch = contentHash(0, id, data);
  try {
    const idh = keyHashOf(Buffer.from(id, 'utf8'));
    const n = await runExclusive(async () => {
      const r = state.keyTable.probe(kh.lo, kh.hi, ch.lo, ch.hi);
      if (r === -2) return { s: 409, n: 0 };
      if (r >= 0) return { s: 200, n: r };
      const nn = await commitChange(0, id, data, kh, ch);
      state.present.add(idh.lo, idh.hi);
      return { s: 200, n: nn };
    });
    return sendJson(res, n.s, n.s === 200 ? { n: n.n } : { error: 'conflict' });
  } catch (e) {
    if (e && e.code === 'ENOSPC') return sendJson(res, 507, { error: 'disk full' });
    return sendJson(res, 500, { error: 'internal' });
  }
}

async function handleRemove(req, res) {
  const buf = await readBody(req, 1 << 16);
  if (buf.length === 0) return sendJson(res, 400, { error: 'empty body' });
  const body = parseObject(buf);
  if (!body) return sendJson(res, 400, { error: 'bad body' });
  const id = body.id, key = body.key;
  if (!strField(id, MAX_ID)) return sendJson(res, 400, { error: 'bad id' });
  if (!strField(key, MAX_KEY)) return sendJson(res, 400, { error: 'bad key' });
  const kh = keyHash(Buffer.from(key, 'utf8'));
  const ch = contentHash(1, id);
  try {
    const idh = keyHashOf(Buffer.from(id, 'utf8'));
    const n = await runExclusive(async () => {
      const r = state.keyTable.probe(kh.lo, kh.hi, ch.lo, ch.hi);
      if (r === -2) return { s: 409, n: 0 };
      if (r >= 0) return { s: 200, n: r };
      if (!state.present.has(idh.lo, idh.hi)) return { s: 404, n: 0 };
      const nn = await commitChange(1, id, '', kh, ch);
      state.present.remove(idh.lo, idh.hi);
      return { s: 200, n: nn };
    });
    const errMap = { 409: 'conflict', 404: 'not found' };
    return sendJson(res, n.s, n.s === 200 ? { n: n.n } : { error: errMap[n.s] || 'error' });
  } catch (e) {
    if (e && e.code === 'ENOSPC') return sendJson(res, 507, { error: 'disk full' });
    return sendJson(res, 500, { error: 'internal' });
  }
}

function sinceQuery(n, limit, waitMs) {
  return new Promise((resolve) => {
    const deadline = Date.now() + waitMs;
    let timer = null;
    let done = false;
    const cleanup = () => {
      state.waiters.delete(check);
      if (timer) clearTimeout(timer);
    };
    const check = () => {
      if (done) return;
      const last = state.offsetsLen;
      if (last > n) { done = true; cleanup(); resolve(readChanges(n, limit, last)); return; }
      const remaining = deadline - Date.now();
      if (waitMs <= 0 || remaining <= 0) { done = true; cleanup(); resolve({ changes: [], last: state.offsetsLen }); return; }
      timer = setTimeout(check, Math.min(25, remaining));
    };
    state.waiters.add(check);
    timer = setTimeout(check, 25);
  });
}

function wakeWaiters() {
  const snapshot = [...state.waiters];
  for (const w of snapshot) w();
}

function readChanges(fromN, limit, last) {
  const changes = [];
  if (fromN >= last) return { changes, last };
  const startByte = state.offsets[fromN];
  const byteLen = state.committedEnd - startByte;
  const buf = byteLen > 0 ? Buffer.allocUnsafe(byteLen) : Buffer.alloc(0);
  fs.readSync(state.readFd, buf, 0, byteLen, startByte);
  let i = 0;
  let n = fromN;
  while (changes.length < limit && i + 4 <= buf.length) {
    const len = buf.readUInt32LE(i);
    if (len > MAX_PAYLOAD) break;
    const recTotal = 4 + len + 4;
    if (i + recTotal > buf.length) break;
    const payload = buf.subarray(i + 4, i + 4 + len);
    n++;
    const idLen = payload.readUInt16LE(1);
    const dataLen = payload.readUInt16LE(3);
    const op = payload[0];
    const id = payload.toString('utf8', 21, 21 + idLen);
    if (op === 0) {
      const ds = payload.toString('utf8', 21 + idLen, 21 + idLen + dataLen);
      changes.push({ n, id, op: 'put', data: ds });
    } else {
      changes.push({ n, id, op: 'remove' });
    }
    i += recTotal;
  }
  return { changes, last };
}

function handleSince(u, res) {
  const nRaw = u.searchParams.get('n');
  if (nRaw === null || nRaw === '') return sendJson(res, 400, { error: 'n required' });
  const n = Number(nRaw);
  if (!Number.isInteger(n) || n < 0) return sendJson(res, 400, { error: 'bad n' });
  let limit = 100;
  const limRaw = u.searchParams.get('limit');
  if (limRaw !== null && limRaw !== '') {
    limit = Number(limRaw);
    if (!Number.isInteger(limit) || limit < 1 || limit > 1000) return sendJson(res, 400, { error: 'bad limit' });
  }
  let waitMs = 0;
  const wRaw = u.searchParams.get('wait_ms');
  if (wRaw !== null && wRaw !== '') {
    waitMs = Number(wRaw);
    if (!Number.isInteger(waitMs) || waitMs < 0 || waitMs > 30000) return sendJson(res, 400, { error: 'bad wait_ms' });
  }
  if (n > state.offsetsLen) return sendJson(res, 410, { error: 'gone' });
  sinceQuery(n, limit, waitMs).then((r) => sendJson(res, 200, r));
}

function start({ port = 0, dataDir, host = '127.0.0.1' } = {}) {
  state.offsetsLen = 0;
  state.committedEnd = HEADER_SIZE;
  state.keyTable = new KeyTable();
  state.present = new PresentTable();
  state.offsets = new Uint32Array(4096);

  logFile = path.join(dataDir, LOG_NAME);
  state.appendFd = fs.openSync(logFile, 'a');
  const st = fs.fstatSync(state.appendFd);
  if (st.size === 0) writeHeader(state.appendFd);
  state.readFd = fs.openSync(logFile, 'r');
  rebuild();

  const server = http.createServer((req, res) => {
    let u;
    try { u = new URL(req.url, 'http://localhost'); }
    catch { return sendJson(res, 400, { error: 'bad url' }); }
    let p = u.pathname;
    if (p.length > 1) p = p.replace(/\/+$/, '');
    (async () => {
      try {
        if (p === '/put') {
          if (req.method !== 'POST') return sendJson(res, 405, { error: 'method not allowed' });
          return await handlePut(req, res);
        }
        if (p === '/remove') {
          if (req.method !== 'POST') return sendJson(res, 405, { error: 'method not allowed' });
          return await handleRemove(req, res);
        }
        if (p === '/since') {
          if (req.method !== 'GET') return sendJson(res, 405, { error: 'method not allowed' });
          return handleSince(u, res);
        }
        return sendJson(res, 404, { error: 'not found' });
      } catch (e) {
        return sendJson(res, 500, { error: 'internal' });
      }
    })();
  });
  server.on('error', (err) => { process.stderr.write('SERVER ERROR ' + err.message + '\n'); });
  server.listen(port, host, () => {
    const addr = server.address();
    process.stderr.write('LISTENING ' + addr.port + '\n');
  });
  return { server };
}

if (require.main === module) {
  const port = parseInt(process.env.PORT || '8080', 10);
  const dataDir = process.env.DATA_DIR;
  if (!dataDir) { process.stderr.write('DATA_DIR is required\n'); process.exit(1); }
  start({ port, dataDir });
}

module.exports = { start };
