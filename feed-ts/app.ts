import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';

const DATA_DIR = process.env.DATA_DIR ? path.resolve(process.env.DATA_DIR) : '';
const PORT = Number(process.env.PORT);

if (!DATA_DIR) {
  console.error('DATA_DIR is required');
  process.exit(1);
}
if (!Number.isInteger(PORT) || PORT < 1 || PORT > 65535) {
  console.error('PORT must be an integer between 1 and 65535');
  process.exit(1);
}

const DB_PATH = path.join(DATA_DIR, 'feed.sqlite');
const MAX_BODY = 512 * 1024;
const MAX_ID = 200;
const MAX_KEY = 200;
const MAX_DATA = 32768;
const MAX_LIMIT = 1000;
const DEFAULT_LIMIT = 100;
const MAX_WAIT_MS = 30000;
const CHECKPOINT_EVERY = 64;

let db = null;
let stmts = null;
let dirSynced = false;
let commitCount = 0;
let checkpointQueued = false;
const waiters = new Set();

class BodyTooLarge extends Error {}

function isFullError(err) {
  if (!err) return false;
  const code = typeof err.errcode === 'number' ? err.errcode : (typeof err.code === 'number' ? err.code : 0);
  if ((code & 0xff) === 13) return true;
  const text = String(err.message || '') + ' ' + String(err.errstr || '');
  return /SQLITE_FULL|database or disk is full|disk full|ENOSPC|no space left|EDQUOT|EFBIG|quota exceeded|file too large/i.test(text);
}

function fsyncDir() {
  try {
    const fd = fs.openSync(DATA_DIR, 'r');
    try {
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    return true;
  } catch {
    return false;
  }
}

function diskHasSpace() {
  try {
    const stats = fs.statfsSync(DATA_DIR);
    if (typeof stats.bavail === 'bigint') return stats.bavail > 0n;
    if (typeof stats.bavail === 'number') return stats.bavail > 0;
    return true;
  } catch {
    return true;
  }
}

function openDb() {
  const database = new DatabaseSync(DB_PATH);
  try {
    database.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = FULL;
      PRAGMA fullfsync = ON;
      PRAGMA checkpoint_fullfsync = ON;
      PRAGMA temp_store = MEMORY;
      PRAGMA cache_size = -8192;
      PRAGMA mmap_size = 0;
      PRAGMA busy_timeout = 10000;
      PRAGMA wal_autocheckpoint = 0;
      PRAGMA journal_size_limit = 16777216;
      PRAGMA locking_mode = NORMAL;
      PRAGMA foreign_keys = OFF;
      PRAGMA secure_delete = OFF;
    `);
    database.exec(`
      CREATE TABLE IF NOT EXISTS changes (
        n INTEGER PRIMARY KEY,
        idj TEXT NOT NULL,
        op TEXT NOT NULL,
        dataj TEXT
      );
      CREATE TABLE IF NOT EXISTS present (
        idj TEXT PRIMARY KEY
      ) WITHOUT ROWID;
      CREATE TABLE IF NOT EXISTS idem (
        keyj TEXT PRIMARY KEY,
        reqhash TEXT NOT NULL,
        n INTEGER NOT NULL
      ) WITHOUT ROWID;
    `);
    const prepared = {
      last: database.prepare('SELECT n AS last FROM changes ORDER BY n DESC LIMIT 1'),
      getRow: database.prepare('SELECT n, idj, op, dataj FROM changes WHERE n > ? AND n <= ? ORDER BY n LIMIT 1'),
      insChange: database.prepare('INSERT INTO changes(n, idj, op, dataj) VALUES (?, ?, ?, ?)'),
      insPresent: database.prepare('INSERT OR IGNORE INTO present(idj) VALUES (?)'),
      hasPresent: database.prepare('SELECT 1 AS x FROM present WHERE idj = ?'),
      delPresent: database.prepare('DELETE FROM present WHERE idj = ?'),
      getIdem: database.prepare('SELECT reqhash, n FROM idem WHERE keyj = ?'),
      insIdem: database.prepare('INSERT INTO idem(keyj, reqhash, n) VALUES (?, ?, ?)'),
    };
    db = database;
    stmts = prepared;
    dirSynced = false;
  } catch (err) {
    try {
      database.close();
    } catch {
      // Nothing useful can be done here.
    }
    throw err;
  }
}

function resetDb() {
  const old = db;
  db = null;
  stmts = null;
  try {
    if (old) old.close();
  } catch {
    // Ignore; reopen below.
  }
  try {
    openDb();
    return true;
  } catch {
    return false;
  }
}

function ensureDb() {
  if (db && stmts) return true;
  try {
    openDb();
    return true;
  } catch {
    return false;
  }
}

function scheduleCheckpoint() {
  if (checkpointQueued) return;
  checkpointQueued = true;
  setImmediate(() => {
    checkpointQueued = false;
    try {
      if (db) db.exec('PRAGMA wal_checkpoint(PASSIVE)');
    } catch {
      // A checkpoint is an optimisation; WAL replay remains correct without it.
    }
  });
}

function afterCommit() {
  if (!dirSynced) {
    fsyncDir();
    dirSynced = true;
  }
  commitCount++;
  if (commitCount % CHECKPOINT_EVERY === 0) scheduleCheckpoint();
}

function notifyWaiters(last) {
  if (waiters.size === 0) return;
  for (const waiter of Array.from(waiters)) {
    if (waiter.n < last) waiter.finish();
  }
}

function getLast() {
  const row = stmts.last.get();
  return row ? Number(row.last) : 0;
}

function requestHash(op, id, data) {
  const value = op === 'put' ? ['put', id, data] : ['remove', id];
  return createHash('sha256').update(JSON.stringify(value), 'utf8').digest('hex');
}

function runWrite(fn) {
  if (!ensureDb()) return { kind: 'down' };
  try {
    db.exec('BEGIN IMMEDIATE');
  } catch (err) {
    if (isFullError(err)) return { kind: 'full' };
    throw err;
  }

  let result;
  try {
    result = fn();
  } catch (err) {
    try {
      db.exec('ROLLBACK');
    } catch {
      resetDb();
    }
    if (isFullError(err)) return { kind: 'full' };
    throw err;
  }

  if (result.kind === 'commit') {
    try {
      db.exec('COMMIT');
    } catch (err) {
      try {
        db.exec('ROLLBACK');
      } catch {
        resetDb();
      }
      if (isFullError(err)) return { kind: 'full' };
      throw err;
    }
    afterCommit();
    return result;
  }

  try {
    db.exec('ROLLBACK');
  } catch {
    resetDb();
  }
  return result;
}

function readBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    let size = 0;
    let tooLarge = false;
    const chunks = [];

    req.on('data', (chunk) => {
      if (tooLarge) return;
      size += chunk.length;
      if (size > maxBytes) {
        tooLarge = true;
        chunks.length = 0;
        reject(new BodyTooLarge());
        req.resume();
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (!tooLarge) resolve(Buffer.concat(chunks).toString('utf8'));
    });

    req.on('error', (err) => {
      if (!tooLarge) reject(err);
    });

    req.on('aborted', () => {
      if (!tooLarge) reject(new Error('request aborted'));
    });
  });
}

function sendJson(res, status, value) {
  if (res.destroyed || res.writableEnded) return;
  const body = JSON.stringify(value);
  try {
    res.writeHead(status, {
      'content-type': 'application/json; charset=utf-8',
      'content-length': Buffer.byteLength(body),
      'cache-control': 'no-store',
    });
    res.end(body);
  } catch {
    try {
      res.destroy();
    } catch {
      // Client is already gone.
    }
  }
}

function writeChunk(res, text) {
  return new Promise((resolve) => {
    if (res.destroyed || res.writableEnded) {
      resolve(false);
      return;
    }
    let ok;
    try {
      ok = res.write(text);
    } catch {
      try {
        res.destroy();
      } catch {
        // Client is already gone.
      }
      resolve(false);
      return;
    }
    if (ok) {
      resolve(true);
      return;
    }

    let done = false;
    const finish = (value) => {
      if (done) return;
      done = true;
      res.off('drain', onDrain);
      res.off('close', onClose);
      res.off('error', onError);
      resolve(value);
    };
    const onDrain = () => finish(true);
    const onClose = () => finish(false);
    const onError = () => finish(false);

    res.once('drain', onDrain);
    res.once('close', onClose);
    res.once('error', onError);
  });
}

function waitForChange(n, ms, res) {
  return new Promise((resolve) => {
    let done = false;
    let timer = null;

    const finish = () => {
      if (done) return;
      done = true;
      if (timer !== null) clearTimeout(timer);
      waiters.delete(waiter);
      res.off('close', onClose);
      resolve();
    };

    const onClose = () => finish();
    const waiter = { n, finish };

    if (res.destroyed) {
      finish();
      return;
    }

    waiters.add(waiter);
    timer = setTimeout(finish, ms);
    res.once('close', onClose);
  });
}

function parseBounded(raw, fallback, min, max) {
  if (raw === null) return fallback;
  if (!/^\d+$/.test(raw)) return null;
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < min || value > max) return null;
  return value;
}

async function streamSince(res, n, count, last) {
  if (res.destroyed || res.writableEnded) return;
  try {
    res.writeHead(200, {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
    });
  } catch {
    return;
  }

  if (!(await writeChunk(res, '{"changes":['))) return;

  let cursor = n;
  let first = true;
  for (let i = 0; i < count; i++) {
    if (!ensureDb()) {
      try {
        res.destroy();
      } catch {
        // Client is already gone.
      }
      return;
    }
    const row = stmts.getRow.get(cursor, last);
    if (!row) break;

    let piece = first ? '' : ',';
    first = false;
    piece += '{"n":' + row.n + ',"id":' + row.idj + ',"op":"' + row.op + '"';
    if (row.op === 'put') piece += ',"data":' + row.dataj;
    piece += '}';

    if (!(await writeChunk(res, piece))) return;
    cursor = row.n;

    if ((i & 31) === 31) {
      await new Promise((resolve) => setImmediate(resolve));
    }
  }

  if (await writeChunk(res, '],"last":' + last + '}')) {
    try {
      res.end();
    } catch {
      // Client is already gone.
    }
  }
}

function respondWrite(res, result) {
  if (result.kind === 'commit') {
    notifyWaiters(result.n);
    sendJson(res, 200, { n: result.n });
    return;
  }
  if (result.kind === 'same') {
    sendJson(res, 200, { n: result.n });
    return;
  }
  if (result.kind === 'conflict') {
    sendJson(res, 409, { error: 'key conflict' });
    return;
  }
  if (result.kind === 'missing') {
    sendJson(res, 404, { error: 'not found' });
    return;
  }
  if (result.kind === 'full' || result.kind === 'down') {
    sendJson(res, 507, { error: 'disk full' });
    return;
  }
  sendJson(res, 500, { error: 'internal error' });
}

async function handlePut(req, res) {
  let raw;
  try {
    raw = await readBody(req, MAX_BODY);
  } catch (err) {
    if (err instanceof BodyTooLarge) {
      sendJson(res, 413, { error: 'request too large' });
    } else if (!res.destroyed && !res.writableEnded) {
      sendJson(res, 400, { error: 'bad request' });
    }
    return;
  }

  let body;
  try {
    body = JSON.parse(raw);
  } catch {
    sendJson(res, 400, { error: 'bad json' });
    return;
  }

  if (body === null || typeof body !== 'object' || Array.isArray(body)) {
    sendJson(res, 400, { error: 'bad request' });
    return;
  }

  const id = body.id;
  const key = body.key;
  const data = body.data;

  if (typeof id !== 'string' || id.length === 0 || id.length > MAX_ID) {
    sendJson(res, 400, { error: 'bad id' });
    return;
  }
  if (typeof key !== 'string' || key.length === 0 || key.length > MAX_KEY) {
    sendJson(res, 400, { error: 'bad key' });
    return;
  }
  if (typeof data !== 'string') {
    sendJson(res, 400, { error: 'bad data' });
    return;
  }
  if (data.length > MAX_DATA) {
    sendJson(res, 413, { error: 'data too large' });
    return;
  }

  const idj = JSON.stringify(id);
  const dataj = JSON.stringify(data);
  const keyj = JSON.stringify(key);
  const hash = requestHash('put', id, data);

  const result = runWrite(() => {
    const prior = stmts.getIdem.get(keyj);
    if (prior) {
      if (prior.reqhash === hash) return { kind: 'same', n: prior.n };
      return { kind: 'conflict' };
    }
    if (!diskHasSpace()) return { kind: 'full' };

    const n = getLast() + 1;
    stmts.insChange.run(n, idj, 'put', dataj);
    stmts.insPresent.run(idj);
    stmts.insIdem.run(keyj, hash, n);
    return { kind: 'commit', n };
  });

  respondWrite(res, result);
}

async function handleRemove(req, res) {
  let raw;
  try {
    raw = await readBody(req, MAX_BODY);
  } catch (err) {
    if (err instanceof BodyTooLarge) {
      sendJson(res, 413, { error: 'request too large' });
    } else if (!res.destroyed && !res.writableEnded) {
      sendJson(res, 400, { error: 'bad request' });
    }
    return;
  }

  let body;
  try {
    body = JSON.parse(raw);
  } catch {
    sendJson(res, 400, { error: 'bad json' });
    return;
  }

  if (body === null || typeof body !== 'object' || Array.isArray(body)) {
    sendJson(res, 400, { error: 'bad request' });
    return;
  }

  const id = body.id;
  const key = body.key;

  if (typeof id !== 'string' || id.length === 0 || id.length > MAX_ID) {
    sendJson(res, 400, { error: 'bad id' });
    return;
  }
  if (typeof key !== 'string' || key.length === 0 || key.length > MAX_KEY) {
    sendJson(res, 400, { error: 'bad key' });
    return;
  }

  const idj = JSON.stringify(id);
  const keyj = JSON.stringify(key);
  const hash = requestHash('remove', id, undefined);

  const result = runWrite(() => {
    const prior = stmts.getIdem.get(keyj);
    if (prior) {
      if (prior.reqhash === hash) return { kind: 'same', n: prior.n };
      return { kind: 'conflict' };
    }

    if (!stmts.hasPresent.get(idj)) return { kind: 'missing' };
    if (!diskHasSpace()) return { kind: 'full' };

    const n = getLast() + 1;
    stmts.insChange.run(n, idj, 'remove', null);
    stmts.delPresent.run(idj);
    stmts.insIdem.run(keyj, hash, n);
    return { kind: 'commit', n };
  });

  respondWrite(res, result);
}

async function handleSince(req, res, url) {
  req.resume();
  if (!ensureDb()) {
    sendJson(res, 507, { error: 'storage unavailable' });
    return;
  }

  const params = url.searchParams;
  const nRaw = params.get('n');
  if (nRaw === null || !/^\d+$/.test(nRaw)) {
    sendJson(res, 400, { error: 'bad n' });
    return;
  }

  let nBig;
  try {
    nBig = BigInt(nRaw);
  } catch {
    sendJson(res, 400, { error: 'bad n' });
    return;
  }

  const limit = parseBounded(params.get('limit'), DEFAULT_LIMIT, 1, MAX_LIMIT);
  if (limit === null) {
    sendJson(res, 400, { error: 'bad limit' });
    return;
  }

  const waitMs = parseBounded(params.get('wait_ms'), 0, 0, MAX_WAIT_MS);
  if (waitMs === null) {
    sendJson(res, 400, { error: 'bad wait_ms' });
    return;
  }

  let last = getLast();
  if (nBig > BigInt(last)) {
    sendJson(res, 410, { error: 'gone' });
    return;
  }

  const n = Number(nBig);
  if (!Number.isSafeInteger(n)) {
    sendJson(res, 400, { error: 'bad n' });
    return;
  }

  let count = Math.min(limit, last - n);

  if (count === 0 && waitMs > 0) {
    await waitForChange(n, waitMs, res);
    if (res.destroyed || res.writableEnded) return;
    if (!ensureDb()) {
      sendJson(res, 507, { error: 'storage unavailable' });
      return;
    }
    last = getLast();
    if (nBig > BigInt(last)) {
      sendJson(res, 410, { error: 'gone' });
      return;
    }
    count = Math.min(limit, last - n);
  }

  await streamSince(res, n, count, last);
}

async function handle(req, res) {
  req.on('error', () => {});
  res.on('error', () => {});

  let url;
  try {
    url = new URL(req.url || '/', 'http://127.0.0.1');
  } catch {
    sendJson(res, 400, { error: 'bad url' });
    return;
  }

  const pathname = url.pathname;

  if (pathname === '/put') {
    if (req.method !== 'POST') {
      req.resume();
      sendJson(res, 405, { error: 'method not allowed' });
      return;
    }
    await handlePut(req, res);
    return;
  }

  if (pathname === '/remove') {
    if (req.method !== 'POST') {
      req.resume();
      sendJson(res, 405, { error: 'method not allowed' });
      return;
    }
    await handleRemove(req, res);
    return;
  }

  if (pathname === '/since') {
    if (req.method !== 'GET') {
      req.resume();
      sendJson(res, 405, { error: 'method not allowed' });
      return;
    }
    await handleSince(req, res, url);
    return;
  }

  req.resume();
  sendJson(res, 404, { error: 'not found' });
}

try {
  openDb();
  fsyncDir();
} catch (err) {
  console.error('startup failed:', err);
  process.exit(1);
}

const server = http.createServer((req, res) => {
  handle(req, res).catch((err) => {
    if (res.headersSent) {
      try {
        res.destroy();
      } catch {
        // Client is already gone.
      }
      return;
    }
    if (isFullError(err)) {
      sendJson(res, 507, { error: 'disk full' });
    } else {
      sendJson(res, 500, { error: 'internal error' });
    }
  });
});

server.timeout = 0;
server.requestTimeout = 300000;
server.headersTimeout = 60000;
server.keepAliveTimeout = 5000;

server.on('connection', (socket) => {
  try {
    socket.setNoDelay(true);
  } catch {
    // This is only a latency optimisation.
  }
});

server.on('error', (err) => {
  console.error('server error:', err);
  process.exit(1);
});

server.listen(PORT, '127.0.0.1');
