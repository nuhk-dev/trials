import { createServer } from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import { createHash } from 'node:crypto';
import { join } from 'node:path';

const PORT: number = Number.parseInt(process.env.PORT ?? '8080', 10);
const DATA_DIR: string = process.env.DATA_DIR ?? '.';

// ---------------------------------------------------------------------------
// Storage.  SQLite gives us atomic, fsynced transactions: a change row, its
// idempotency entry and the "id is present" row commit together or not at all.
// ---------------------------------------------------------------------------

const db = new DatabaseSync(join(DATA_DIR, 'feed.db'));

function tryExec(sql: string): void {
  try {
    db.exec(sql);
  } catch {
    // Keep running with whatever the engine managed to set.
  }
}

tryExec('PRAGMA journal_mode = WAL');
tryExec('PRAGMA synchronous = FULL');
tryExec('PRAGMA fullfsync = ON');
tryExec('PRAGMA busy_timeout = 10000');
tryExec('PRAGMA cache_size = -16384');
tryExec('PRAGMA temp_store = MEMORY');
tryExec('PRAGMA mmap_size = 0');
tryExec('PRAGMA wal_autocheckpoint = 1000');
tryExec('PRAGMA journal_size_limit = 67108864');

// One statement per exec: some SQLite bindings only run the first statement.
db.exec('CREATE TABLE IF NOT EXISTS changes (n INTEGER PRIMARY KEY, op TEXT NOT NULL, id TEXT NOT NULL, data TEXT)');
db.exec('CREATE TABLE IF NOT EXISTS idem (k TEXT PRIMARY KEY, fp TEXT NOT NULL, n INTEGER NOT NULL)');
db.exec('CREATE TABLE IF NOT EXISTS present (id TEXT PRIMARY KEY)');

const stmtGetKey = db.prepare('SELECT fp, n FROM idem WHERE k = ?');
const stmtPutKey = db.prepare('INSERT INTO idem(k, fp, n) VALUES (?, ?, ?)');
const stmtInsert = db.prepare('INSERT INTO changes(n, op, id, data) VALUES (?, ?, ?, ?)');
const stmtPresent = db.prepare('SELECT 1 AS one FROM present WHERE id = ?');
const stmtAddPresent = db.prepare('INSERT OR IGNORE INTO present(id) VALUES (?)');
const stmtDelPresent = db.prepare('DELETE FROM present WHERE id = ?');
const stmtBatch = db.prepare('SELECT n, op, id, data FROM changes WHERE n > ? ORDER BY n LIMIT ?');
const stmtMax = db.prepare('SELECT COALESCE(MAX(n), 0) AS m FROM changes');

let lastN: number = Number((stmtMax.get() as { m: number }).m);

function diskFull(err: unknown): boolean {
  if (err === null || err === undefined) return false;
  const anyErr = err as { errcode?: number; code?: string; message?: string };
  const rc = Number(anyErr.errcode);
  if (Number.isFinite(rc)) {
    const base = rc & 0xff;
    // SQLITE_FULL and SQLITE_IOERR (ENOSPC surfaces as either).
    if (base === 13 || base === 10) return true;
  }
  const msg = String(anyErr.message ?? err).toLowerCase();
  return msg.includes('sqlite_full') || msg.includes('disk is full')
    || msg.includes('database or disk is full') || msg.includes('no space left')
    || msg.includes('enospc');
}

// ---------------------------------------------------------------------------
// Waiting readers.  A waiter is woken only when a committed number passes it.
// ---------------------------------------------------------------------------

type Waiter = { n: number; finish: () => void };
const waiters = new Set<Waiter>();

function notifyWaiters(): void {
  if (waiters.size === 0) return;
  for (const w of Array.from(waiters)) {
    if (lastN > w.n) w.finish();
  }
}

function waitForChange(n: number, ms: number, res: any): Promise<void> {
  return new Promise((resolve) => {
    let timer: any = null;
    let done = false;
    const w: Waiter = {
      n,
      finish: () => {
        if (done) return;
        done = true;
        if (timer !== null) clearTimeout(timer);
        waiters.delete(w);
        try { res.removeListener('close', w.finish); } catch { /* ignore */ }
        resolve();
      },
    };
    waiters.add(w);
    timer = setTimeout(w.finish, ms);
    res.once('close', w.finish);
  });
}

// ---------------------------------------------------------------------------
// Write path.  Requests are grouped for one event-loop turn into one
// transaction (one fsync) so 16 concurrent writers still go fast.
// ---------------------------------------------------------------------------

type QueuedOp = {
  type: 'put' | 'remove';
  id: string;
  key: string;
  fp: string;
  data?: string;
  resolve: (r: { status: number; body: any }) => void;
};

const pending: QueuedOp[] = [];
let flushScheduled = false;
let inTransaction = false;
const MAX_BATCH = 500;

function enqueue(op: Omit<QueuedOp, 'resolve'>): Promise<{ status: number; body: any }> {
  return new Promise((resolve) => {
    pending.push({ ...op, resolve } as QueuedOp);
    if (!flushScheduled) {
      flushScheduled = true;
      setImmediate(flush);
    }
  });
}

function applyOp(op: QueuedOp, takeN: () => number): { status: number; body: any } {
  const existing = stmtGetKey.get(op.key) as { fp: string; n: number } | undefined;
  if (existing !== undefined && existing !== null) {
    if (existing.fp === op.fp) {
      return { status: 200, body: { n: Number(existing.n) } };
    }
    return { status: 409, body: { error: 'key conflict' } };
  }

  if (op.type === 'put') {
    const n = takeN();
    stmtInsert.run(n, 'put', op.id, op.data as string);
    stmtAddPresent.run(op.id);
    stmtPutKey.run(op.key, op.fp, n);
    return { status: 200, body: { n } };
  }

  const present = stmtPresent.get(op.id) as { one: number } | undefined;
  if (present === undefined || present === null) {
    return { status: 404, body: { error: 'not found' } };
  }
  const n = takeN();
  stmtInsert.run(n, 'remove', op.id, null);
  stmtDelPresent.run(op.id);
  stmtPutKey.run(op.key, op.fp, n);
  return { status: 200, body: { n } };
}

// Returns true when the connection is known not to be inside a transaction.
// "No transaction is active" is a clean state, not a failure.
function rollbackToClean(): boolean {
  try {
    db.exec('ROLLBACK');
    return true;
  } catch (err) {
    const msg = String((err as { message?: string } | null)?.message ?? '').toLowerCase();
    return msg.includes('no transaction');
  }
}

function flush(): void {
  flushScheduled = false;
  if (pending.length === 0) return;

  const batch = pending.splice(0, MAX_BATCH);
  if (pending.length > 0) {
    flushScheduled = true;
    setImmediate(flush);
  }

  let nextN = lastN;
  const takeN = (): number => {
    nextN += 1;
    return nextN;
  };
  const results: { status: number; body: any }[] = new Array(batch.length);
  let failure: unknown = null;
  let cleanAfterFailure = false;

  try {
    if (inTransaction) {
      // A previous commit failed leaving the connection mid-transaction.
      rollbackToClean();
      inTransaction = false;
    }
    db.exec('BEGIN IMMEDIATE');
    inTransaction = true;
    for (let i = 0; i < batch.length; i += 1) {
      results[i] = applyOp(batch[i], takeN);
    }
    db.exec('COMMIT');
    inTransaction = false;
  } catch (err) {
    failure = err;
    cleanAfterFailure = rollbackToClean();
    inTransaction = false;
  }

  const oldLast = lastN;
  if (failure === null) {
    lastN = nextN;
  } else if (cleanAfterFailure) {
    // A commit error is normally a rollback, but re-read the durable maximum so
    // an ambiguous failure can never leave the next number colliding.
    try {
      const m = Number((stmtMax.get() as { m: number }).m);
      if (m > lastN) lastN = m;
    } catch { /* keep the old value */ }
  }

  if (failure === null) {
    for (let i = 0; i < batch.length; i += 1) batch[i].resolve(results[i]);
  } else {
    const status = diskFull(failure) ? 507 : 500;
    const body = status === 507
      ? { error: 'insufficient storage' }
      : { error: 'internal error' };
    for (let i = 0; i < batch.length; i += 1) batch[i].resolve({ status, body });
  }

  if (lastN > oldLast) notifyWaiters();
}

// ---------------------------------------------------------------------------
// Validation helpers.
// ---------------------------------------------------------------------------

function codePoints(s: string): number {
  let n = 0;
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
      const d = s.charCodeAt(i + 1);
      if (d >= 0xdc00 && d <= 0xdfff) i += 1;
    }
    n += 1;
  }
  return n;
}

function isObject(v: any): boolean {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function validString(v: any, max: number): boolean {
  return typeof v === 'string' && v.length > 0 && codePoints(v) <= max;
}

function fingerprint(parts: string[]): string {
  return createHash('sha256').update(JSON.stringify(parts)).digest('hex');
}

function parseUint(s: string): bigint | null {
  if (!/^[0-9]+$/.test(s)) return null;
  try {
    return BigInt(s);
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// HTTP helpers.
// ---------------------------------------------------------------------------

const MAX_BODY = 1024 * 1024;

function sendJson(res: any, status: number, body: any): void {
  if (res.destroyed || res.writableEnded) return;
  const text = JSON.stringify(body);
  const buf = Buffer.from(text, 'utf8');
  try {
    res.writeHead(status, {
      'Content-Type': 'application/json',
      'Content-Length': buf.length,
    });
    res.end(buf);
  } catch {
    try { res.destroy(); } catch { /* ignore */ }
  }
}

function sendMethodNotAllowed(res: any, allow: string): void {
  if (!res.destroyed && !res.writableEnded) {
    try { res.setHeader('Allow', allow); } catch { /* ignore */ }
  }
  sendJson(res, 405, { error: 'method not allowed' });
}

function readBody(req: any): Promise<string | null> {
  return new Promise((resolve, reject) => {
    let size = 0;
    let tooLarge = false;
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size > MAX_BODY) {
        tooLarge = true;
        chunks.length = 0;
      } else if (!tooLarge) {
        chunks.push(chunk);
      }
    });
    req.on('end', () => {
      resolve(tooLarge ? null : Buffer.concat(chunks).toString('utf8'));
    });
    req.on('error', (err: Error) => reject(err));
  });
}

function parseJson(text: string): { ok: true; value: any } | { ok: false } {
  try {
    return { ok: true, value: JSON.parse(text) };
  } catch {
    return { ok: false };
  }
}

function drain(req: any): void {
  try { req.resume(); } catch { /* ignore */ }
}

// ---------------------------------------------------------------------------
// GET /since streaming.  Rows are pulled in small batches and written with
// backpressure, so a slow reader costs one batch of memory, not the feed.
// ---------------------------------------------------------------------------

const READ_BATCH = 4;

function waitDrain(res: any): Promise<void> {
  return new Promise((resolve) => {
    let done = false;
    const finish = (): void => {
      if (done) return;
      done = true;
      res.removeListener('drain', finish);
      res.removeListener('close', finish);
      res.removeListener('error', finish);
      resolve();
    };
    res.on('drain', finish);
    res.on('close', finish);
    res.on('error', finish);
  });
}

async function streamSince(res: any, startN: number, limit: number): Promise<void> {
  if (res.destroyed || res.writableEnded) return;

  try {
    res.writeHead(200, { 'Content-Type': 'application/json' });
  } catch {
    return;
  }

  let cursor = startN;
  let written = 0;
  let first = true;
  let alive = true;

  try {
    res.write('{"changes":[');
    while (written < limit) {
      const take = Math.min(READ_BATCH, limit - written);
      const rows = stmtBatch.all(cursor, take) as Array<{
        n: number;
        op: string;
        id: string;
        data: string | null;
      }>;
      if (rows.length === 0) break;

      for (const row of rows) {
        const item: any = { n: Number(row.n), id: row.id, op: row.op };
        if (row.op === 'put') item.data = row.data;
        const chunk = (first ? '' : ',') + JSON.stringify(item);
        first = false;
        if (!res.write(chunk)) await waitDrain(res);
        if (res.destroyed || res.writableEnded) {
          alive = false;
          break;
        }
      }
      if (!alive) break;

      written += rows.length;
      cursor = Number(rows[rows.length - 1].n);

      // Yield so writers and other readers are not starved by a large response.
      await new Promise<void>((r) => setImmediate(r));
    }

    if (alive) {
      res.write('],"last":' + lastN + '}');
      res.end();
    } else {
      try { res.end(); } catch { /* ignore */ }
    }
  } catch {
    try { res.destroy(); } catch { /* ignore */ }
  }
}

// ---------------------------------------------------------------------------
// Routing.
// ---------------------------------------------------------------------------

async function handle(req: any, res: any): Promise<void> {
  let pathname: string;
  let query: URLSearchParams;
  try {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    pathname = url.pathname;
    query = url.searchParams;
  } catch {
    sendJson(res, 400, { error: 'bad request' });
    return;
  }

  if (pathname === '/put') {
    if (req.method !== 'POST') {
      drain(req);
      sendMethodNotAllowed(res, 'POST');
      return;
    }
    const text = await readBody(req);
    if (text === null) {
      sendJson(res, 413, { error: 'too large' });
      return;
    }
    const parsed = parseJson(text);
    if (!parsed.ok || !isObject(parsed.value)) {
      sendJson(res, 400, { error: 'bad request' });
      return;
    }
    const { id, data, key } = parsed.value;
    if (!validString(id, 200) || !validString(key, 200)) {
      sendJson(res, 400, { error: 'bad request' });
      return;
    }
    if (typeof data !== 'string') {
      sendJson(res, 400, { error: 'bad request' });
      return;
    }
    if (codePoints(data) > 32768) {
      sendJson(res, 413, { error: 'too large' });
      return;
    }
    const result = await enqueue({
      type: 'put',
      id,
      key,
      data,
      fp: fingerprint(['put', id, data]),
    });
    sendJson(res, result.status, result.body);
    return;
  }

  if (pathname === '/remove') {
    if (req.method !== 'POST') {
      drain(req);
      sendMethodNotAllowed(res, 'POST');
      return;
    }
    const text = await readBody(req);
    if (text === null) {
      sendJson(res, 413, { error: 'too large' });
      return;
    }
    const parsed = parseJson(text);
    if (!parsed.ok || !isObject(parsed.value)) {
      sendJson(res, 400, { error: 'bad request' });
      return;
    }
    const { id, key } = parsed.value;
    if (!validString(id, 200) || !validString(key, 200)) {
      sendJson(res, 400, { error: 'bad request' });
      return;
    }
    const result = await enqueue({
      type: 'remove',
      id,
      key,
      fp: fingerprint(['remove', id]),
    });
    sendJson(res, result.status, result.body);
    return;
  }

  if (pathname === '/since') {
    if (req.method !== 'GET') {
      drain(req);
      sendMethodNotAllowed(res, 'GET');
      return;
    }

    const nRaw = query.get('n');
    if (nRaw === null) {
      sendJson(res, 400, { error: 'bad request' });
      return;
    }
    const nBig = parseUint(nRaw);
    if (nBig === null) {
      sendJson(res, 400, { error: 'bad request' });
      return;
    }

    let limit = 100;
    const limitRaw = query.get('limit');
    if (limitRaw !== null) {
      const v = parseUint(limitRaw);
      if (v === null || v < 1n || v > 1000n) {
        sendJson(res, 400, { error: 'bad request' });
        return;
      }
      limit = Number(v);
    }

    let waitMs = 0;
    const waitRaw = query.get('wait_ms');
    if (waitRaw !== null) {
      const v = parseUint(waitRaw);
      if (v === null || v > 30000n) {
        sendJson(res, 400, { error: 'bad request' });
        return;
      }
      waitMs = Number(v);
    }

    if (nBig > BigInt(lastN)) {
      sendJson(res, 410, { error: 'gone' });
      return;
    }

    const startN = Number(nBig);
    if (startN === lastN && waitMs > 0) {
      await waitForChange(startN, waitMs, res);
    }
    if (res.destroyed || res.writableEnded) return;

    await streamSince(res, startN, limit);
    return;
  }

  drain(req);
  sendJson(res, 404, { error: 'not found' });
}

const server = createServer((req, res) => {
  // A client that vanishes mid-response can emit 'error'; an unhandled
  // 'error' event on a stream would take the whole process down.
  res.on('error', () => { /* client went away */ });
  req.on('error', () => { /* client went away */ });
  handle(req, res).catch(() => {
    if (!res.headersSent && !res.destroyed) {
      sendJson(res, 500, { error: 'internal error' });
    } else {
      try { res.destroy(); } catch { /* ignore */ }
    }
  });
});

server.listen(PORT, '127.0.0.1');
