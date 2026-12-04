// Events service: detection events in PostgreSQL with per-camera grants.
// Run as `node app.ts` (Node 24 strips the type annotations; only erasable syntax is used).

import http from 'node:http';
import { randomUUID, createHash } from 'node:crypto';
import pg from 'pg';

const PORT = Number(process.env.PORT || 8080);
const ADMIN = process.env.ADMIN || '';
const NAME_RE = /^[a-z0-9-]{1,40}$/;
const KINDS = new Set(['person', 'vehicle', 'animal', 'motion']);
const ROLES = new Set(['admin', 'member', 'device']);
const LEVELS = new Set(['view', 'manage']);
const MAX_BODY = 64 * 1024;
const DEADLINE_MS = 1800;
const SCHEMA_LOCK = 7262001;
const USERS_LOCK = 7262002;

class HttpError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

// ---------------------------------------------------------------------------
// Database
// ---------------------------------------------------------------------------

const pool = new pg.Pool({
  connectionString: process.env.DATABASE_URL,
  max: 10,
  connectionTimeoutMillis: 1500,
  idleTimeoutMillis: 10000,
  keepAlive: true,
  statement_timeout: 1400,
  query_timeout: 1700,
  idle_in_transaction_session_timeout: 5000,
});
pool.on('error', (e: any) => {
  console.error('pool idle client error:', e && e.message);
});

type Conn = { query: (text: string, params?: unknown[]) => Promise<any> };

function q(text: string, params: unknown[] = []): Promise<any> {
  return pool.query(text, params);
}

async function tx<T>(fn: (c: Conn) => Promise<T>): Promise<T> {
  const client: any = await pool.connect();
  let destroy = false;
  try {
    await client.query('BEGIN');
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (e) {
    try {
      await client.query('ROLLBACK');
    } catch {
      destroy = true;
    }
    if (!(e instanceof HttpError)) destroy = true;
    throw e;
  } finally {
    client.release(destroy ? true : undefined);
  }
}

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS users (
     id text PRIMARY KEY,
     role text NOT NULL
   )`,
  `CREATE TABLE IF NOT EXISTS grants (
     user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
     camera text NOT NULL,
     level text NOT NULL,
     PRIMARY KEY (user_id, camera)
   )`,
  `CREATE TABLE IF NOT EXISTS events (
     id text COLLATE "C" PRIMARY KEY,
     camera text NOT NULL,
     at bigint NOT NULL,
     kind text NOT NULL,
     labels jsonb NOT NULL,
     note text NOT NULL DEFAULT '',
     version integer NOT NULL DEFAULT 1
   )`,
  `CREATE INDEX IF NOT EXISTS events_at_id ON events (at DESC, id DESC)`,
  `CREATE INDEX IF NOT EXISTS events_camera_at_id ON events (camera, at DESC, id DESC)`,
  `CREATE TABLE IF NOT EXISTS idem (
     user_id text NOT NULL,
     key text NOT NULL,
     body_hash text NOT NULL,
     response jsonb NOT NULL,
     created_at timestamptz NOT NULL,
     PRIMARY KEY (user_id, key)
   )`,
];

let schemaReady = false;
let schemaPromise: Promise<void> | null = null;

function ensureSchema(): Promise<void> {
  if (schemaReady) return Promise.resolve();
  if (!schemaPromise) {
    schemaPromise = (async () => {
      await tx(async (c) => {
        // Several copies may start at once: serialise schema creation.
        await c.query(`SELECT pg_advisory_xact_lock(${SCHEMA_LOCK})`);
        for (const s of SCHEMA) await c.query(s);
      });
      await bootstrapAdmin();
      schemaReady = true;
    })().finally(() => {
      schemaPromise = null;
    });
  }
  return schemaPromise;
}

async function bootstrapAdmin(): Promise<void> {
  if (!ADMIN) return;
  await q(
    `INSERT INTO users (id, role)
     SELECT $1, 'admin' WHERE NOT EXISTS (SELECT 1 FROM users)
     ON CONFLICT (id) DO NOTHING`,
    [ADMIN],
  );
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

async function initLoop(): Promise<void> {
  while (!schemaReady) {
    try {
      await ensureSchema();
    } catch (e: any) {
      console.error('database not ready:', e && e.message);
      await sleep(1000);
    }
  }
}

// ---------------------------------------------------------------------------
// HTTP helpers
// ---------------------------------------------------------------------------

function send(res: any, status: number, obj: unknown, extra: Record<string, string> = {}): void {
  if (res.headersSent || res.writableEnded) return;
  const s = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json',
    'Content-Length': String(Buffer.byteLength(s)),
    ...extra,
  });
  res.end(s);
}

// Resolves with the body, or null when it is larger than MAX_BODY.
function readBody(req: any): Promise<Buffer | null> {
  return new Promise((resolve, reject) => {
    const cl = req.headers['content-length'];
    if (cl !== undefined && Number(cl) > MAX_BODY) {
      req.resume();
      resolve(null);
      return;
    }
    const chunks: Buffer[] = [];
    let size = 0;
    let over = false;
    req.on('data', (c: Buffer) => {
      if (over) return;
      size += c.length;
      if (size > MAX_BODY) {
        over = true;
        chunks.length = 0;
        resolve(null);
      } else {
        chunks.push(c);
      }
    });
    req.on('end', () => resolve(over ? null : Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function bad(msg: string): HttpError {
  return new HttpError(400, msg);
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function charLen(s: string): number {
  let n = 0;
  for (const _ of s) n++;
  return n;
}

// ---------------------------------------------------------------------------
// Auth and permissions
// ---------------------------------------------------------------------------

type Auth = { id: string; role: string };

async function authenticate(req: any): Promise<Auth> {
  const h = req.headers['x-user'];
  if (typeof h !== 'string' || !NAME_RE.test(h)) throw new HttpError(401, 'unauthorized');
  await ensureSchema();
  let r = await q('SELECT role FROM users WHERE id = $1', [h]);
  if (r.rows.length === 0 && ADMIN) {
    // Whenever the database holds no users, $ADMIN is created as an admin.
    await bootstrapAdmin();
    r = await q('SELECT role FROM users WHERE id = $1', [h]);
  }
  if (r.rows.length === 0) throw new HttpError(401, 'unauthorized');
  return { id: h, role: r.rows[0].role };
}

// 0 = none, 1 = view, 2 = manage
async function levelFor(auth: Auth, camera: string): Promise<number> {
  if (auth.role === 'admin') return 2;
  const r = await q(`SELECT level FROM grants WHERE user_id = $1 AND camera IN ($2, '*')`, [
    auth.id,
    camera,
  ]);
  let lvl = 0;
  for (const row of r.rows) {
    const l = row.level === 'manage' ? 2 : 1;
    if (l > lvl) lvl = l;
  }
  return lvl;
}

function requireAdmin(auth: Auth): void {
  if (auth.role !== 'admin') throw new HttpError(403, 'forbidden');
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

type Ctx = {
  req: any;
  url: URL;
  auth: Auth;
  param: string;
  raw: Buffer;
};
type Result = [number, unknown];
type Handler = (ctx: Ctx) => Promise<Result>;

function jsonBody(ctx: Ctx): Record<string, unknown> {
  let v: unknown;
  try {
    v = JSON.parse(ctx.raw.toString('utf8'));
  } catch {
    throw bad('invalid JSON body');
  }
  if (!isPlainObject(v)) throw bad('body must be a JSON object');
  return v;
}

// --- users ---

const putUser: Handler = async (ctx) => {
  requireAdmin(ctx.auth);
  const id = ctx.param;
  if (!NAME_RE.test(id)) throw bad('invalid user id');
  const b = jsonBody(ctx);
  const role = b.role;
  if (typeof role !== 'string' || !ROLES.has(role)) throw bad('invalid role');
  await tx(async (c) => {
    await c.query(`SELECT pg_advisory_xact_lock(${USERS_LOCK})`);
    const cur = await c.query('SELECT role FROM users WHERE id = $1', [id]);
    const old: string | undefined = cur.rows.length ? cur.rows[0].role : undefined;
    if (old === 'admin' && role !== 'admin') {
      const n = await c.query(`SELECT count(*)::int AS n FROM users WHERE role = 'admin'`);
      if (n.rows[0].n <= 1) throw new HttpError(409, 'cannot demote the last admin');
    }
    if (role === 'device' && old !== undefined) {
      const m = await c.query(
        `SELECT 1 FROM grants WHERE user_id = $1 AND level = 'manage' LIMIT 1`,
        [id],
      );
      if (m.rows.length) throw new HttpError(409, 'user has a manage grant');
    }
    await c.query(
      `INSERT INTO users (id, role) VALUES ($1, $2)
       ON CONFLICT (id) DO UPDATE SET role = EXCLUDED.role`,
      [id, role],
    );
  });
  return [200, {}];
};

const deleteUser: Handler = async (ctx) => {
  requireAdmin(ctx.auth);
  const id = ctx.param;
  if (!NAME_RE.test(id)) throw new HttpError(404, 'not found');
  await tx(async (c) => {
    await c.query(`SELECT pg_advisory_xact_lock(${USERS_LOCK})`);
    const cur = await c.query('SELECT role FROM users WHERE id = $1', [id]);
    if (cur.rows.length === 0) throw new HttpError(404, 'not found');
    if (cur.rows[0].role === 'admin') {
      const n = await c.query(`SELECT count(*)::int AS n FROM users WHERE role = 'admin'`);
      if (n.rows[0].n <= 1) throw new HttpError(409, 'cannot delete the last admin');
    }
    await c.query('DELETE FROM users WHERE id = $1', [id]);
  });
  return [200, {}];
};

// --- grants ---

function grantTarget(b: Record<string, unknown>): { user: string; camera: string } {
  const user = b.user;
  const camera = b.camera;
  if (typeof user !== 'string' || !NAME_RE.test(user)) throw bad('invalid user');
  if (typeof camera !== 'string' || (camera !== '*' && !NAME_RE.test(camera))) {
    throw bad('invalid camera');
  }
  return { user, camera };
}

const putGrant: Handler = async (ctx) => {
  requireAdmin(ctx.auth);
  const b = jsonBody(ctx);
  const { user, camera } = grantTarget(b);
  const level = b.level;
  if (typeof level !== 'string' || !LEVELS.has(level)) throw bad('invalid level');
  await tx(async (c) => {
    await c.query(`SELECT pg_advisory_xact_lock(${USERS_LOCK})`);
    const cur = await c.query('SELECT role FROM users WHERE id = $1', [user]);
    if (cur.rows.length === 0) throw new HttpError(404, 'user not found');
    if (cur.rows[0].role === 'device' && level === 'manage') {
      throw new HttpError(422, 'a device cannot be given manage');
    }
    await c.query(
      `INSERT INTO grants (user_id, camera, level) VALUES ($1, $2, $3)
       ON CONFLICT (user_id, camera) DO UPDATE SET level = EXCLUDED.level`,
      [user, camera, level],
    );
  });
  return [200, {}];
};

const deleteGrant: Handler = async (ctx) => {
  requireAdmin(ctx.auth);
  const b = jsonBody(ctx);
  const { user, camera } = grantTarget(b);
  const r = await tx(async (c) => {
    await c.query(`SELECT pg_advisory_xact_lock(${USERS_LOCK})`);
    return c.query('DELETE FROM grants WHERE user_id = $1 AND camera = $2', [user, camera]);
  });
  if (r.rowCount === 0) throw new HttpError(404, 'grant not found');
  return [200, {}];
};

const getMe: Handler = async (ctx) => {
  const r = await q('SELECT camera, level FROM grants WHERE user_id = $1', [ctx.auth.id]);
  const grants = r.rows.map((g: any) => ({ camera: g.camera as string, level: g.level as string }));
  grants.sort((a: any, b: any) => (a.camera < b.camera ? -1 : a.camera > b.camera ? 1 : 0));
  return [200, { user: ctx.auth.id, role: ctx.auth.role, grants }];
};

// --- events ---

type EventOut = {
  id: string;
  camera: string;
  at: number;
  kind: string;
  labels: string[];
  note: string;
  version: number;
};

const EVENT_COLS = 'id, camera, at, kind, labels, note, version';

function toEvent(r: any): EventOut {
  return {
    id: r.id,
    camera: r.camera,
    at: Number(r.at),
    kind: r.kind,
    labels: r.labels,
    note: r.note,
    version: Number(r.version),
  };
}

async function loadEvent(id: string): Promise<EventOut | null> {
  const r = await q(`SELECT ${EVENT_COLS} FROM events WHERE id = $1`, [id]);
  return r.rows.length ? toEvent(r.rows[0]) : null;
}

const createEvent: Handler = async (ctx) => {
  const b = jsonBody(ctx);
  const { camera, at, kind, labels } = b;
  if (typeof camera !== 'string' || !NAME_RE.test(camera)) throw bad('invalid camera');
  if (typeof at !== 'number' || !Number.isSafeInteger(at) || at < 0) throw bad('invalid at');
  if (typeof kind !== 'string' || !KINDS.has(kind)) throw bad('invalid kind');
  if (!Array.isArray(labels) || labels.length > 16) throw bad('invalid labels');
  const seen = new Set<string>();
  for (const l of labels) {
    if (typeof l !== 'string') throw bad('invalid label');
    const n = charLen(l);
    if (n < 1 || n > 40) throw bad('invalid label');
    if (seen.has(l)) throw bad('duplicate label');
    seen.add(l);
  }
  const keyHeader = ctx.req.headers['idempotency-key'];
  let key: string | undefined;
  if (keyHeader !== undefined) {
    if (typeof keyHeader !== 'string' || keyHeader.length < 1 || keyHeader.length > 100) {
      throw bad('invalid Idempotency-Key');
    }
    key = keyHeader;
  }

  if ((await levelFor(ctx.auth, camera)) < 2) throw new HttpError(403, 'forbidden');

  const ev: EventOut = {
    id: randomUUID(),
    camera,
    at,
    kind,
    labels: labels as string[],
    note: '',
    version: 1,
  };
  const insertSql = `INSERT INTO events (id, camera, at, kind, labels, note, version)
                     VALUES ($1, $2, $3, $4, $5::jsonb, '', 1)`;
  const insertParams = [ev.id, ev.camera, ev.at, ev.kind, JSON.stringify(ev.labels)];

  if (key === undefined) {
    await q(insertSql, insertParams);
    return [201, ev];
  }

  const hash = createHash('sha256')
    .update(JSON.stringify([camera, at, kind, labels]))
    .digest('hex');
  const userId = ctx.auth.id;
  const k = key;
  return tx(async (c): Promise<Result> => {
    // Concurrent inserts of the same key wait on each other here; only one
    // wins, and an entry older than 24 hours is taken over.
    const claim = await c.query(
      `INSERT INTO idem (user_id, key, body_hash, response, created_at)
       VALUES ($1, $2, $3, $4::jsonb, now())
       ON CONFLICT (user_id, key) DO UPDATE
         SET body_hash = EXCLUDED.body_hash,
             response = EXCLUDED.response,
             created_at = EXCLUDED.created_at
         WHERE idem.created_at < now() - interval '24 hours'
       RETURNING 1`,
      [userId, k, hash, JSON.stringify(ev)],
    );
    if (claim.rowCount === 1) {
      await c.query(insertSql, insertParams);
      return [201, ev];
    }
    const ex = await c.query('SELECT body_hash, response FROM idem WHERE user_id = $1 AND key = $2', [
      userId,
      k,
    ]);
    if (ex.rows.length === 0) throw new Error('idempotency row vanished');
    if (ex.rows[0].body_hash !== hash) {
      throw new HttpError(409, 'Idempotency-Key reused with a different body');
    }
    return [201, ex.rows[0].response];
  });
};

const getEvent: Handler = async (ctx) => {
  const ev = await loadEvent(ctx.param);
  if (!ev || (await levelFor(ctx.auth, ev.camera)) < 1) throw new HttpError(404, 'not found');
  return [200, ev];
};

const patchEvent: Handler = async (ctx) => {
  const ev = await loadEvent(ctx.param);
  if (!ev) throw new HttpError(404, 'not found');
  const lvl = await levelFor(ctx.auth, ev.camera);
  if (lvl < 1) throw new HttpError(404, 'not found');
  if (lvl < 2) throw new HttpError(403, 'forbidden');
  const b = jsonBody(ctx);
  const note = b.note;
  if (typeof note !== 'string' || charLen(note) > 2000) throw bad('invalid note');
  const im = ctx.req.headers['if-match'];
  if (im === undefined) throw new HttpError(428, 'If-Match required');
  const m = typeof im === 'string' ? /^\s*(?:W\/)?"?(\d{1,10})"?\s*$/.exec(im) : null;
  if (!m) throw new HttpError(412, 'version mismatch');
  const version = Number(m[1]);
  const r = await q(
    `UPDATE events SET note = $1, version = version + 1
     WHERE id = $2 AND version = $3
     RETURNING ${EVENT_COLS}`,
    [note, ev.id, version],
  );
  if (r.rows.length === 0) {
    const still = await loadEvent(ev.id);
    if (!still) throw new HttpError(404, 'not found');
    throw new HttpError(412, 'version mismatch');
  }
  return [200, toEvent(r.rows[0])];
};

const deleteEvent: Handler = async (ctx) => {
  const ev = await loadEvent(ctx.param);
  if (!ev) throw new HttpError(404, 'not found');
  const lvl = await levelFor(ctx.auth, ev.camera);
  if (lvl < 1) throw new HttpError(404, 'not found');
  if (lvl < 2) throw new HttpError(403, 'forbidden');
  const r = await q('DELETE FROM events WHERE id = $1', [ev.id]);
  if (r.rowCount === 0) throw new HttpError(404, 'not found');
  return [200, {}];
};

const CURSOR_RE = /^(\d{1,16})\.([0-9a-f-]{36})$/;

function encodeCursor(at: number, id: string): string {
  return Buffer.from(`${at}.${id}`, 'utf8').toString('base64url');
}

function decodeCursor(s: string): { at: number; id: string } {
  if (s.length === 0 || s.length > 200 || !/^[A-Za-z0-9_-]+$/.test(s)) throw bad('invalid after');
  const text = Buffer.from(s, 'base64url').toString('utf8');
  const m = CURSOR_RE.exec(text);
  if (!m) throw bad('invalid after');
  const at = Number(m[1]);
  if (!Number.isSafeInteger(at)) throw bad('invalid after');
  if (encodeCursor(at, m[2]) !== s) throw bad('invalid after');
  return { at, id: m[2] };
}

function parseNonNegInt(v: string, name: string): number {
  if (!/^\d{1,16}$/.test(v)) throw bad(`invalid ${name}`);
  const n = Number(v);
  if (!Number.isSafeInteger(n)) throw bad(`invalid ${name}`);
  return n;
}

const listEvents: Handler = async (ctx) => {
  const sp = ctx.url.searchParams;
  const camera = sp.get('camera');
  const kind = sp.get('kind');
  const fromS = sp.get('from');
  const toS = sp.get('to');
  const limitS = sp.get('limit');
  const afterS = sp.get('after');

  if (camera !== null && !NAME_RE.test(camera)) throw bad('invalid camera');
  if (kind !== null && !KINDS.has(kind)) throw bad('invalid kind');
  const from = fromS !== null ? parseNonNegInt(fromS, 'from') : null;
  const to = toS !== null ? parseNonNegInt(toS, 'to') : null;
  let limit = 50;
  if (limitS !== null) {
    limit = parseNonNegInt(limitS, 'limit');
    if (limit < 1 || limit > 500) throw bad('invalid limit');
  }
  const after = afterS !== null ? decodeCursor(afterS) : null;

  const params: unknown[] = [];
  const p = (v: unknown): string => {
    params.push(v);
    return '$' + params.length;
  };
  const where: string[] = [];
  if (ctx.auth.role !== 'admin') {
    where.push(
      `EXISTS (SELECT 1 FROM grants g WHERE g.user_id = ${p(ctx.auth.id)}
               AND (g.camera = '*' OR g.camera = e.camera))`,
    );
  }
  if (camera !== null) where.push(`e.camera = ${p(camera)}`);
  if (kind !== null) where.push(`e.kind = ${p(kind)}`);
  if (from !== null) where.push(`e.at >= ${p(from)}`);
  if (to !== null) where.push(`e.at < ${p(to)}`);
  if (after !== null) {
    const pa = p(after.at);
    const pid = p(after.id);
    where.push(`(e.at < ${pa} OR (e.at = ${pa} AND e.id < ${pid}))`);
  }
  const sql = `SELECT ${EVENT_COLS} FROM events e
               ${where.length ? 'WHERE ' + where.join(' AND ') : ''}
               ORDER BY e.at DESC, e.id DESC
               LIMIT ${limit + 1}`;
  const r = await q(sql, params);
  const rows = r.rows.map(toEvent);
  let next: string | null = null;
  if (rows.length > limit) {
    rows.length = limit;
    const last = rows[rows.length - 1];
    next = encodeCursor(last.at, last.id);
  }
  return [200, { events: rows, next }];
};

// ---------------------------------------------------------------------------
// Routing
// ---------------------------------------------------------------------------

type Route = { methods: Record<string, Handler>; param: string };

function matchRoute(pathname: string): Route | null {
  if (pathname === '/me') return { methods: { GET: getMe }, param: '' };
  if (pathname === '/grants') return { methods: { PUT: putGrant, DELETE: deleteGrant }, param: '' };
  if (pathname === '/events') return { methods: { GET: listEvents, POST: createEvent }, param: '' };
  let m = /^\/events\/([^/]+)$/.exec(pathname);
  if (m) {
    const param = safeDecode(m[1]);
    if (param === null) return null;
    return { methods: { GET: getEvent, PATCH: patchEvent, DELETE: deleteEvent }, param };
  }
  m = /^\/users\/([^/]+)$/.exec(pathname);
  if (m) {
    const param = safeDecode(m[1]);
    if (param === null) return null;
    return { methods: { PUT: putUser, DELETE: deleteUser }, param };
  }
  return null;
}

function safeDecode(s: string): string | null {
  try {
    return decodeURIComponent(s);
  } catch {
    return null;
  }
}

function isBug(e: unknown): boolean {
  return (
    e instanceof TypeError ||
    e instanceof ReferenceError ||
    e instanceof RangeError ||
    e instanceof SyntaxError
  );
}

async function handle(req: any, res: any): Promise<void> {
  let raw: Buffer | null;
  try {
    raw = await readBody(req);
  } catch {
    send(res, 400, { error: 'could not read body' });
    return;
  }
  if (raw === null) {
    send(res, 413, { error: 'body too large' }, { Connection: 'close' });
    return;
  }

  let url: URL;
  try {
    url = new URL(req.url || '/', 'http://localhost');
  } catch {
    send(res, 404, { error: 'not found' });
    return;
  }
  const route = matchRoute(url.pathname);
  if (!route) {
    send(res, 404, { error: 'not found' });
    return;
  }
  const handler = Object.prototype.hasOwnProperty.call(route.methods, req.method)
    ? route.methods[req.method]
    : undefined;
  if (!handler) {
    send(res, 405, { error: 'method not allowed' }, { Allow: Object.keys(route.methods).join(', ') });
    return;
  }

  // Whatever happens with the database, answer within 2 seconds.
  const timer = setTimeout(() => {
    send(res, 503, { error: 'database unavailable' });
  }, DEADLINE_MS);
  try {
    const auth = await authenticate(req);
    const [status, body] = await handler({ req, url, auth, param: route.param, raw });
    send(res, status, body);
  } catch (e: any) {
    if (e instanceof HttpError) {
      send(res, e.status, { error: e.message });
    } else {
      if (e && e.code === '42P01') schemaReady = false;
      console.error('request failed:', e && (e.stack || e.message));
      if (isBug(e)) send(res, 500, { error: 'internal error' });
      else send(res, 503, { error: 'database unavailable' });
    }
  } finally {
    clearTimeout(timer);
  }
}

const server = http.createServer((req, res) => {
  handle(req, res).catch((e) => {
    console.error('unhandled:', e);
    send(res, 500, { error: 'internal error' });
  });
});

process.on('unhandledRejection', (e: any) => {
  console.error('unhandled rejection:', e && e.message);
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`listening on 127.0.0.1:${PORT}`);
});

void initLoop();
