import http from 'node:http';
import { randomUUID } from 'node:crypto';
import pg from 'pg';

const { Pool } = pg;

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

const PORT = Number(process.env.PORT || 8080);
const ADMIN = process.env.ADMIN || '';
const NAME_RE = /^[a-z0-9-]{1,40}$/;
const ROLES = new Set(['admin', 'member', 'device']);
const KINDS = new Set(['person', 'vehicle', 'animal', 'motion']);
const LEVELS = new Set(['view', 'manage']);
const MAX_BODY = 64 * 1024;
const REQUEST_DEADLINE_MS = 1900;
const ADMIN_LOCK = 718_293_001; // advisory lock serialising user/grant changes
const SCHEMA_LOCK = 718_293_002; // advisory lock serialising schema creation

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  max: 10,
  connectionTimeoutMillis: 1500,
  query_timeout: 1500,
  idleTimeoutMillis: 10000,
  keepAlive: true,
});
// Idle clients whose connection dies emit errors on the pool; never crash.
pool.on('error', () => {});
// Checked-out clients may also emit errors with no query active; never crash.
pool.on('connect', (client: any) => {
  client.on('error', () => {});
});

process.on('uncaughtException', (e) => {
  console.error('uncaught', e);
});
process.on('unhandledRejection', (e) => {
  console.error('unhandled', e);
});

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

class HttpError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

function bad(msg: string): HttpError {
  return new HttpError(400, msg);
}

function charLen(s: string): number {
  let n = 0;
  for (const _ of s) n++;
  return n;
}

function isPlainObject(v: any): boolean {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function parseJsonBody(buf: Buffer): any {
  if (buf.length === 0) throw bad('body required');
  let v: any;
  try {
    v = JSON.parse(buf.toString('utf8'));
  } catch {
    throw bad('invalid JSON');
  }
  if (!isPlainObject(v)) throw bad('body must be a JSON object');
  return v;
}

async function withTx<T>(fn: (c: any) => Promise<T>): Promise<T> {
  const client = await pool.connect();
  let reusable = false;
  try {
    await client.query('BEGIN');
    const result = await fn(client);
    await client.query('COMMIT');
    reusable = true;
    return result;
  } catch (e) {
    if (e instanceof HttpError) {
      try {
        await client.query('ROLLBACK');
        reusable = true;
      } catch {
        reusable = false;
      }
    }
    throw e;
  } finally {
    // A client that saw a database error is destroyed rather than reused.
    client.release(reusable ? undefined : true);
  }
}

// ---------------------------------------------------------------------------
// Schema
// ---------------------------------------------------------------------------

let schemaReady = false;
let schemaInflight: Promise<void> | null = null;

async function initSchema(): Promise<void> {
  await withTx(async (c) => {
    await c.query('SELECT pg_advisory_xact_lock($1)', [SCHEMA_LOCK]);
    await c.query(`CREATE TABLE IF NOT EXISTS users (
      id text PRIMARY KEY,
      role text NOT NULL CHECK (role IN ('admin','member','device'))
    )`);
    await c.query(`CREATE TABLE IF NOT EXISTS grants (
      user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      camera text COLLATE "C" NOT NULL,
      level text NOT NULL CHECK (level IN ('view','manage')),
      PRIMARY KEY (user_id, camera)
    )`);
    await c.query(`CREATE TABLE IF NOT EXISTS events (
      id text COLLATE "C" PRIMARY KEY,
      camera text NOT NULL,
      at bigint NOT NULL,
      kind text NOT NULL,
      labels jsonb NOT NULL,
      note text NOT NULL DEFAULT '',
      version integer NOT NULL DEFAULT 1
    )`);
    await c.query('CREATE INDEX IF NOT EXISTS events_at_id_idx ON events (at DESC, id DESC)');
    await c.query('CREATE INDEX IF NOT EXISTS events_camera_at_id_idx ON events (camera, at DESC, id DESC)');
    await c.query(`CREATE TABLE IF NOT EXISTS idem (
      user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      key text NOT NULL,
      body text NOT NULL,
      response jsonb,
      created_at timestamptz NOT NULL DEFAULT now(),
      PRIMARY KEY (user_id, key)
    )`);
    if (NAME_RE.test(ADMIN)) {
      await c.query(
        `INSERT INTO users (id, role) SELECT $1, 'admin'
         WHERE NOT EXISTS (SELECT 1 FROM users) ON CONFLICT (id) DO NOTHING`,
        [ADMIN],
      );
    }
  });
}

function ensureSchema(): Promise<void> {
  if (schemaReady) return Promise.resolve();
  if (!schemaInflight) {
    schemaInflight = initSchema().then(
      () => {
        schemaReady = true;
        schemaInflight = null;
      },
      (e) => {
        schemaInflight = null;
        throw e;
      },
    );
  }
  return schemaInflight;
}

// ---------------------------------------------------------------------------
// Authentication and permissions
// ---------------------------------------------------------------------------

type Ctx = { id: string; role: string; grants: Map<string, string> };

async function loadUser(id: string): Promise<Ctx | null> {
  const q = await pool.query(
    `SELECT u.role, g.camera, g.level FROM users u
     LEFT JOIN grants g ON g.user_id = u.id WHERE u.id = $1`,
    [id],
  );
  if (q.rows.length === 0) return null;
  const grants = new Map<string, string>();
  for (const row of q.rows) {
    if (row.camera !== null && row.camera !== undefined) grants.set(row.camera, row.level);
  }
  return { id, role: q.rows[0].role, grants };
}

async function bootstrapAdmin(): Promise<void> {
  if (!NAME_RE.test(ADMIN)) return;
  await pool.query(
    `INSERT INTO users (id, role) SELECT $1, 'admin'
     WHERE NOT EXISTS (SELECT 1 FROM users) ON CONFLICT (id) DO NOTHING`,
    [ADMIN],
  );
}

async function authenticate(req: http.IncomingMessage): Promise<Ctx> {
  const h = req.headers['x-user'];
  if (typeof h !== 'string' || !NAME_RE.test(h)) throw new HttpError(401, 'unauthorized');
  let ctx = await loadUser(h);
  if (!ctx) {
    await bootstrapAdmin();
    ctx = await loadUser(h);
  }
  if (!ctx) throw new HttpError(401, 'unauthorized');
  return ctx;
}

// 0 = none, 1 = view, 2 = manage
function levelFor(ctx: Ctx, camera: string): number {
  if (ctx.role === 'admin') return 2;
  let l = 0;
  for (const k of [camera, '*']) {
    const g = ctx.grants.get(k);
    if (g === 'manage') l = Math.max(l, 2);
    else if (g === 'view') l = Math.max(l, 1);
  }
  if (ctx.role === 'device' && l > 1) l = 1;
  return l;
}

function requireAdmin(ctx: Ctx): void {
  if (ctx.role !== 'admin') throw new HttpError(403, 'forbidden');
}

// ---------------------------------------------------------------------------
// Events helpers
// ---------------------------------------------------------------------------

const EVENT_COLS = 'id, camera, at, kind, labels, note, version';

function eventJson(row: any): any {
  return {
    id: row.id,
    camera: row.camera,
    at: Number(row.at),
    kind: row.kind,
    labels: row.labels,
    note: row.note,
    version: Number(row.version),
  };
}

async function getEventRow(id: string): Promise<any | null> {
  if (id.length === 0 || id.length > 200) return null;
  const q = await pool.query(`SELECT ${EVENT_COLS} FROM events WHERE id = $1`, [id]);
  return q.rows.length ? q.rows[0] : null;
}

function encodeCursor(at: number, id: string): string {
  return Buffer.from(JSON.stringify([at, id]), 'utf8').toString('base64url');
}

function decodeCursor(s: string): { at: number; id: string } {
  if (!/^[A-Za-z0-9_-]+$/.test(s) || s.length > 400) throw bad('invalid after');
  let v: any;
  try {
    const buf = Buffer.from(s, 'base64url');
    if (buf.toString('base64url') !== s) throw new Error('not canonical');
    v = JSON.parse(buf.toString('utf8'));
  } catch {
    throw bad('invalid after');
  }
  if (
    !Array.isArray(v) ||
    v.length !== 2 ||
    typeof v[0] !== 'number' ||
    !Number.isSafeInteger(v[0]) ||
    v[0] < 0 ||
    typeof v[1] !== 'string' ||
    v[1].length === 0 ||
    v[1].length > 200
  ) {
    throw bad('invalid after');
  }
  return { at: v[0], id: v[1] };
}

function parseIntParam(v: string, name: string): number {
  if (!/^-?[0-9]{1,16}$/.test(v)) throw bad(`invalid ${name}`);
  const n = Number(v);
  if (!Number.isSafeInteger(n)) throw bad(`invalid ${name}`);
  return n;
}

function validateEventBody(b: any): { camera: string; at: number; kind: string; labels: string[] } {
  if (typeof b.camera !== 'string' || !NAME_RE.test(b.camera)) throw bad('invalid camera');
  if (typeof b.at !== 'number' || !Number.isSafeInteger(b.at) || b.at < 0) throw bad('invalid at');
  if (typeof b.kind !== 'string' || !KINDS.has(b.kind)) throw bad('invalid kind');
  if (!Array.isArray(b.labels) || b.labels.length > 16) throw bad('invalid labels');
  const seen = new Set<string>();
  for (const l of b.labels) {
    if (typeof l !== 'string') throw bad('invalid labels');
    const n = charLen(l);
    if (n < 1 || n > 40) throw bad('invalid labels');
    if (seen.has(l)) throw bad('duplicate labels');
    seen.add(l);
  }
  return { camera: b.camera, at: b.at, kind: b.kind, labels: b.labels.slice() };
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

type Result = [number, any];
type Handler = (ctx: Ctx, req: http.IncomingMessage, url: URL, body: Buffer, param: string) => Promise<Result>;

async function getMe(ctx: Ctx): Promise<Result> {
  const grants = [...ctx.grants.entries()]
    .map(([camera, level]) => ({ camera, level }))
    .sort((a, b) => (a.camera < b.camera ? -1 : a.camera > b.camera ? 1 : 0));
  return [200, { user: ctx.id, role: ctx.role, grants }];
}

async function putUser(ctx: Ctx, _req: http.IncomingMessage, _url: URL, buf: Buffer, id: string): Promise<Result> {
  requireAdmin(ctx);
  if (!NAME_RE.test(id)) throw bad('invalid user id');
  const b = parseJsonBody(buf);
  if (typeof b.role !== 'string' || !ROLES.has(b.role)) throw bad('invalid role');
  const role: string = b.role;
  await withTx(async (c) => {
    await c.query('SELECT pg_advisory_xact_lock($1)', [ADMIN_LOCK]);
    const cur = await c.query('SELECT role FROM users WHERE id = $1 FOR UPDATE', [id]);
    if (cur.rows.length) {
      if (cur.rows[0].role === 'admin' && role !== 'admin') {
        const n = await c.query("SELECT count(*)::int AS n FROM users WHERE role = 'admin'");
        if (n.rows[0].n <= 1) throw new HttpError(409, 'cannot demote the last admin');
      }
      if (role === 'device') {
        const m = await c.query("SELECT 1 FROM grants WHERE user_id = $1 AND level = 'manage' LIMIT 1", [id]);
        if (m.rows.length) throw new HttpError(409, 'user has a manage grant');
      }
    }
    await c.query(
      'INSERT INTO users (id, role) VALUES ($1, $2) ON CONFLICT (id) DO UPDATE SET role = EXCLUDED.role',
      [id, role],
    );
  });
  return [200, {}];
}

async function deleteUser(ctx: Ctx, _req: http.IncomingMessage, _url: URL, _buf: Buffer, id: string): Promise<Result> {
  requireAdmin(ctx);
  if (!NAME_RE.test(id)) throw new HttpError(404, 'no such user');
  await withTx(async (c) => {
    await c.query('SELECT pg_advisory_xact_lock($1)', [ADMIN_LOCK]);
    const cur = await c.query('SELECT role FROM users WHERE id = $1 FOR UPDATE', [id]);
    if (!cur.rows.length) throw new HttpError(404, 'no such user');
    if (cur.rows[0].role === 'admin') {
      const n = await c.query("SELECT count(*)::int AS n FROM users WHERE role = 'admin'");
      if (n.rows[0].n <= 1) throw new HttpError(409, 'cannot delete the last admin');
    }
    await c.query('DELETE FROM users WHERE id = $1', [id]);
  });
  return [200, {}];
}

function validGrantCamera(v: any): boolean {
  return typeof v === 'string' && (v === '*' || NAME_RE.test(v));
}

async function putGrant(ctx: Ctx, _req: http.IncomingMessage, _url: URL, buf: Buffer): Promise<Result> {
  requireAdmin(ctx);
  const b = parseJsonBody(buf);
  if (typeof b.user !== 'string' || !NAME_RE.test(b.user)) throw bad('invalid user');
  if (!validGrantCamera(b.camera)) throw bad('invalid camera');
  if (typeof b.level !== 'string' || !LEVELS.has(b.level)) throw bad('invalid level');
  const user: string = b.user;
  const camera: string = b.camera;
  const level: string = b.level;
  await withTx(async (c) => {
    await c.query('SELECT pg_advisory_xact_lock($1)', [ADMIN_LOCK]);
    const u = await c.query('SELECT role FROM users WHERE id = $1 FOR UPDATE', [user]);
    if (!u.rows.length) throw new HttpError(404, 'no such user');
    if (u.rows[0].role === 'device' && level === 'manage') {
      throw new HttpError(422, 'a device cannot be given manage');
    }
    await c.query(
      `INSERT INTO grants (user_id, camera, level) VALUES ($1, $2, $3)
       ON CONFLICT (user_id, camera) DO UPDATE SET level = EXCLUDED.level`,
      [user, camera, level],
    );
  });
  return [200, {}];
}

async function deleteGrant(ctx: Ctx, _req: http.IncomingMessage, _url: URL, buf: Buffer): Promise<Result> {
  requireAdmin(ctx);
  const b = parseJsonBody(buf);
  if (typeof b.user !== 'string' || !NAME_RE.test(b.user)) throw bad('invalid user');
  if (!validGrantCamera(b.camera)) throw bad('invalid camera');
  const found = await withTx(async (c) => {
    await c.query('SELECT pg_advisory_xact_lock($1)', [ADMIN_LOCK]);
    const r = await c.query('DELETE FROM grants WHERE user_id = $1 AND camera = $2 RETURNING 1', [b.user, b.camera]);
    return r.rows.length > 0;
  });
  if (!found) throw new HttpError(404, 'no such grant');
  return [200, {}];
}

async function postEvent(ctx: Ctx, req: http.IncomingMessage, _url: URL, buf: Buffer): Promise<Result> {
  const b = parseJsonBody(buf);
  const ev = validateEventBody(b);
  const keyHeader = req.headers['idempotency-key'];
  let key: string | null = null;
  if (keyHeader !== undefined) {
    if (typeof keyHeader !== 'string') throw bad('invalid Idempotency-Key');
    const n = charLen(keyHeader);
    if (n < 1 || n > 100) throw bad('invalid Idempotency-Key');
    key = keyHeader;
  }
  if (levelFor(ctx, ev.camera) < 2) throw new HttpError(403, 'forbidden');

  const insertEvent = async (c: any): Promise<any> => {
    const r = await c.query(
      `INSERT INTO events (id, camera, at, kind, labels, note, version)
       VALUES ($1, $2, $3::bigint, $4, $5::jsonb, '', 1) RETURNING ${EVENT_COLS}`,
      [randomUUID(), ev.camera, String(ev.at), ev.kind, JSON.stringify(ev.labels)],
    );
    return eventJson(r.rows[0]);
  };

  if (key === null) {
    const out = await withTx(insertEvent);
    return [201, out];
  }

  const canon = JSON.stringify({ camera: ev.camera, at: ev.at, kind: ev.kind, labels: ev.labels });
  const k: string = key;
  const out = await withTx(async (c) => {
    const ins = await c.query(
      `INSERT INTO idem (user_id, key, body, response, created_at) VALUES ($1, $2, $3, NULL, now())
       ON CONFLICT (user_id, key) DO NOTHING RETURNING 1`,
      [ctx.id, k, canon],
    );
    if (ins.rows.length) {
      const e = await insertEvent(c);
      await c.query('UPDATE idem SET response = $3::jsonb WHERE user_id = $1 AND key = $2', [ctx.id, k, JSON.stringify(e)]);
      return e;
    }
    const cur = await c.query(
      `SELECT body, response, (created_at > now() - interval '24 hours') AS fresh
       FROM idem WHERE user_id = $1 AND key = $2 FOR UPDATE`,
      [ctx.id, k],
    );
    if (!cur.rows.length) throw new HttpError(409, 'idempotency key conflict, retry');
    const row = cur.rows[0];
    if (!row.fresh || row.response === null) {
      const e = await insertEvent(c);
      await c.query(
        'UPDATE idem SET body = $3, response = $4::jsonb, created_at = now() WHERE user_id = $1 AND key = $2',
        [ctx.id, k, canon, JSON.stringify(e)],
      );
      return e;
    }
    if (row.body !== canon) throw new HttpError(409, 'idempotency key reused with a different body');
    return row.response;
  });
  return [201, out];
}

async function getEvent(ctx: Ctx, _req: http.IncomingMessage, _url: URL, _buf: Buffer, id: string): Promise<Result> {
  const row = await getEventRow(id);
  if (!row || levelFor(ctx, row.camera) < 1) throw new HttpError(404, 'not found');
  return [200, eventJson(row)];
}

function parseIfMatch(v: string): number | null {
  let s = v.trim();
  if (s.startsWith('W/')) s = s.slice(2);
  if (s.length >= 2 && s.startsWith('"') && s.endsWith('"')) s = s.slice(1, -1);
  if (!/^[0-9]{1,10}$/.test(s)) return null;
  const n = Number(s);
  if (n > 2147483647) return null;
  return n;
}

async function patchEvent(ctx: Ctx, req: http.IncomingMessage, _url: URL, buf: Buffer, id: string): Promise<Result> {
  const row = await getEventRow(id);
  if (!row) throw new HttpError(404, 'not found');
  const lvl = levelFor(ctx, row.camera);
  if (lvl < 1) throw new HttpError(404, 'not found');
  if (lvl < 2) throw new HttpError(403, 'forbidden');
  const b = parseJsonBody(buf);
  if (typeof b.note !== 'string' || charLen(b.note) > 2000) throw bad('invalid note');
  const im = req.headers['if-match'];
  if (im === undefined || (typeof im === 'string' && im.trim() === '')) {
    throw new HttpError(428, 'If-Match required');
  }
  const version = typeof im === 'string' ? parseIfMatch(im) : null;
  if (version === null) throw new HttpError(412, 'version mismatch');
  const r = await pool.query(
    `UPDATE events SET note = $1, version = version + 1
     WHERE id = $2 AND version = $3 RETURNING ${EVENT_COLS}`,
    [b.note, id, version],
  );
  if (r.rows.length) return [200, eventJson(r.rows[0])];
  const still = await pool.query('SELECT 1 FROM events WHERE id = $1', [id]);
  if (!still.rows.length) throw new HttpError(404, 'not found');
  throw new HttpError(412, 'version mismatch');
}

async function deleteEvent(ctx: Ctx, _req: http.IncomingMessage, _url: URL, _buf: Buffer, id: string): Promise<Result> {
  const row = await getEventRow(id);
  if (!row) throw new HttpError(404, 'not found');
  const lvl = levelFor(ctx, row.camera);
  if (lvl < 1) throw new HttpError(404, 'not found');
  if (lvl < 2) throw new HttpError(403, 'forbidden');
  const r = await pool.query('DELETE FROM events WHERE id = $1 RETURNING 1', [id]);
  if (!r.rows.length) throw new HttpError(404, 'not found');
  return [200, {}];
}

async function listEvents(ctx: Ctx, _req: http.IncomingMessage, url: URL): Promise<Result> {
  const sp = url.searchParams;
  const get = (name: string): string | null => {
    const v = sp.get(name);
    return v === null || v === '' ? null : v;
  };
  const camera = get('camera');
  if (camera !== null && !NAME_RE.test(camera)) throw bad('invalid camera');
  const kind = get('kind');
  if (kind !== null && !KINDS.has(kind)) throw bad('invalid kind');
  const fromS = get('from');
  const from = fromS === null ? null : parseIntParam(fromS, 'from');
  const toS = get('to');
  const to = toS === null ? null : parseIntParam(toS, 'to');
  const limitS = get('limit');
  let limit = 50;
  if (limitS !== null) {
    if (!/^[0-9]{1,3}$/.test(limitS)) throw bad('invalid limit');
    limit = Number(limitS);
    if (limit < 1 || limit > 500) throw bad('invalid limit');
  }
  const afterS = get('after');
  const after = afterS === null ? null : decodeCursor(afterS);

  const where: string[] = [];
  const params: any[] = [];
  const add = (v: any): string => {
    params.push(v);
    return '$' + params.length;
  };

  if (ctx.role !== 'admin') {
    const hasStar = ctx.grants.has('*');
    if (!hasStar) {
      const cams = [...ctx.grants.keys()].filter((c) => c !== '*');
      if (cams.length === 0) return [200, { events: [], next: null }];
      where.push(`camera = ANY(${add(cams)}::text[])`);
    }
  }
  if (camera !== null) where.push(`camera = ${add(camera)}`);
  if (kind !== null) where.push(`kind = ${add(kind)}`);
  if (from !== null) where.push(`at >= ${add(String(from))}::bigint`);
  if (to !== null) where.push(`at < ${add(String(to))}::bigint`);
  if (after !== null) {
    const a = add(String(after.at));
    const i = add(after.id);
    where.push(`(at < ${a}::bigint OR (at = ${a}::bigint AND id < (${i}::text COLLATE "C")))`);
  }
  const sql =
    `SELECT ${EVENT_COLS} FROM events` +
    (where.length ? ' WHERE ' + where.join(' AND ') : '') +
    ` ORDER BY at DESC, id DESC LIMIT ${limit + 1}`;
  const r = await pool.query(sql, params);
  const rows = r.rows.slice(0, limit);
  const events = rows.map(eventJson);
  let next: string | null = null;
  if (r.rows.length > limit && events.length > 0) {
    const last = events[events.length - 1];
    next = encodeCursor(last.at, last.id);
  }
  return [200, { events, next }];
}

// ---------------------------------------------------------------------------
// Routing
// ---------------------------------------------------------------------------

type Route = { handler: Handler; param: string } | { status: number; allow?: string };

function methodTable(method: string, table: Record<string, Handler>, param: string): Route {
  const h = Object.prototype.hasOwnProperty.call(table, method) ? table[method] : undefined;
  if (h) return { handler: h, param };
  return { status: 405, allow: Object.keys(table).join(', ') };
}

function route(method: string, path: string): Route {
  const seg = path.split('/');
  if (seg[0] !== '') return { status: 404 };
  if (seg.length === 2) {
    if (seg[1] === 'me') return methodTable(method, { GET: getMe as Handler }, '');
    if (seg[1] === 'grants') return methodTable(method, { PUT: putGrant as Handler, DELETE: deleteGrant as Handler }, '');
    if (seg[1] === 'events') return methodTable(method, { GET: listEvents as Handler, POST: postEvent as Handler }, '');
    return { status: 404 };
  }
  if (seg.length === 3 && seg[2] !== '') {
    let param: string;
    try {
      param = decodeURIComponent(seg[2]);
    } catch {
      return { status: 404 };
    }
    if (seg[1] === 'users') return methodTable(method, { PUT: putUser, DELETE: deleteUser }, param);
    if (seg[1] === 'events') {
      return methodTable(method, { GET: getEvent, PATCH: patchEvent, DELETE: deleteEvent }, param);
    }
  }
  return { status: 404 };
}

// ---------------------------------------------------------------------------
// HTTP plumbing
// ---------------------------------------------------------------------------

function readBody(req: http.IncomingMessage): Promise<{ tooBig: boolean; buf: Buffer }> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    let tooBig = false;
    const cl = Number(req.headers['content-length']);
    if (Number.isFinite(cl) && cl > MAX_BODY) tooBig = true;
    req.on('data', (c: Buffer) => {
      size += c.length;
      if (size > MAX_BODY) {
        tooBig = true;
        chunks.length = 0;
      } else if (!tooBig) {
        chunks.push(c);
      }
    });
    req.on('end', () => resolve({ tooBig, buf: tooBig ? Buffer.alloc(0) : Buffer.concat(chunks) }));
    req.on('error', reject);
  });
}

function writeJson(res: http.ServerResponse, status: number, obj: any, extra?: Record<string, string>): void {
  const body = JSON.stringify(obj);
  const headers: Record<string, string | number> = {
    'Content-Type': 'application/json',
    'Content-Length': Buffer.byteLength(body),
  };
  if (extra) Object.assign(headers, extra);
  res.writeHead(status, headers);
  res.end(body);
}

async function handle(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
  let done = false;
  const send = (status: number, obj: any, extra?: Record<string, string>): void => {
    if (done) return;
    done = true;
    try {
      writeJson(res, status, obj, extra);
    } catch {
      // connection already gone
    }
  };
  let timer: NodeJS.Timeout | null = null;
  try {
    let url: URL;
    try {
      url = new URL(req.url || '/', 'http://localhost');
    } catch {
      const _ = await readBody(req);
      send(400, { error: 'bad url' });
      return;
    }
    const r = route(req.method || 'GET', url.pathname);
    const body = await readBody(req);
    if ('status' in r) {
      if (r.status === 405) send(405, { error: 'method not allowed' }, { Allow: r.allow || '' });
      else send(404, { error: 'not found' });
      return;
    }
    if (body.tooBig) {
      send(413, { error: 'body too large' });
      return;
    }
    timer = setTimeout(() => send(503, { error: 'database unavailable' }), REQUEST_DEADLINE_MS);
    await ensureSchema();
    const ctx = await authenticate(req);
    const [status, out] = await r.handler(ctx, req, url, body.buf, r.param);
    send(status, out);
  } catch (e) {
    if (e instanceof HttpError) {
      send(e.status, { error: e.message });
    } else {
      console.error('request failed:', (e as any)?.message ?? e);
      send(503, { error: 'database unavailable' });
    }
  } finally {
    if (timer) clearTimeout(timer);
  }
}

const server = http.createServer((req, res) => {
  handle(req, res).catch(() => {
    try {
      if (!res.headersSent) writeJson(res, 500, { error: 'internal error' });
    } catch {
      // ignore
    }
  });
});
server.on('clientError', (_err, socket) => {
  try {
    socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
  } catch {
    // ignore
  }
});
server.listen(PORT, '127.0.0.1', () => {
  console.log(`listening on 127.0.0.1:${PORT}`);
});

// Prepare the schema in the background; requests retry it if this fails.
ensureSchema().catch(() => {});
