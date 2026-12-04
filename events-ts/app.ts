// Events service: detection events in PostgreSQL with users, grants and access control.
// Run as `node app.ts` (Node 24 strips the types). Only erasable TypeScript is used.

import http from 'node:http';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { randomUUID } from 'node:crypto';
import pg from 'pg';

const PORT = Number(process.env.PORT ?? 8080);
const DATABASE_URL = process.env.DATABASE_URL ?? '';
const ADMIN = process.env.ADMIN ?? '';

const NAME_RE = /^[a-z0-9-]{1,40}$/;
const KINDS = new Set(['person', 'vehicle', 'animal', 'motion']);
const ROLES = new Set(['admin', 'member', 'device']);
const LEVELS = new Set(['view', 'manage']);
const MAX_BODY = 64 * 1024;
const DEADLINE_MS = 1800;
const USERS_LOCK = 727001;
const SCHEMA_LOCK = 727002;

class HttpError extends Error {
  status: number;
  constructor(status: number, message?: string) {
    super(message ?? 'error ' + status);
    this.status = status;
  }
}

// ---------------------------------------------------------------- database

const pool = new pg.Pool({
  connectionString: DATABASE_URL,
  max: 10,
  connectionTimeoutMillis: 1500,
  idleTimeoutMillis: 10000,
  query_timeout: 1700,
  keepAlive: true,
});
pool.on('error', () => { /* idle client died; the pool drops it */ });
pool.on('connect', (c: any) => { c.on('error', () => { /* handled by the failing query */ }); });

function isDbError(e: any): boolean {
  return !!e && typeof e.severity === 'string' && typeof e.code === 'string';
}

async function rollbackRelease(c: any, e: unknown): Promise<void> {
  if (e instanceof HttpError || isDbError(e)) {
    let ok = true;
    try { await c.query('ROLLBACK'); } catch { ok = false; }
    c.release(ok ? undefined : true);
  } else {
    c.release(true);
  }
}

async function tx<T>(fn: (c: any) => Promise<T>): Promise<T> {
  for (let attempt = 0; ; attempt++) {
    const c: any = await pool.connect();
    try {
      await c.query('BEGIN');
      const r = await fn(c);
      await c.query('COMMIT');
      c.release();
      return r;
    } catch (e: any) {
      await rollbackRelease(c, e);
      const code = e && e.code;
      if ((code === '40001' || code === '40P01') && attempt < 2) continue;
      throw e;
    }
  }
}

async function q(sql: string, params: unknown[] = []): Promise<any> {
  return pool.query(sql, params);
}

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS users (
  id text COLLATE "C" PRIMARY KEY,
  role text NOT NULL
);
CREATE TABLE IF NOT EXISTS grants (
  user_id text COLLATE "C" NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  camera text COLLATE "C" NOT NULL,
  level text NOT NULL,
  PRIMARY KEY (user_id, camera)
);
CREATE TABLE IF NOT EXISTS events (
  id text COLLATE "C" PRIMARY KEY,
  camera text COLLATE "C" NOT NULL,
  at bigint NOT NULL,
  kind text NOT NULL,
  labels text NOT NULL,
  note text NOT NULL,
  version integer NOT NULL
);
CREATE INDEX IF NOT EXISTS events_at_id ON events (at DESC, id DESC);
CREATE INDEX IF NOT EXISTS events_cam_at_id ON events (camera, at DESC, id DESC);
CREATE TABLE IF NOT EXISTS idempotency (
  user_id text COLLATE "C" NOT NULL,
  key text COLLATE "C" NOT NULL,
  fingerprint text NOT NULL,
  event_id text NOT NULL,
  response text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id, key)
);
`;

const BOOTSTRAP_SQL =
  `INSERT INTO users (id, role) SELECT $1::text, 'admin' WHERE NOT EXISTS (SELECT 1 FROM users) ON CONFLICT DO NOTHING`;

let schemaReady = false;
let schemaPromise: Promise<void> | null = null;

async function initSchema(): Promise<void> {
  await tx(async (c) => {
    await c.query('SELECT pg_advisory_xact_lock($1)', [SCHEMA_LOCK]);
    await c.query(SCHEMA_SQL);
    if (ADMIN) await c.query(BOOTSTRAP_SQL, [ADMIN]);
  });
}

function ensureSchema(): Promise<void> {
  if (schemaReady) return Promise.resolve();
  if (!schemaPromise) {
    schemaPromise = initSchema().then(
      () => { schemaReady = true; },
      (e) => { schemaPromise = null; throw e; },
    );
  }
  return schemaPromise;
}

// ---------------------------------------------------------------- callers

type Grant = { camera: string; level: string };
type Caller = { id: string; role: string; grants: Grant[] };

async function loadCaller(id: string): Promise<Caller | null> {
  const r = await q(
    'SELECT u.role, g.camera, g.level FROM users u LEFT JOIN grants g ON g.user_id = u.id WHERE u.id = $1',
    [id],
  );
  if (r.rows.length === 0) return null;
  const grants: Grant[] = [];
  for (const row of r.rows) {
    if (row.camera !== null && row.camera !== undefined) grants.push({ camera: row.camera, level: row.level });
  }
  return { id, role: r.rows[0].role, grants };
}

async function authenticate(req: IncomingMessage): Promise<Caller> {
  const h = req.headers['x-user'];
  if (typeof h !== 'string' || !NAME_RE.test(h)) throw new HttpError(401, 'unauthenticated');
  await ensureSchema();
  let c = await loadCaller(h);
  if (!c && ADMIN) {
    await q(BOOTSTRAP_SQL, [ADMIN]);
    c = await loadCaller(h);
  }
  if (!c) throw new HttpError(401, 'unauthenticated');
  return c;
}

// 0 = nothing, 1 = view, 2 = manage
function levelOn(c: Caller, camera: string): number {
  if (c.role === 'admin') return 2;
  let best = 0;
  for (const g of c.grants) {
    if (g.camera === camera || g.camera === '*') best = Math.max(best, g.level === 'manage' ? 2 : 1);
  }
  if (c.role === 'device' && best > 1) best = 1;
  return best;
}

function requireAdmin(c: Caller): void {
  if (c.role !== 'admin') throw new HttpError(403, 'forbidden');
}

// ---------------------------------------------------------------- validation

function bad(msg: string): HttpError {
  return new HttpError(400, msg);
}

function parseObject(raw: Buffer): Record<string, unknown> {
  if (raw.length === 0) throw bad('body required');
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(raw);
  } catch {
    throw bad('body is not UTF-8');
  }
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    throw bad('body is not JSON');
  }
  if (v === null || typeof v !== 'object' || Array.isArray(v)) throw bad('body must be an object');
  return v as Record<string, unknown>;
}

function cpLen(s: string): number {
  let n = 0;
  for (const _ of s) n++;
  return n;
}

function needName(v: unknown, field: string): string {
  if (typeof v !== 'string' || !NAME_RE.test(v)) throw bad('invalid ' + field);
  return v;
}

function needCameraOrStar(v: unknown): string {
  if (v === '*') return '*';
  return needName(v, 'camera');
}

function parseUInt(s: string, field: string): number {
  if (!/^[0-9]{1,16}$/.test(s)) throw bad('invalid ' + field);
  const n = Number(s);
  if (!Number.isSafeInteger(n)) throw bad('invalid ' + field);
  return n;
}

// ---------------------------------------------------------------- events

type EventOut = {
  id: string; camera: string; at: number; kind: string; labels: string[]; note: string; version: number;
};

function toEvent(r: any): EventOut {
  return {
    id: r.id,
    camera: r.camera,
    at: Number(r.at),
    kind: r.kind,
    labels: JSON.parse(r.labels),
    note: JSON.parse(r.note),
    version: Number(r.version),
  };
}

async function fetchEvent(id: string): Promise<EventOut | null> {
  if (id.includes('\u0000')) return null;
  const r = await q('SELECT * FROM events WHERE id = $1', [id]);
  return r.rows.length ? toEvent(r.rows[0]) : null;
}

function encodeCursor(at: number, id: string): string {
  return Buffer.from(JSON.stringify([at, id]), 'utf8').toString('base64url');
}

function decodeCursor(s: string): { at: number; id: string } {
  if (!/^[A-Za-z0-9_-]{1,400}$/.test(s)) throw bad('invalid after');
  let v: unknown;
  try {
    v = JSON.parse(Buffer.from(s, 'base64url').toString('utf8'));
  } catch {
    throw bad('invalid after');
  }
  if (!Array.isArray(v) || v.length !== 2) throw bad('invalid after');
  const [at, id] = v;
  if (typeof at !== 'number' || !Number.isSafeInteger(at) || at < 0) throw bad('invalid after');
  if (typeof id !== 'string' || id.length === 0 || id.length > 200 || id.includes('\u0000')) throw bad('invalid after');
  return { at, id };
}

// ---------------------------------------------------------------- handlers

type Ctx = { req: IncomingMessage; caller: Caller; params: string[]; raw: Buffer; query: URLSearchParams };
type Result = [number, unknown];
type Handler = (ctx: Ctx) => Promise<Result>;

async function handleMe(ctx: Ctx): Promise<Result> {
  const c = ctx.caller;
  const grants = [...c.grants].sort((a, b) => (a.camera < b.camera ? -1 : a.camera > b.camera ? 1 : 0));
  return [200, { user: c.id, role: c.role, grants: grants.map((g) => ({ camera: g.camera, level: g.level })) }];
}

async function putUser(ctx: Ctx): Promise<Result> {
  requireAdmin(ctx.caller);
  const id = ctx.params[0];
  const body = parseObject(ctx.raw);
  if (!NAME_RE.test(id)) throw bad('invalid user id');
  const role = body.role;
  if (typeof role !== 'string' || !ROLES.has(role)) throw bad('invalid role');
  await tx(async (c) => {
    await c.query('SELECT pg_advisory_xact_lock($1)', [USERS_LOCK]);
    const cur = await c.query('SELECT role FROM users WHERE id = $1', [id]);
    const curRole: string | null = cur.rows.length ? cur.rows[0].role : null;
    if (curRole === 'admin' && role !== 'admin') {
      const n = await c.query(`SELECT count(*)::int AS n FROM users WHERE role = 'admin'`);
      if (n.rows[0].n <= 1) throw new HttpError(409, 'cannot demote the last admin');
    }
    if (role === 'device' && curRole !== null) {
      const m = await c.query(`SELECT 1 FROM grants WHERE user_id = $1 AND level = 'manage' LIMIT 1`, [id]);
      if (m.rows.length) throw new HttpError(409, 'user has a manage grant');
    }
    await c.query(
      'INSERT INTO users (id, role) VALUES ($1, $2) ON CONFLICT (id) DO UPDATE SET role = EXCLUDED.role',
      [id, role],
    );
  });
  return [200, {}];
}

async function deleteUser(ctx: Ctx): Promise<Result> {
  requireAdmin(ctx.caller);
  const id = ctx.params[0];
  if (!NAME_RE.test(id)) throw new HttpError(404, 'no such user');
  await tx(async (c) => {
    await c.query('SELECT pg_advisory_xact_lock($1)', [USERS_LOCK]);
    const cur = await c.query('SELECT role FROM users WHERE id = $1', [id]);
    if (!cur.rows.length) throw new HttpError(404, 'no such user');
    if (cur.rows[0].role === 'admin') {
      const n = await c.query(`SELECT count(*)::int AS n FROM users WHERE role = 'admin'`);
      if (n.rows[0].n <= 1) throw new HttpError(409, 'cannot delete the last admin');
    }
    await c.query('DELETE FROM idempotency WHERE user_id = $1', [id]);
    await c.query('DELETE FROM users WHERE id = $1', [id]);
  });
  return [200, {}];
}

async function putGrant(ctx: Ctx): Promise<Result> {
  requireAdmin(ctx.caller);
  const body = parseObject(ctx.raw);
  const user = needName(body.user, 'user');
  const camera = needCameraOrStar(body.camera);
  const level = body.level;
  if (typeof level !== 'string' || !LEVELS.has(level)) throw bad('invalid level');
  await tx(async (c) => {
    await c.query('SELECT pg_advisory_xact_lock($1)', [USERS_LOCK]);
    const u = await c.query('SELECT role FROM users WHERE id = $1', [user]);
    if (!u.rows.length) throw new HttpError(404, 'no such user');
    if (u.rows[0].role === 'device' && level === 'manage') throw new HttpError(422, 'a device cannot manage');
    await c.query(
      'INSERT INTO grants (user_id, camera, level) VALUES ($1, $2, $3) ON CONFLICT (user_id, camera) DO UPDATE SET level = EXCLUDED.level',
      [user, camera, level],
    );
  });
  return [200, {}];
}

async function deleteGrant(ctx: Ctx): Promise<Result> {
  requireAdmin(ctx.caller);
  const body = parseObject(ctx.raw);
  const user = needName(body.user, 'user');
  const camera = needCameraOrStar(body.camera);
  const r = await q('DELETE FROM grants WHERE user_id = $1 AND camera = $2 RETURNING 1', [user, camera]);
  if (!r.rows.length) throw new HttpError(404, 'no such grant');
  return [200, {}];
}

async function createEvent(ctx: Ctx): Promise<Result> {
  const body = parseObject(ctx.raw);
  const camera = needName(body.camera, 'camera');
  const at = body.at;
  if (typeof at !== 'number' || !Number.isSafeInteger(at) || at < 0) throw bad('invalid at');
  const kind = body.kind;
  if (typeof kind !== 'string' || !KINDS.has(kind)) throw bad('invalid kind');
  const labelsIn = body.labels;
  if (!Array.isArray(labelsIn) || labelsIn.length > 16) throw bad('invalid labels');
  const labels: string[] = [];
  const seen = new Set<string>();
  for (const l of labelsIn) {
    if (typeof l !== 'string') throw bad('invalid label');
    const n = cpLen(l);
    if (n < 1 || n > 40) throw bad('invalid label');
    if (seen.has(l)) throw bad('duplicate label');
    seen.add(l);
    labels.push(l);
  }

  const keyHeader = ctx.req.headers['idempotency-key'];
  let key: string | null = null;
  if (keyHeader !== undefined) {
    if (typeof keyHeader !== 'string' || keyHeader.length < 1 || keyHeader.length > 100 || keyHeader.includes('\u0000')) {
      throw bad('invalid Idempotency-Key');
    }
    key = keyHeader;
  }

  if (levelOn(ctx.caller, camera) < 2) throw new HttpError(403, 'forbidden');

  const ev: EventOut = { id: randomUUID(), camera, at, kind, labels, note: '', version: 1 };
  const insertSql =
    'INSERT INTO events (id, camera, at, kind, labels, note, version) VALUES ($1, $2, $3, $4, $5, $6, 1)';
  const insertParams = [ev.id, camera, String(at), kind, JSON.stringify(labels), JSON.stringify('')];

  if (key === null) {
    await q(insertSql, insertParams);
    return [201, ev];
  }

  const userId = ctx.caller.id;
  const fingerprint = JSON.stringify([camera, at, kind, labels]);
  return tx(async (c): Promise<Result> => {
    await c.query(
      `DELETE FROM idempotency WHERE user_id = $1 AND key = $2 AND created_at < now() - interval '24 hours'`,
      [userId, key],
    );
    const ins = await c.query(
      `INSERT INTO idempotency (user_id, key, fingerprint, event_id, response, created_at)
       VALUES ($1, $2, $3, $4, $5, now()) ON CONFLICT DO NOTHING RETURNING 1`,
      [userId, key, fingerprint, ev.id, JSON.stringify(ev)],
    );
    if (ins.rows.length) {
      await c.query(insertSql, insertParams);
      return [201, ev];
    }
    const prev = await c.query(
      'SELECT fingerprint, event_id, response FROM idempotency WHERE user_id = $1 AND key = $2',
      [userId, key],
    );
    if (!prev.rows.length) throw new HttpError(409, 'idempotency key in flux, retry');
    if (prev.rows[0].fingerprint !== fingerprint) throw new HttpError(409, 'idempotency key reused with a different body');
    const cur = await c.query('SELECT * FROM events WHERE id = $1', [prev.rows[0].event_id]);
    if (cur.rows.length) return [201, toEvent(cur.rows[0])];
    return [201, JSON.parse(prev.rows[0].response)];
  });
}

async function getEvent(ctx: Ctx): Promise<Result> {
  const ev = await fetchEvent(ctx.params[0]);
  if (!ev || levelOn(ctx.caller, ev.camera) < 1) throw new HttpError(404, 'no such event');
  return [200, ev];
}

function parseIfMatch(h: string): number | null {
  let s = h.trim();
  if (s.startsWith('W/')) s = s.slice(2);
  if (s.length >= 2 && s.startsWith('"') && s.endsWith('"')) s = s.slice(1, -1);
  if (!/^[0-9]{1,9}$/.test(s)) return null; // fits the int4 version column
  return Number(s);
}

async function patchEvent(ctx: Ctx): Promise<Result> {
  const body = parseObject(ctx.raw);
  const note = body.note;
  if (typeof note !== 'string' || cpLen(note) > 2000) throw bad('invalid note');
  const id = ctx.params[0];
  const ev = await fetchEvent(id);
  if (!ev) throw new HttpError(404, 'no such event');
  const lvl = levelOn(ctx.caller, ev.camera);
  if (lvl < 1) throw new HttpError(404, 'no such event');
  if (lvl < 2) throw new HttpError(403, 'forbidden');
  const im = ctx.req.headers['if-match'];
  if (im === undefined) throw new HttpError(428, 'If-Match required');
  const version = parseIfMatch(String(im));
  if (version === null) throw new HttpError(412, 'version is not current');
  const r = await q(
    'UPDATE events SET note = $1, version = version + 1 WHERE id = $2 AND version = $3 RETURNING *',
    [JSON.stringify(note), id, version],
  );
  if (r.rows.length) return [200, toEvent(r.rows[0])];
  const again = await fetchEvent(id);
  if (!again) throw new HttpError(404, 'no such event');
  throw new HttpError(412, 'version is not current');
}

async function deleteEvent(ctx: Ctx): Promise<Result> {
  const id = ctx.params[0];
  const ev = await fetchEvent(id);
  if (!ev) throw new HttpError(404, 'no such event');
  const lvl = levelOn(ctx.caller, ev.camera);
  if (lvl < 1) throw new HttpError(404, 'no such event');
  if (lvl < 2) throw new HttpError(403, 'forbidden');
  const r = await q('DELETE FROM events WHERE id = $1 RETURNING 1', [id]);
  if (!r.rows.length) throw new HttpError(404, 'no such event');
  return [200, {}];
}

async function listEvents(ctx: Ctx): Promise<Result> {
  const qp = ctx.query;
  const get = (name: string): string | null => {
    const v = qp.get(name);
    return v === null || v === '' ? null : v;
  };
  const cameraP = get('camera');
  const kindP = get('kind');
  const fromP = get('from');
  const toP = get('to');
  const limitP = get('limit');
  const afterP = get('after');

  if (cameraP !== null && !NAME_RE.test(cameraP)) throw bad('invalid camera');
  if (kindP !== null && !KINDS.has(kindP)) throw bad('invalid kind');
  const from = fromP === null ? null : parseUInt(fromP, 'from');
  const to = toP === null ? null : parseUInt(toP, 'to');
  let limit = 50;
  if (limitP !== null) {
    limit = parseUInt(limitP, 'limit');
    if (limit < 1 || limit > 500) throw bad('invalid limit');
  }
  const after = afterP === null ? null : decodeCursor(afterP);

  const conds: string[] = [];
  const params: unknown[] = [];
  const p = (v: unknown): string => {
    params.push(v);
    return '$' + params.length;
  };

  const c = ctx.caller;
  if (c.role !== 'admin') {
    const cams = c.grants.map((g) => g.camera);
    if (!cams.includes('*')) {
      if (cams.length === 0) return [200, { events: [], next: null }];
      conds.push(`camera = ANY(${p(cams)}::text[])`);
    }
  }
  if (cameraP !== null) conds.push(`camera = ${p(cameraP)}`);
  if (kindP !== null) conds.push(`kind = ${p(kindP)}`);
  if (from !== null) conds.push(`at >= ${p(String(from))}::bigint`);
  if (to !== null) conds.push(`at < ${p(String(to))}::bigint`);
  if (after !== null) conds.push(`(at, id) < (${p(String(after.at))}::bigint, ${p(after.id)}::text)`);

  const where = conds.length ? 'WHERE ' + conds.join(' AND ') : '';
  const sql = `SELECT * FROM events ${where} ORDER BY at DESC, id DESC LIMIT ${p(limit + 1)}`;
  const r = await q(sql, params);
  const rows = r.rows.slice(0, limit).map(toEvent);
  let next: string | null = null;
  if (r.rows.length > limit && rows.length > 0) {
    const last = rows[rows.length - 1];
    next = encodeCursor(last.at, last.id);
  }
  return [200, { events: rows, next }];
}

// ---------------------------------------------------------------- routing

type Route = { methods: Record<string, Handler>; params: string[] };

function matchRoute(pathname: string): Route | null {
  const segs = pathname.split('/');
  if (segs[0] !== '') return null;
  const s = segs.slice(1);
  let d: string[];
  try {
    d = s.map((x) => decodeURIComponent(x));
  } catch {
    return null;
  }
  if (s.length === 1) {
    if (s[0] === 'me') return { methods: { GET: handleMe }, params: [] };
    if (s[0] === 'grants') return { methods: { PUT: putGrant, DELETE: deleteGrant }, params: [] };
    if (s[0] === 'events') return { methods: { GET: listEvents, POST: createEvent }, params: [] };
  } else if (s.length === 2 && d[1] !== '') {
    if (s[0] === 'users') return { methods: { PUT: putUser, DELETE: deleteUser }, params: [d[1]] };
    if (s[0] === 'events') {
      return { methods: { GET: getEvent, PATCH: patchEvent, DELETE: deleteEvent }, params: [d[1]] };
    }
  }
  return null;
}

function readBody(req: IncomingMessage): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const cl = req.headers['content-length'];
    if (cl !== undefined && Number(cl) > MAX_BODY) {
      req.resume();
      reject(new HttpError(413, 'body too large'));
      return;
    }
    const chunks: Buffer[] = [];
    let size = 0;
    let finished = false;
    req.on('data', (ch: Buffer) => {
      if (finished) return;
      size += ch.length;
      if (size > MAX_BODY) {
        finished = true;
        chunks.length = 0;
        reject(new HttpError(413, 'body too large'));
        return;
      }
      chunks.push(ch);
    });
    req.on('end', () => {
      if (finished) return;
      finished = true;
      resolve(Buffer.concat(chunks));
    });
    req.on('error', () => {
      if (finished) return;
      finished = true;
      reject(new HttpError(400, 'bad request body'));
    });
  });
}

function isUnavailable(e: any): boolean {
  if (isDbError(e)) {
    const code: string = e.code;
    return /^(08|57|53|40|55|58|XX)/.test(code);
  }
  return true; // network errors, connect timeouts, query timeouts
}

async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
  let done = false;
  let timer: NodeJS.Timeout | undefined = undefined;
  const send = (status: number, body: unknown, headers: Record<string, string> = {}): void => {
    if (done) return;
    done = true;
    if (timer) clearTimeout(timer);
    const data = JSON.stringify(body);
    try {
      res.writeHead(status, {
        'Content-Type': 'application/json',
        'Content-Length': String(Buffer.byteLength(data)),
        ...headers,
      });
      res.end(data);
    } catch {
      /* socket gone */
    }
  };
  timer = setTimeout(() => send(503, { error: 'database unavailable' }), DEADLINE_MS);

  try {
    let url: URL;
    try {
      url = new URL(req.url ?? '/', 'http://localhost');
    } catch {
      send(404, { error: 'not found' });
      return;
    }
    const route = matchRoute(url.pathname);
    if (!route) {
      send(404, { error: 'not found' });
      return;
    }
    const method = req.method ?? 'GET';
    const handler = route.methods[method];
    if (!handler) {
      send(405, { error: 'method not allowed' }, { Allow: Object.keys(route.methods).join(', ') });
      return;
    }
    let raw: Buffer;
    try {
      raw = await readBody(req);
    } catch (e) {
      if (e instanceof HttpError && e.status === 413) {
        send(413, { error: 'body too large' }, { Connection: 'close' });
        return;
      }
      throw e;
    }
    const caller = await authenticate(req);
    const [status, body] = await handler({ req, caller, params: route.params, raw, query: url.searchParams });
    send(status, body);
  } catch (e: any) {
    if (e instanceof HttpError) {
      send(e.status, { error: e.message });
    } else if (isUnavailable(e)) {
      send(503, { error: 'database unavailable' });
    } else {
      console.error(e);
      send(500, { error: 'internal error' });
    }
  }
}

// ---------------------------------------------------------------- start

process.on('uncaughtException', (e) => { console.error('uncaught', e); });
process.on('unhandledRejection', (e) => { console.error('unhandled', e); });

const server = http.createServer((req, res) => {
  handle(req, res).catch((e) => {
    console.error(e);
    try {
      if (!res.headersSent) {
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end('{"error":"internal error"}');
      }
    } catch {
      /* ignore */
    }
  });
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`events listening on 127.0.0.1:${PORT}`);
});

// Prepare the schema in the background; requests retry it if this fails.
ensureSchema().catch(() => { /* database not reachable yet */ });
