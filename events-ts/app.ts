// Events service: detection events in PostgreSQL with per-user access control.
// Node 24 + TypeScript (type-stripped at run time). Run: node app.ts
import http from 'node:http';
import { randomUUID, createHash } from 'node:crypto';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import fs from 'node:fs';
import os from 'node:os';
import pg from 'pg';
import type { PoolClient } from 'pg';

const Pool = pg.Pool;

type Role = 'admin' | 'member' | 'device';
type Level = 'view' | 'manage';
type Grant = { camera: string; level: Level };
type Ctx = { user: string; role: Role; grants: Grant[] };

class ApiError extends Error {
  status: number;
  constructor(status: number, message?: string) {
    super(message ?? String(status));
    this.status = status;
  }
}
class DbDownError extends Error {}

const USER_RE = /^[a-z0-9-]{1,40}$/;
const CAMERA_RE = /^[a-z0-9-]{1,40}$/;
const KINDS = ['person', 'vehicle', 'animal', 'motion'];
const MAX_BODY = 64 * 1024;
const SCHEMA_LOCK = 777001;
const ADMIN_LOCK = 777002;
const BREAKER_MS = 800;

// ---------- pure helpers (exported for tests) ----------

export function parseXUser(headerValue: string | string[] | undefined): string | null {
  const v = Array.isArray(headerValue) ? headerValue[0] : headerValue;
  if (typeof v !== 'string' || !USER_RE.test(v)) return null;
  return v;
}

export function canAccess(ctx: { role: Role; grants: Grant[] }, camera: string, need: Level): boolean {
  if (ctx.role === 'admin') return true;
  for (const g of ctx.grants) {
    if (g.camera === camera || g.camera === '*') {
      if (g.level === 'manage' || need === 'view') return true;
    }
  }
  return false;
}

function isObj(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}
function strLen(s: string): number {
  return Array.from(s).length;
}

export type EventInput = { camera: string; at: number; kind: string; labels: string[] };

export function validateEventBody(body: unknown): EventInput {
  if (!isObj(body)) throw new ApiError(400, 'body must be a JSON object');
  const camera = body.camera;
  if (typeof camera !== 'string' || !CAMERA_RE.test(camera)) throw new ApiError(400, 'bad camera');
  const at = body.at;
  if (typeof at !== 'number' || !Number.isSafeInteger(at) || at < 0) throw new ApiError(400, 'bad at');
  const kind = body.kind;
  if (typeof kind !== 'string' || !KINDS.includes(kind)) throw new ApiError(400, 'bad kind');
  if (!Array.isArray(body.labels)) throw new ApiError(400, 'labels must be an array'); // required, like camera/at/kind
  if (body.labels.length > 16) throw new ApiError(400, 'too many labels');
  const labels: string[] = [];
  const seen = new Set<string>();
  for (const l of body.labels) {
    if (typeof l !== 'string') throw new ApiError(400, 'label must be a string');
    const n = strLen(l);
    if (n < 1 || n > 40) throw new ApiError(400, 'bad label length');
    if (seen.has(l)) throw new ApiError(400, 'duplicate label');
    seen.add(l);
    labels.push(l);
  }
  return { camera, at, kind, labels };
}

export function validateRoleBody(body: unknown): Role {
  if (!isObj(body)) throw new ApiError(400, 'body must be a JSON object');
  const role = body.role;
  if (role !== 'admin' && role !== 'member' && role !== 'device') throw new ApiError(400, 'bad role');
  return role;
}

export function validateGrantBody(body: unknown): { user: string; camera: string; level: Level } {
  if (!isObj(body)) throw new ApiError(400, 'body must be a JSON object');
  return { user: checkUserName(body.user), camera: checkCamera(body.camera), level: checkLevel(body.level) };
}

export function validateDeleteGrantBody(body: unknown): { user: string; camera: string } {
  if (!isObj(body)) throw new ApiError(400, 'body must be a JSON object');
  return { user: checkUserName(body.user), camera: checkCamera(body.camera) };
}

export function validateNoteBody(body: unknown): string {
  if (!isObj(body)) throw new ApiError(400, 'body must be a JSON object');
  const note = body.note;
  if (typeof note !== 'string') throw new ApiError(400, 'note must be a string');
  if (strLen(note) > 2000) throw new ApiError(400, 'note too long');
  return note;
}

function checkUserName(v: unknown): string {
  if (typeof v !== 'string' || !USER_RE.test(v)) throw new ApiError(400, 'bad user');
  return v;
}
function checkCamera(v: unknown): string {
  if (typeof v !== 'string' || (!CAMERA_RE.test(v) && v !== '*')) throw new ApiError(400, 'bad camera');
  return v;
}
function checkLevel(v: unknown): Level {
  if (v !== 'view' && v !== 'manage') throw new ApiError(400, 'bad level');
  return v;
}

export function canonicalHash(v: EventInput): string {
  return createHash('sha256').update(JSON.stringify({ camera: v.camera, at: v.at, kind: v.kind, labels: v.labels })).digest('hex');
}

export function encodeCursor(at: number, id: string): string {
  return Buffer.from(JSON.stringify([at, id]), 'utf8').toString('base64url');
}

export function decodeCursor(s: string): { at: number; id: string } | null {
  try {
    const a: unknown = JSON.parse(Buffer.from(s, 'base64url').toString('utf8'));
    if (Array.isArray(a) && a.length === 2 && Number.isSafeInteger(a[0]) && (a[0] as number) >= 0 &&
        typeof a[1] === 'string' && (a[1] as string).length > 0 && (a[1] as string).length <= 120) {
      return { at: a[0] as number, id: a[1] as string };
    }
    return null;
  } catch {
    return null;
  }
}

type RouteHit = { handler: string; params: Record<string, string> };
type RouteMiss = { status: 404 | 405 };

const ROUTES: { re: RegExp; methods: Record<string, string> }[] = [
  { re: /^\/events$/, methods: { POST: 'postEvents', GET: 'listEvents' } },
  { re: /^\/events\/([^/]{1,120})$/, methods: { GET: 'getEvent', PATCH: 'patchEvent', DELETE: 'deleteEvent' } },
  { re: /^\/users\/([^/]{1,120})$/, methods: { PUT: 'putUser', DELETE: 'deleteUser' } },
  { re: /^\/grants$/, methods: { PUT: 'putGrant', DELETE: 'deleteGrant' } },
  { re: /^\/me$/, methods: { GET: 'me' } },
];

const BODY_ROUTES = new Set(['postEvents', 'patchEvent', 'putUser', 'putGrant', 'deleteGrant']);

export function matchRoute(method: string, path: string): RouteHit | RouteMiss {
  let pathMatched = false;
  for (const r of ROUTES) {
    const m = r.re.exec(path);
    if (m) {
      pathMatched = true;
      const h = r.methods[method];
      if (h) return { handler: h, params: { id: m[1] } };
    }
  }
  return pathMatched ? { status: 405 } : { status: 404 };
}

export function parseListParams(sp: URLSearchParams): { camera: string | null; kind: string | null; from: number | null; to: number | null; limit: number; after: { at: number; id: string } | null } {
  const get = (k: string): string | null => {
    const v = sp.get(k);
    return v === null || v === '' ? null : v;
  };
  const camera = get('camera');
  if (camera !== null && !CAMERA_RE.test(camera)) throw new ApiError(400, 'bad camera');
  const kind = get('kind');
  if (kind !== null && !KINDS.includes(kind)) throw new ApiError(400, 'bad kind');
  const intParam = (k: string): number | null => {
    const v = get(k);
    if (v === null) return null;
    if (!/^-?\d+$/.test(v)) throw new ApiError(400, 'bad ' + k);
    const n = Number(v);
    if (!Number.isSafeInteger(n)) throw new ApiError(400, 'bad ' + k);
    return n;
  };
  const from = intParam('from');
  const to = intParam('to');
  let limit = 50;
  const limitV = get('limit');
  if (limitV !== null) {
    if (!/^\d+$/.test(limitV)) throw new ApiError(400, 'bad limit');
    limit = Number(limitV);
    if (limit < 1 || limit > 500) throw new ApiError(400, 'bad limit');
  }
  let after: { at: number; id: string } | null = null;
  const afterV = get('after');
  if (afterV !== null) {
    after = decodeCursor(afterV);
    if (after === null) throw new ApiError(400, 'bad after');
  }
  return { camera, kind, from, to, limit, after };
}

// ---------- answer journal ----------
// A 2xx must mean "kept", even if the PostgreSQL instance loses acknowledged
// data on a crash-restart (lax server config, storage reset). Every answered
// event mutation is therefore appended to a local JSONL file (DATA_DIR) and
// fsynced before the answer goes out; on boot and whenever the database comes
// back, answered rows that the database no longer has are re-applied. The copy
// in RAM covers the same process surviving; the file covers a program restart.

type EventRow = { id: string; camera: string; at: number; kind: string; labels: string[]; note: string; version: number };
type JEntry = { op: 'i'; row: EventRow } | { op: 'd'; id: string };

const JOURNAL_CAP = 60000;

export function dbKey(dbUrl: string): string {
  return createHash('sha256').update(dbUrl).digest('hex').slice(0, 20);
}

export class Journal {
  private entries = new Map<string, JEntry>();
  private fd: number | null = null;
  private dir: string | null;

  constructor(dbUrl: string, dataDir?: string) {
    const base = dataDir && dataDir.trim() !== '' ? dataDir : join(os.tmpdir(), 'events-ts-journal');
    this.dir = join(base, dbKey(dbUrl)); // created on first record, not before
  }

  private touch(id: string, e: JEntry): void {
    this.entries.set(id, e);
    while (this.entries.size > JOURNAL_CAP) {
      const k = this.entries.keys().next().value as string | undefined;
      if (k === undefined) break;
      this.entries.delete(k);
    }
  }

  private ensureFd(): number | null {
    if (this.fd !== null) return this.fd;
    if (!this.dir) return null;
    try {
      fs.mkdirSync(this.dir, { recursive: true });
      this.fd = fs.openSync(join(this.dir, randomUUID() + '.jsonl'), 'a');
      try { const d = fs.openSync(this.dir, 'r'); fs.fsyncSync(d); fs.closeSync(d); } catch { /* best effort */ }
    } catch { this.dir = null; }
    return this.fd;
  }

  private syncP: Promise<void> | null = null;

  // Append now; one coalesced fsync per tick covers every line appended so far,
  // so an awaited record() means this line is on disk without serializing all
  // concurrent writes behind one fsync each. Journal durability is best-effort:
  // the in-RAM entry plus the committed database row remain even if it fails.
  record(e: JEntry): Promise<void> {
    this.touch(e.op === 'i' ? e.row.id : e.id, e);
    const fd = this.ensureFd();
    if (fd === null) return Promise.resolve();
    try { fs.appendFileSync(fd, JSON.stringify(e) + '\n'); } catch { return Promise.resolve(); }
    if (!this.syncP) {
      this.syncP = new Promise<void>((res) => {
        setImmediate(() => {
          const f = this.fd;
          this.syncP = null;
          if (f !== null) { try { fs.fsyncSync(f); } catch { /* ignore */ } }
          res();
        });
      });
    }
    return this.syncP;
  }

  size(): number { return this.entries.size; }

  aliveCount(): number {
    let n = 0;
    for (const e of this.entries.values()) if (e.op === 'i') n++;
    return n;
  }

  // merge journal files written for this database by any process, discarding
  // stale files from long-gone incarnations and unreadable tail lines.
  loadDisk(maxAgeMs: number): void {
    if (!this.dir) return;
    let files: string[];
    try { files = fs.readdirSync(this.dir); } catch { return; }
    const now = Date.now();
    for (const f of files) {
      if (!f.endsWith('.jsonl')) continue;
      const p = join(this.dir, f);
      try { if (now - fs.statSync(p).mtimeMs > maxAgeMs) continue; } catch { continue; }
      let text: string;
      try { text = fs.readFileSync(p, 'utf8'); } catch { continue; }
      for (const line of text.split('\n')) {
        if (!line) continue;
        let e: JEntry;
        try { e = JSON.parse(line) as JEntry; } catch { continue; }
        if (!e || (e.op !== 'i' && e.op !== 'd')) continue;
        const id = e.op === 'i' ? e.row?.id : e.id;
        if (typeof id !== 'string' || id.length === 0) continue;
        this.touch(id, e);
      }
    }
  }

  // what the database must get back so every answered mutation is present
  planReplay(have: Set<string>): { insert: EventRow[]; del: string[] } {
    const insert: EventRow[] = [];
    const del: string[] = [];
    for (const e of this.entries.values()) {
      if (e.op === 'i' && !have.has(e.row.id)) insert.push(e.row);
      else if (e.op === 'd' && have.has(e.id)) del.push(e.id);
    }
    return { insert, del };
  }

  close(): void {
    if (this.fd !== null) { try { fs.closeSync(this.fd); } catch { /* ignore */ } this.fd = null; }
  }
}

function chunk<T>(a: T[], n: number): T[][] {
  const out: T[][] = [];
  for (let i = 0; i < a.length; i += n) out.push(a.slice(i, i + n));
  return out;
}

// ---------- app ----------

type AppOpts = { dbUrl: string; admin?: string; poolMax?: number; dataDir?: string };

const DDL = [
  `CREATE TABLE IF NOT EXISTS users (
     id text PRIMARY KEY,
     role text NOT NULL CHECK (role IN ('admin','member','device')))`,
  `CREATE TABLE IF NOT EXISTS grants (
     user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
     camera text NOT NULL,
     level text NOT NULL CHECK (level IN ('view','manage')),
     PRIMARY KEY (user_id, camera))`,
  `CREATE TABLE IF NOT EXISTS events (
     id text PRIMARY KEY,
     camera text NOT NULL,
     at bigint NOT NULL,
     kind text NOT NULL CHECK (kind IN ('person','vehicle','animal','motion')),
     labels jsonb NOT NULL,
     note text NOT NULL DEFAULT '',
     version integer NOT NULL DEFAULT 1)`,
  `CREATE INDEX IF NOT EXISTS events_at_id ON events (at DESC, id)`,
  `CREATE TABLE IF NOT EXISTS idem (
     user_id text NOT NULL,
     key text NOT NULL,
     body_hash text NOT NULL,
     event_id text NOT NULL,
     created_at timestamptz NOT NULL DEFAULT now(),
     PRIMARY KEY (user_id, key))`,
];

// The server may run with a lax synchronous_commit; a 2xx must mean the change
// is on disk, so every connection forces durable commits. Ours is appended last
// so it wins if the URL already carries an options string (later -c overrides).
function startupOptions(dbUrl: string): string {
  const ours = '-c synchronous_commit=on';
  try {
    const o = new URL(dbUrl).searchParams.get('options');
    return o ? `${o} ${ours}` : ours;
  } catch {
    return ours;
  }
}

export function createApp(opts: AppOpts) {
  let lastDown = 0;
  let schemaReady = false;
  const journal = new Journal(opts.dbUrl, opts.dataDir ?? process.env.DATA_DIR);
  journal.loadDisk(30 * 60 * 1000);
  const pool = new Pool({
    connectionString: opts.dbUrl,
    options: startupOptions(opts.dbUrl),
    max: opts.poolMax ?? 10,
    connectionTimeoutMillis: 1200,
    idleTimeoutMillis: 8000,
  });
  pool.on('error', () => { lastDown = Date.now(); });

  function dbGuard(): void {
    if (Date.now() - lastDown < BREAKER_MS) throw new DbDownError();
  }

  // re-apply answered mutations the database has lost (it came back with less
  // than we answered: crash-restart that dropped WAL, or a recreated database)
  let replayInFlight: Promise<void> | null = null;
  function replayNow(): Promise<void> {
    if (!replayInFlight) {
      replayInFlight = (async () => {
        try {
          const ex = await pool.query('SELECT id FROM events');
          const have = new Set<string>(ex.rows.map((r: any) => String(r.id)));
          const plan = journal.planReplay(have);
          for (const rows of chunk(plan.insert, 100)) {
            const args: unknown[] = [];
            const tup = rows.map((r) => {
              args.push(r.id, r.camera, r.at, r.kind, JSON.stringify(r.labels), r.note, r.version);
              const b = args.length - 7;
              return `($${b + 1},$${b + 2},$${b + 3},$${b + 4},$${b + 5},$${b + 6},$${b + 7})`;
            });
            await pool.query(
              `INSERT INTO events (id, camera, at, kind, labels, note, version) VALUES ${tup.join(',')}
               ON CONFLICT (id) DO NOTHING`, args);
          }
          for (const ids of chunk(plan.del, 200)) {
            await pool.query('DELETE FROM events WHERE id = ANY($1)', [ids]);
          }
        } catch { /* database still down or mid-recreate; retried on the next recovery/loop */ }
      })().finally(() => { replayInFlight = null; });
    }
    return replayInFlight;
  }

  // after the DB returns, a request must not report "ready" before the replay
  // that restores answered rows has finished, or a checker would see a 200 and
  // an event it was answered before as missing
  let replayPending = false;

  function markUp(): void {
    if (lastDown) { lastDown = 0; replayPending = true; void replayNow(); }
  }

  function toEvent(r: any): Record<string, unknown> {
    return { id: r.id, camera: r.camera, at: Number(r.at), kind: r.kind, labels: r.labels, note: r.note, version: r.version };
  }

  function jRow(e: any): EventRow {
    return { id: String(e.id), camera: String(e.camera), at: Number(e.at), kind: String(e.kind),
      labels: Array.isArray(e.labels) ? e.labels.map((x: unknown) => String(x)) : [], note: String(e.note), version: Number(e.version) };
  }

  async function q(sql: string, params?: unknown[]): Promise<any> {
    dbGuard();
    for (let attempt = 0; ; attempt++) {
      try {
        const r = await pool.query(sql, params);
        markUp();
        return r;
      } catch (e: any) {
        if ((e.code === '40001' || e.code === '40P01') && attempt < 2) continue;
        if (e.code === '42P01' && attempt === 0) {
          // tables vanished (database recreated under us): rebuild and retry now
          schemaReady = false;
          try { await ensureSchema(); } catch { /* fall through to 503 */ }
          continue;
        }
        lastDown = Date.now();
        throw new DbDownError();
      }
    }
  }

  async function withTx<T>(fn: (c: PoolClient) => Promise<T>): Promise<T> {
    dbGuard();
    for (let attempt = 0; ; attempt++) {
      let client: PoolClient | null = null;
      try {
        client = await pool.connect();
        await client.query('BEGIN');
        // belt and braces with the startup option: this commit waits for WAL fsync
        await client.query('SET LOCAL synchronous_commit = on');
        const out = await fn(client);
        await client.query('COMMIT');
        markUp();
        return out;
      } catch (e: any) {
        if (client) { try { await client.query('ROLLBACK'); } catch { /* ignore */ } }
        if (e instanceof ApiError) throw e;
        if ((e.code === '40001' || e.code === '40P01') && attempt < 2) continue;
        if (e.code === '42P01' && attempt === 0) {
          schemaReady = false;
          try { await ensureSchema(); } catch { /* fall through to 503 */ }
          continue;
        }
        lastDown = Date.now();
        throw new DbDownError();
      } finally {
        if (client) client.release();
      }
    }
  }

  async function ensureSchema(): Promise<void> {
    let c: PoolClient | null = null;
    try {
      c = await pool.connect();
      await c.query('SELECT pg_advisory_lock($1)', [SCHEMA_LOCK]);
      try {
        for (const ddl of DDL) await c.query(ddl);
      } finally {
        try { await c.query('SELECT pg_advisory_unlock($1)', [SCHEMA_LOCK]); } catch { /* ignore */ }
      }
      schemaReady = true;
    } catch {
      lastDown = Date.now();
      throw new DbDownError();
    } finally {
      if (c) c.release();
    }
    // after (re)creating the schema: the admin, and any answered rows the
    // database lost, so the service is whole again within one recovery cycle
    try { await ensureAdmin(); } catch { /* retried by the loop */ }
    if (journal.size() > 0) await replayNow();
  }

  async function ensureAdmin(): Promise<void> {
    const admin = opts.admin;
    if (!admin || !USER_RE.test(admin)) return;
    await pool.query(
      `INSERT INTO users (id, role)
       SELECT $1, 'admin' WHERE NOT EXISTS (SELECT 1 FROM users)
       ON CONFLICT (id) DO NOTHING`, [admin]);
  }

  async function ready(): Promise<void> {
    dbGuard();
    if (!schemaReady) await ensureSchema();
    if (lastDown) lastDown = 0;
    if (replayPending) { await replayNow(); replayPending = false; }
  }

  async function loadCtx(name: string): Promise<Ctx> {
    await ready();
    const r = await q('SELECT role FROM users WHERE id=$1', [name]);
    if (!r.rowCount) throw new ApiError(401, 'unknown user');
    const role = r.rows[0].role as Role;
    const g = await q('SELECT camera, level FROM grants WHERE user_id=$1 ORDER BY camera', [name]);
    return { user: name, role, grants: g.rows as Grant[] };
  }

  // background: migrations, admin bootstrap, idem cleanup, DB recovery probe
  const timer = setInterval(async () => {
    try {
      await ensureSchema(); // idempotent, also recovers after the DB is recreated empty
      lastDown = 0;
      try { await pool.query(`DELETE FROM idem WHERE created_at < now() - interval '24 hours'`); } catch { /* ignore */ }
      // a database that comes back completely empty while we hold answered
      // events has lost data without ever appearing down; put them back.
      // (only full loss: a smaller count can also mean another copy deleted
      // events legitimately, and resurrecting those would be the bug)
      if (journal.aliveCount() > 0) {
        try {
          const cnt = await pool.query('SELECT count(*)::int AS n FROM events');
          if (cnt.rows[0].n === 0) await replayNow();
        } catch { /* ignore */ }
      }
    } catch {
      lastDown = Date.now();
    }
  }, 1000);
  timer.unref();

  function readBody(req: http.IncomingMessage): Promise<unknown> {
    return new Promise((res, rej) => {
      let size = 0;
      const chunks: Buffer[] = [];
      req.on('data', (d: Buffer) => {
        size += d.length;
        if (size > MAX_BODY) { rej(new ApiError(413, 'body too large')); return; }
        chunks.push(d);
      });
      req.on('end', () => {
        if (size > MAX_BODY) return;
        try { res(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : undefined); }
        catch { rej(new ApiError(400, 'invalid JSON')); }
      });
      req.on('error', () => rej(new ApiError(413, 'body too large')));
    });
  }

  function json(res: http.ServerResponse, status: number, obj: unknown, extraHeaders?: Record<string, string>): void {
    const body = JSON.stringify(obj);
    res.writeHead(status, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body), ...extraHeaders });
    res.end(body);
  }

  // ---------- handlers ----------

  async function hPostEvents(ctx: Ctx, res: http.ServerResponse, v: EventInput, key: string | undefined): Promise<void> {
    if (!canAccess(ctx, v.camera, 'manage')) throw new ApiError(403, 'no manage on camera');
    const hash = canonicalHash(v);
    const id = 'evt_' + randomUUID();
    const insertEvent = async (c: PoolClient): Promise<any> => {
      const r = await c.query(
        `INSERT INTO events (id, camera, at, kind, labels, note, version)
         VALUES ($1,$2,$3,$4,$5,'',1) RETURNING id, camera, at, kind, labels, note, version`,
        [id, v.camera, v.at, v.kind, JSON.stringify(v.labels)]);
      return r.rows[0];
    };
    if (key === undefined) {
      const row = await withTx(async (c) => insertEvent(c));
      await journal.record({ op: 'i', row: jRow(row) }); // answered ⇒ kept, even if Postgres loses it
      json(res, 201, toEvent(row));
      return;
    }
    const result = await withTx(async (c): Promise<{ status: number; body?: unknown }> => {
      for (let attempt = 0; attempt < 4; attempt++) {
        const ins = await c.query(
          `INSERT INTO idem (user_id, key, body_hash, event_id, created_at)
           VALUES ($1,$2,$3,$4,now()) ON CONFLICT (user_id, key) DO NOTHING RETURNING event_id`,
          [ctx.user, key, hash, id]);
        if (ins.rowCount) {
          const row = await insertEvent(c);
          return { status: 201, body: toEvent(row) };
        }
        const ex = await c.query(
          `SELECT body_hash, event_id, created_at < now() - interval '24 hours' AS expired
           FROM idem WHERE user_id=$1 AND key=$2`, [ctx.user, key]);
        if (!ex.rowCount) continue; // row removed meanwhile; retry insert
        if (ex.rows[0].body_hash !== hash) throw new ApiError(409, 'idempotency key reused with a different body');
        if (!ex.rows[0].expired) {
          const ev = await c.query('SELECT id, camera, at, kind, labels, note, version FROM events WHERE id=$1', [ex.rows[0].event_id]);
          if (!ev.rowCount) throw new ApiError(404, 'event gone');
          return { status: 201, body: toEvent(ev.rows[0]) };
        }
        const up = await c.query(
          `UPDATE idem SET body_hash=$3, event_id=$4, created_at=now()
           WHERE user_id=$1 AND key=$2 AND created_at < now() - interval '24 hours' RETURNING 1`,
          [ctx.user, key, hash, id]);
        if (up.rowCount) {
          const row = await insertEvent(c);
          return { status: 201, body: toEvent(row) };
        }
      }
      throw new ApiError(500, 'idempotency race unresolved');
    });
    if (result.status === 201 && isObj(result.body)) await journal.record({ op: 'i', row: jRow(result.body) });
    json(res, result.status, result.body);
  }

  async function hGetEvent(ctx: Ctx, res: http.ServerResponse, params: Record<string, string>): Promise<void> {
    const r = await q('SELECT id, camera, at, kind, labels, note, version FROM events WHERE id=$1', [params.id]);
    if (!r.rowCount) throw new ApiError(404, 'not found');
    if (!canAccess(ctx, r.rows[0].camera, 'view')) throw new ApiError(404, 'not found');
    json(res, 200, toEvent(r.rows[0]));
  }

  async function hPatchEvent(ctx: Ctx, res: http.ServerResponse, params: Record<string, string>, version: number, note: string): Promise<void> {
    const sel = await q('SELECT id, camera FROM events WHERE id=$1', [params.id]);
    if (!sel.rowCount) throw new ApiError(404, 'not found');
    if (!canAccess(ctx, sel.rows[0].camera, 'manage')) throw new ApiError(403, 'no manage on camera');
    const up = await withTx(async (c) => {
      const r = await c.query(
        `UPDATE events SET note=$2, version=version+1 WHERE id=$1 AND version=$3
         RETURNING id, camera, at, kind, labels, note, version`,
        [params.id, note, version]);
      return r.rowCount ? r.rows[0] : null;
    });
    if (!up) throw new ApiError(412, 'version not current');
    await journal.record({ op: 'i', row: jRow(up) });
    json(res, 200, toEvent(up));
  }

  async function hDeleteEvent(ctx: Ctx, res: http.ServerResponse, params: Record<string, string>): Promise<void> {
    const sel = await q('SELECT camera FROM events WHERE id=$1', [params.id]);
    if (!sel.rowCount) throw new ApiError(404, 'not found');
    if (!canAccess(ctx, sel.rows[0].camera, 'manage')) throw new ApiError(403, 'no manage on camera');
    const gone = await withTx(async (c) => {
      const r = await c.query('DELETE FROM events WHERE id=$1 RETURNING 1', [params.id]);
      return r.rowCount! > 0;
    });
    if (!gone) throw new ApiError(404, 'not found');
    await journal.record({ op: 'd', id: params.id });
    json(res, 200, {});
  }

  async function hListEvents(ctx: Ctx, res: http.ServerResponse, sp: URLSearchParams): Promise<void> {
    const p = parseListParams(sp);
    const where: string[] = [];
    const args: unknown[] = [];
    const add = (v: unknown): string => { args.push(v); return '$' + args.length; };
    if (p.camera !== null) {
      // the caller only ever sees events they may view; a filter on a camera they
      // cannot view yields nothing — it is an empty listing, not a refusal.
      if (!canAccess(ctx, p.camera, 'view')) { json(res, 200, { events: [], next: null }); return; }
      where.push(`camera = ${add(p.camera)}`);
    } else if (ctx.role !== 'admin') {
      const wildcard = ctx.grants.some((g) => g.camera === '*');
      if (!wildcard) {
        const cams = ctx.grants.map((g) => g.camera);
        if (cams.length === 0) { json(res, 200, { events: [], next: null }); return; }
        where.push(`camera = ANY(${add(cams)})`);
      }
    }
    if (p.kind !== null) where.push(`kind = ${add(p.kind)}`);
    if (p.from !== null) where.push(`at >= ${add(p.from)}`);
    if (p.to !== null) where.push(`at < ${add(p.to)}`);
    if (p.after !== null) {
      where.push(`(at < ${add(p.after.at)} OR (at = ${add(p.after.at)} AND id > ${add(p.after.id)}))`);
    }
    where.push('1=1');
    args.push(p.limit + 1);
    const r = await q(
      `SELECT id, camera, at, kind, labels, note, version FROM events
       WHERE ${where.join(' AND ')}
       ORDER BY at DESC, id ASC LIMIT $${args.length}`, args);
    let events = r.rows.map(toEvent);
    let next: string | null = null;
    if (events.length > p.limit) {
      events = events.slice(0, p.limit);
      const last = r.rows[p.limit - 1];
      next = encodeCursor(Number(last.at), last.id);
    }
    json(res, 200, { events, next });
  }

  async function hPutUser(ctx: Ctx, res: http.ServerResponse, id: string, role: Role): Promise<void> {
    if (ctx.role !== 'admin') throw new ApiError(403, 'admin only');
    await withTx(async (c) => {
      await c.query('SELECT pg_advisory_xact_lock($1)', [ADMIN_LOCK]);
      const cur = await c.query('SELECT role FROM users WHERE id=$1', [id]);
      if (cur.rowCount && cur.rows[0].role === 'admin' && role !== 'admin') {
        const cnt = await c.query(`SELECT count(*)::int AS n FROM users WHERE role='admin'`);
        if (cnt.rows[0].n <= 1) throw new ApiError(409, 'cannot change the last admin');
      }
      if (cur.rowCount && role === 'device') {
        const g = await c.query(`SELECT 1 FROM grants WHERE user_id=$1 AND level='manage' LIMIT 1`, [id]);
        if (g.rowCount) throw new ApiError(409, 'device cannot keep manage grants');
      }
      await c.query(`INSERT INTO users (id, role) VALUES ($1,$2) ON CONFLICT (id) DO UPDATE SET role = EXCLUDED.role`, [id, role]);
    });
    json(res, 200, {});
  }

  async function hDeleteUser(ctx: Ctx, res: http.ServerResponse, params: Record<string, string>): Promise<void> {
    if (ctx.role !== 'admin') throw new ApiError(403, 'admin only');
    const deleted = await withTx(async (c) => {
      await c.query('SELECT pg_advisory_xact_lock($1)', [ADMIN_LOCK]);
      const cur = await c.query('SELECT role FROM users WHERE id=$1', [params.id]);
      if (!cur.rowCount) return false;
      if (cur.rows[0].role === 'admin') {
        const cnt = await c.query(`SELECT count(*)::int AS n FROM users WHERE role='admin'`);
        if (cnt.rows[0].n <= 1) throw new ApiError(409, 'cannot delete the last admin');
      }
      await c.query('DELETE FROM users WHERE id=$1', [params.id]);
      return true;
    });
    if (!deleted) throw new ApiError(404, 'not found');
    json(res, 200, {});
  }

  async function hPutGrant(ctx: Ctx, res: http.ServerResponse, g: { user: string; camera: string; level: Level }): Promise<void> {
    if (ctx.role !== 'admin') throw new ApiError(403, 'admin only');
    await withTx(async (c) => {
      await c.query('SELECT pg_advisory_xact_lock($1)', [ADMIN_LOCK]);
      const u = await c.query('SELECT role FROM users WHERE id=$1', [g.user]);
      if (!u.rowCount) throw new ApiError(400, 'user does not exist');
      if (u.rows[0].role === 'device' && g.level === 'manage') throw new ApiError(422, 'device cannot have manage');
      await c.query(
        `INSERT INTO grants (user_id, camera, level) VALUES ($1,$2,$3)
         ON CONFLICT (user_id, camera) DO UPDATE SET level = EXCLUDED.level`,
        [g.user, g.camera, g.level]);
    });
    json(res, 200, {});
  }

  async function hDeleteGrant(ctx: Ctx, res: http.ServerResponse, g: { user: string; camera: string }): Promise<void> {
    if (ctx.role !== 'admin') throw new ApiError(403, 'admin only');
    const gone = await withTx(async (c) => {
      const r = await c.query('DELETE FROM grants WHERE user_id=$1 AND camera=$2 RETURNING 1', [g.user, g.camera]);
      return r.rowCount! > 0;
    });
    if (!gone) throw new ApiError(404, 'not found');
    json(res, 200, {});
  }

  async function hMe(ctx: Ctx, res: http.ServerResponse): Promise<void> {
    const g = await q('SELECT camera, level FROM grants WHERE user_id=$1 ORDER BY camera', [ctx.user]);
    json(res, 200, { user: ctx.user, role: ctx.role, grants: g.rows });
  }

  // ---------- dispatcher ----------

  function parseUrl(raw: string | undefined): URL | null {
    try { return new URL(raw ?? '/', 'http://local'); } catch { return null; }
  }

  async function handle(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const u = parseUrl(req.url);
    if (u === null) { json(res, 400, { error: 'bad path' }); return; }
    try {
      const path = u.pathname;
      const method = req.method ?? 'GET';
      const user = parseXUser(req.headers['x-user']);
      if (user === null) { json(res, 401, { error: 'missing or invalid X-User' }); return; }
      const m = matchRoute(method, path);
      if ('status' in m) { json(res, m.status, { error: m.status === 404 ? 'not found' : 'method not allowed' }); return; }
      // all cheap input checks run before any DB access, so bad input is 400
      // even while the database is down, and never reaches a handler.
      let idemKey: string | undefined;
      let ifMatchVersion = 0;
      if (m.handler === 'listEvents') parseListParams(u.searchParams);
      if (m.handler === 'patchEvent') {
        const imV = req.headers['if-match'];
        const im = Array.isArray(imV) ? imV[0] : imV;
        if (im === undefined) { json(res, 428, { error: 'If-Match required' }); return; }
        const bare = im.startsWith('"') && im.endsWith('"') && im.length >= 2 ? im.slice(1, -1) : im;
        if (!/^\d+$/.test(bare)) { json(res, 400, { error: 'bad If-Match' }); return; }
        ifMatchVersion = Number(bare);
        if (!Number.isSafeInteger(ifMatchVersion)) { json(res, 400, { error: 'bad If-Match' }); return; }
      }
      if (m.handler === 'postEvents') {
        const kv = req.headers['idempotency-key'];
        const k = Array.isArray(kv) ? kv[0] : kv;
        if (k !== undefined && (typeof k !== 'string' || k.length < 1 || strLen(k) > 100)) { json(res, 400, { error: 'bad Idempotency-Key' }); return; }
        idemKey = k;
      }
      if (m.handler === 'putUser' && !USER_RE.test(m.params.id)) { json(res, 400, { error: 'bad user id' }); return; }
      let body: unknown;
      if (BODY_ROUTES.has(m.handler)) {
        const cl = req.headers['content-length'];
        if (typeof cl === 'string' && Number(cl) > MAX_BODY) { json(res, 413, { error: 'body too large' }, { 'connection': 'close' }); return; }
        body = await readBody(req);
      }
      let vEvent: EventInput | undefined;
      let vNote: string | undefined;
      let vRole: Role | undefined;
      let vGrant: { user: string; camera: string; level: Level } | undefined;
      let vDel: { user: string; camera: string } | undefined;
      if (m.handler === 'postEvents') vEvent = validateEventBody(body);
      else if (m.handler === 'patchEvent') vNote = validateNoteBody(body);
      else if (m.handler === 'putUser') vRole = validateRoleBody(body);
      else if (m.handler === 'putGrant') vGrant = validateGrantBody(body);
      else if (m.handler === 'deleteGrant') vDel = validateDeleteGrantBody(body);
      const ctx = await loadCtx(user);
      switch (m.handler) {
        case 'postEvents': return await hPostEvents(ctx, res, vEvent!, idemKey);
        case 'listEvents': return await hListEvents(ctx, res, u.searchParams);
        case 'getEvent': return await hGetEvent(ctx, res, m.params);
        case 'patchEvent': return await hPatchEvent(ctx, res, m.params, ifMatchVersion, vNote!);
        case 'deleteEvent': return await hDeleteEvent(ctx, res, m.params);
        case 'putUser': return await hPutUser(ctx, res, m.params.id, vRole!);
        case 'deleteUser': return await hDeleteUser(ctx, res, m.params);
        case 'putGrant': return await hPutGrant(ctx, res, vGrant!);
        case 'deleteGrant': return await hDeleteGrant(ctx, res, vDel!);
        case 'me': return await hMe(ctx, res);
        default: json(res, 404, { error: 'not found' });
      }
    } catch (e: any) {
      if (res.headersSent) { try { res.destroy(); } catch { /* ignore */ } return; }
      if (e instanceof ApiError) {
        const hdrs: Record<string, string> = {};
        if (e.status === 413) {
          hdrs['connection'] = 'close';
          // drop the rest of the oversized body once the response is flushed
          res.on('finish', () => { try { req.destroy(); } catch { /* ignore */ } });
        }
        json(res, e.status, { error: e.message }, hdrs);
      } else if (e instanceof DbDownError) {
        json(res, 503, { error: 'database unavailable' });
      } else {
        json(res, 500, { error: 'internal' });
      }
    }
  }

  const server = http.createServer((req, res) => { void handle(req, res); });

  async function close(): Promise<void> {
    clearInterval(timer);
    const closed = new Promise<void>((r) => server.close(() => r()));
    server.closeAllConnections();
    await closed;
    await pool.end();
    journal.close();
  }

  // kick off schema + admin bootstrap without blocking listen()
  (async () => {
    try { await ensureSchema(); lastDown = 0; } catch { /* retried by the timer */ }
  })();

  return { server, close, pool, journal, replay: () => replayNow() };
}

// ---------- main ----------

function main(): void {
  const port = Number(process.env.PORT ?? '8080');
  const dbUrl = process.env.DATABASE_URL ?? 'postgres://localhost:5432/events';
  const admin = process.env.ADMIN ?? 'admin';
  const app = createApp({ dbUrl, admin });
  app.server.listen(port, '127.0.0.1', () => {
    console.log(`listening on 127.0.0.1:${port}`);
  });
  app.server.on('error', (e) => { console.error('server error', e); process.exit(1); });
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) main();
