// Events service: HTTP + PostgreSQL. Run as `node app.ts` (Node 24 strips types).
import http from 'node:http';
import crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';
import pg from 'pg';

type AnyRow = Record<string, unknown>;
type Result = { status: number; body?: unknown; headers?: Record<string, string> };
type Handler = (c: pg.PoolClient, ctx: Ctx) => Promise<Result>;

interface Ctx {
  name: string;
  role: string;
  params: Record<string, string>;
  query: URLSearchParams;
  body: AnyRow;
  headers: http.IncomingHttpHeaders;
}

const MAX_BODY = 65536; // 64 KiB
const DB_DEADLINE_MS = 1700; // answers 503 within 2 s while the DB is unreachable
const REQUEST_DEADLINE_MS = 1900; // watchdog: guarantees an answer even if a handler hangs
const USER_RE = /^[a-z0-9-]{1,40}$/;
const CAM_RE = /^[a-z0-9-]{1,40}$/;
const INT_RE = /^-?\d+$/;
const KINDS = new Set(['person', 'vehicle', 'animal', 'motion']);
const ROLES = new Set(['admin', 'member', 'device']);
const LEVELS = new Set(['view', 'manage']);
const LOCK_USERS = 72446011; // advisory lock key: user/grant invariants
const LOCK_EVENT = 72446012; // advisory lock key namespace: idempotency

class Unavailable extends Error {}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS users (
  id text PRIMARY KEY,
  role text NOT NULL CHECK (role IN ('admin','member','device'))
);
CREATE TABLE IF NOT EXISTS grants (
  user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  camera text NOT NULL,
  level text NOT NULL CHECK (level IN ('view','manage')),
  PRIMARY KEY (user_id, camera)
);
CREATE TABLE IF NOT EXISTS events (
  id text PRIMARY KEY,
  camera text NOT NULL,
  at bigint NOT NULL CHECK (at >= 0),
  kind text NOT NULL CHECK (kind IN ('person','vehicle','animal','motion')),
  labels jsonb NOT NULL DEFAULT '[]'::jsonb,
  note text NOT NULL DEFAULT '',
  version integer NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS events_order_idx ON events (at DESC, id DESC);
CREATE TABLE IF NOT EXISTS idem (
  user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  key text NOT NULL,
  body_hash text NOT NULL,
  event_id text NOT NULL REFERENCES events(id) ON DELETE CASCADE,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id, key)
);
`;

const BOOTSTRAP =
  "INSERT INTO users (id, role) SELECT $1, 'admin' WHERE NOT EXISTS (SELECT 1 FROM users) ON CONFLICT (id) DO NOTHING";

const EVENT_COLS = 'id, camera, at, kind, labels, note, version';

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}
function ok(body: unknown): Result {
  return { status: 200, body };
}
function bad(status: number, message: string): Result {
  return { status, body: { error: message } };
}
function eventOut(r: AnyRow): AnyRow {
  return {
    id: String(r.id),
    camera: String(r.camera),
    at: Number(r.at),
    kind: String(r.kind),
    labels: r.labels,
    note: String(r.note),
    version: Number(r.version),
  };
}
function encodeCursor(a: number, i: string): string {
  return Buffer.from(JSON.stringify({ a, i })).toString('base64url');
}
function decodeAfter(s: string): { a: number; i: string } | null {
  try {
    const j = JSON.parse(Buffer.from(s, 'base64url').toString('utf8')) as AnyRow;
    if (typeof j.a === 'number' && Number.isInteger(j.a) && typeof j.i === 'string' && j.i.length > 0) {
      return { a: j.a, i: j.i };
    }
  } catch {
    /* not a cursor */
  }
  return null;
}

export interface AppOptions {
  port?: number;
  databaseUrl?: string;
  adminName?: string;
}

export function start(opts: AppOptions = {}): { server: http.Server; close: () => Promise<void> } {
  const pool = new pg.Pool({
    connectionString: opts.databaseUrl ?? process.env.DATABASE_URL,
    max: 10, // never more than 10 database connections
    connectionTimeoutMillis: 900,
    idleTimeoutMillis: 4000,
    allowExitOnIdle: true,
    statement_timeout: 1500,
    query_timeout: 1500,
    // A 2xx must survive an immediate-mode database kill, so COMMIT must fsync
    // even if the server was configured with a weaker synchronous_commit.
    options: '-c synchronous_commit=on',
  });
  pool.on('error', () => {
    /* idle client errors (DB went away) are handled per request */
  });

  const envAdmin = process.env.ADMIN ?? '';
  const adminName =
    opts.adminName && USER_RE.test(opts.adminName)
      ? opts.adminName
      : USER_RE.test(envAdmin)
        ? envAdmin
        : 'admin';

  let schemaReady = false;
  let initPromise: Promise<void> | null = null;

  async function acquire(): Promise<pg.PoolClient> {
    if (!schemaReady) {
      if (!initPromise) {
        initPromise = (async () => {
          let lastErr: unknown = null;
          for (let i = 0; i < 3; i++) {
            let c: pg.PoolClient | null = null;
            try {
              c = await pool.connect();
              await c.query(SCHEMA);
              schemaReady = true;
              return;
            } catch (e) {
              lastErr = e;
              await sleep(200);
            } finally {
              if (c) c.release();
            }
          }
          throw lastErr ?? new Unavailable();
        })().finally(() => {
          initPromise = null;
        });
      }
      await initPromise;
    }
    return pool.connect();
  }

  function withDeadline<T>(p: Promise<T>): Promise<T> {
    return new Promise<T>((resolve, reject) => {
      const t = setTimeout(() => reject(new Unavailable()), DB_DEADLINE_MS);
      p.then(
        (v) => {
          clearTimeout(t);
          resolve(v);
        },
        (e) => {
          clearTimeout(t);
          reject(e);
        },
      );
    });
  }

  async function withDb<T>(fn: (c: pg.PoolClient) => Promise<T>): Promise<T> {
    const op = (async () => {
      let c: pg.PoolClient;
      try {
        c = await acquire();
      } catch {
        throw new Unavailable();
      }
      try {
        return await fn(c);
      } finally {
        c.release();
      }
    })();
    return withDeadline(op);
  }

  interface Perms {
    star: boolean;
    viewSet: Set<string> | null;
    view: (cam: string) => boolean;
    manage: (cam: string) => boolean;
  }

  async function perms(c: pg.PoolClient, ctx: Ctx): Promise<Perms> {
    if (ctx.role === 'admin') {
      return { star: true, viewSet: null, view: () => true, manage: () => true };
    }
    const rs = await c.query('SELECT camera, level FROM grants WHERE user_id = $1', [ctx.name]);
    let starView = false;
    let starManage = false;
    const view = new Set<string>();
    const manage = new Set<string>();
    for (const row of rs.rows as AnyRow[]) {
      const cam = String(row.camera);
      const level = String(row.level);
      if (cam === '*') {
        // '*' covers every camera, now and later, at the granted level only.
        if (level === 'manage') starManage = true;
        else starView = true;
        continue;
      }
      view.add(cam);
      if (level === 'manage') manage.add(cam);
    }
    const canView = (cam: string) => starManage || starView || view.has(cam);
    const canManage = (cam: string) => starManage || manage.has(cam);
    return {
      star: starManage || starView,
      viewSet: view,
      view: canView,
      manage: canManage,
    };
  }

  async function getMe(c: pg.PoolClient, ctx: Ctx): Promise<Result> {
    const g = await c.query(
      'SELECT camera, level FROM grants WHERE user_id = $1 ORDER BY camera COLLATE "C"',
      [ctx.name],
    );
    return ok({
      user: ctx.name,
      role: ctx.role,
      grants: (g.rows as AnyRow[]).map((r) => ({ camera: String(r.camera), level: String(r.level) })),
    });
  }

  async function putUser(c: pg.PoolClient, ctx: Ctx): Promise<Result> {
    if (ctx.role !== 'admin') return bad(403, 'forbidden');
    const id = ctx.params.id;
    if (!USER_RE.test(id)) return bad(400, 'bad user id');
    const role = ctx.body.role;
    if (typeof role !== 'string' || !ROLES.has(role)) return bad(400, 'bad role');
    await c.query('SELECT pg_advisory_xact_lock($1)', [LOCK_USERS]);
    const ex = await c.query('SELECT role FROM users WHERE id = $1 FOR UPDATE', [id]);
    if (ex.rowCount) {
      const old = String((ex.rows as AnyRow[])[0].role);
      if (old === 'admin' && role !== 'admin') {
        const n = await c.query("SELECT count(*)::int AS n FROM users WHERE role = 'admin' AND id <> $1", [id]);
        if (Number((n.rows as AnyRow[])[0].n) === 0) return bad(409, 'last admin');
      }
      if (role === 'device') {
        const m = await c.query("SELECT 1 AS x FROM grants WHERE user_id = $1 AND level = 'manage' LIMIT 1", [id]);
        if (m.rowCount) return bad(409, 'user has manage grants, cannot be a device');
      }
    }
    await c.query(
      'INSERT INTO users (id, role) VALUES ($1, $2) ON CONFLICT (id) DO UPDATE SET role = EXCLUDED.role',
      [id, role],
    );
    await c.query('COMMIT');
    return ok({});
  }

  async function deleteUser(c: pg.PoolClient, ctx: Ctx): Promise<Result> {
    if (ctx.role !== 'admin') return bad(403, 'forbidden');
    const id = ctx.params.id;
    if (!USER_RE.test(id)) return bad(400, 'bad user id');
    await c.query('SELECT pg_advisory_xact_lock($1)', [LOCK_USERS]);
    const ex = await c.query('SELECT role FROM users WHERE id = $1 FOR UPDATE', [id]);
    if (!ex.rowCount) return bad(404, 'no such user');
    if (String((ex.rows as AnyRow[])[0].role) === 'admin') {
      const n = await c.query("SELECT count(*)::int AS n FROM users WHERE role = 'admin' AND id <> $1", [id]);
      if (Number((n.rows as AnyRow[])[0].n) === 0) return bad(409, 'last admin');
    }
    await c.query('DELETE FROM users WHERE id = $1', [id]);
    await c.query('COMMIT');
    return ok({});
  }

  async function putGrant(c: pg.PoolClient, ctx: Ctx): Promise<Result> {
    if (ctx.role !== 'admin') return bad(403, 'forbidden');
    const user = ctx.body.user;
    const camera = ctx.body.camera;
    const level = ctx.body.level;
    if (typeof user !== 'string' || !USER_RE.test(user)) return bad(400, 'bad user');
    if (typeof camera !== 'string' || !(camera === '*' || CAM_RE.test(camera))) return bad(400, 'bad camera');
    if (typeof level !== 'string' || !LEVELS.has(level)) return bad(400, 'bad level');
    await c.query('SELECT pg_advisory_xact_lock($1)', [LOCK_USERS]);
    const u = await c.query('SELECT role FROM users WHERE id = $1 FOR UPDATE', [user]);
    if (!u.rowCount) return bad(400, 'no such user');
    if (String((u.rows as AnyRow[])[0].role) === 'device' && level === 'manage') {
      return bad(422, 'a device cannot have manage');
    }
    await c.query(
      'INSERT INTO grants (user_id, camera, level) VALUES ($1, $2, $3) ON CONFLICT (user_id, camera) DO UPDATE SET level = EXCLUDED.level',
      [user, camera, level],
    );
    await c.query('COMMIT');
    return ok({});
  }

  async function deleteGrant(c: pg.PoolClient, ctx: Ctx): Promise<Result> {
    if (ctx.role !== 'admin') return bad(403, 'forbidden');
    const user = ctx.body.user;
    const camera = ctx.body.camera;
    if (typeof user !== 'string' || !USER_RE.test(user)) return bad(400, 'bad user');
    if (typeof camera !== 'string' || !(camera === '*' || CAM_RE.test(camera))) return bad(400, 'bad camera');
    const r = await c.query('DELETE FROM grants WHERE user_id = $1 AND camera = $2', [user, camera]);
    if (!r.rowCount) return bad(404, 'no such grant');
    await c.query('COMMIT');
    return ok({});
  }

  function validateEventBody(b: AnyRow): Result | null {
    const camera = b.camera;
    const at = b.at;
    const kind = b.kind;
    const labels = b.labels;
    if (typeof camera !== 'string' || !CAM_RE.test(camera)) return bad(400, 'bad camera');
    if (typeof at !== 'number' || !Number.isInteger(at) || at < 0) return bad(400, 'bad at');
    if (typeof kind !== 'string' || !KINDS.has(kind)) return bad(400, 'bad kind');
    if (!Array.isArray(labels) || labels.length > 16) return bad(400, 'bad labels');
    const seen = new Set<string>();
    for (const l of labels) {
      if (typeof l !== 'string' || l.length < 1 || l.length > 40) return bad(400, 'bad label');
      if (seen.has(l)) return bad(400, 'duplicate label');
      seen.add(l);
    }
    return null;
  }

  async function postEvent(c: pg.PoolClient, ctx: Ctx): Promise<Result> {
    const invalid = validateEventBody(ctx.body);
    if (invalid) return invalid;
    const camera = String(ctx.body.camera);
    const at = Number(ctx.body.at);
    const kind = String(ctx.body.kind);
    const pm = await perms(c, ctx);
    if (!pm.manage(camera)) return bad(403, 'forbidden');
    const keyHdr = ctx.headers['idempotency-key'];
    let key: string | null = null;
    if (typeof keyHdr === 'string') {
      if (keyHdr.length < 1 || keyHdr.length > 100) return bad(400, 'bad Idempotency-Key');
      key = keyHdr;
    }
    const hash = crypto
      .createHash('sha256')
      .update(JSON.stringify({ camera, at, kind, labels: ctx.body.labels }))
      .digest('hex');
    if (key !== null) {
      await c.query('SELECT pg_advisory_xact_lock($1, hashtext($2))', [LOCK_EVENT, ctx.name + '\n' + key]);
      const prev = await c.query(
        "SELECT body_hash, event_id FROM idem WHERE user_id = $1 AND key = $2 AND created_at >= now() - interval '24 hours'",
        [ctx.name, key],
      );
      if (prev.rowCount) {
        const row = (prev.rows as AnyRow[])[0];
        if (String(row.body_hash) !== hash) return bad(409, 'idempotency key reused with a different body');
        const ev = await c.query(`SELECT ${EVENT_COLS} FROM events WHERE id = $1`, [String(row.event_id)]);
        if (ev.rowCount) return { status: 201, body: eventOut((ev.rows as AnyRow[])[0]) };
        return bad(409, 'idempotency key reused');
      }
      await c.query('DELETE FROM idem WHERE user_id = $1 AND key = $2', [ctx.name, key]);
    }
    const id = crypto.randomUUID();
    const ins = await c.query(
      `INSERT INTO events (id, camera, at, kind, labels, note, version) VALUES ($1, $2, $3, $4, $5::jsonb, '', 1) RETURNING ${EVENT_COLS}`,
      [id, camera, at, kind, JSON.stringify(ctx.body.labels)],
    );
    if (key !== null) {
      await c.query(
        'INSERT INTO idem (user_id, key, body_hash, event_id) VALUES ($1, $2, $3, $4) ON CONFLICT (user_id, key) DO NOTHING',
        [ctx.name, key, hash, id],
      );
    }
    await c.query('COMMIT');
    return { status: 201, body: eventOut((ins.rows as AnyRow[])[0]) };
  }

  async function getEvent(c: pg.PoolClient, ctx: Ctx): Promise<Result> {
    const ev = await c.query(`SELECT ${EVENT_COLS} FROM events WHERE id = $1`, [ctx.params.id]);
    if (!ev.rowCount) return bad(404, 'no such event');
    const row = (ev.rows as AnyRow[])[0];
    const pm = await perms(c, ctx);
    if (!pm.view(String(row.camera))) return bad(404, 'no such event');
    return ok(eventOut(row));
  }

  async function patchEvent(c: pg.PoolClient, ctx: Ctx): Promise<Result> {
    const note = ctx.body.note;
    if (typeof note !== 'string' || note.length > 2000) return bad(400, 'bad note');
    const ev = await c.query('SELECT camera FROM events WHERE id = $1', [ctx.params.id]);
    if (!ev.rowCount) return bad(404, 'no such event');
    const pm = await perms(c, ctx);
    if (!pm.manage(String((ev.rows as AnyRow[])[0].camera))) return bad(403, 'forbidden');
    const inm = typeof ctx.headers['if-match'] === 'string' ? (ctx.headers['if-match'] as string).trim().replace(/^"|"$/g, '') : '';
    if (inm === '') return bad(428, 'If-Match is required');
    const ver = Number(inm);
    const upd =
      Number.isInteger(ver) && Number.isSafeInteger(ver)
        ? await c.query(
            `UPDATE events SET note = $2, version = version + 1 WHERE id = $1 AND version = $3 RETURNING ${EVENT_COLS}`,
            [ctx.params.id, note, ver],
          )
        : null;
    if (!upd || !upd.rowCount) return bad(412, 'version conflict');
    await c.query('COMMIT');
    return ok(eventOut((upd.rows as AnyRow[])[0]));
  }

  async function deleteEvent(c: pg.PoolClient, ctx: Ctx): Promise<Result> {
    const ev = await c.query('SELECT camera FROM events WHERE id = $1', [ctx.params.id]);
    if (!ev.rowCount) return bad(404, 'no such event');
    const pm = await perms(c, ctx);
    if (!pm.manage(String((ev.rows as AnyRow[])[0].camera))) return bad(403, 'forbidden');
    await c.query('DELETE FROM events WHERE id = $1', [ctx.params.id]);
    await c.query('COMMIT');
    return ok({});
  }

  async function listEvents(c: pg.PoolClient, ctx: Ctx): Promise<Result> {
    const p = ctx.query;
    let camera: string | null = null;
    if (p.has('camera')) {
      camera = p.get('camera') as string;
      if (!CAM_RE.test(camera)) return bad(400, 'bad camera');
    }
    let kind: string | null = null;
    if (p.has('kind')) {
      kind = p.get('kind') as string;
      if (!KINDS.has(kind)) return bad(400, 'bad kind');
    }
    let from: number | null = null;
    if (p.has('from')) {
      const s = p.get('from') as string;
      if (!INT_RE.test(s)) return bad(400, 'bad from');
      from = Number(s);
    }
    let to: number | null = null;
    if (p.has('to')) {
      const s = p.get('to') as string;
      if (!INT_RE.test(s)) return bad(400, 'bad to');
      to = Number(s);
    }
    let limit = 50;
    if (p.has('limit')) {
      const s = p.get('limit') as string;
      if (!/^\d+$/.test(s)) return bad(400, 'bad limit');
      limit = Number(s);
      if (limit < 1 || limit > 500) return bad(400, 'bad limit');
    }
    let cursor: { a: number; i: string } | null = null;
    if (p.has('after')) {
      cursor = decodeAfter(p.get('after') as string);
      if (!cursor) return bad(400, 'bad after');
    }
    const pm = await perms(c, ctx);
    const conds: string[] = [];
    const vals: unknown[] = [];
    if (!pm.star) {
      const cams = pm.viewSet as Set<string>;
      if (cams.size === 0) return ok({ events: [], next: null });
      conds.push(`camera = ANY($${vals.push(Array.from(cams))})`);
    }
    if (camera !== null) conds.push(`camera = $${vals.push(camera)}`);
    if (kind !== null) conds.push(`kind = $${vals.push(kind)}`);
    if (from !== null) conds.push(`at >= $${vals.push(from)}`);
    if (to !== null) conds.push(`at < $${vals.push(to)}`);
    if (cursor) {
      conds.push(`(at < $${vals.push(cursor.a)} OR (at = $${vals.push(cursor.a)} AND id < $${vals.push(cursor.i)}))`);
    }
    const where = conds.length > 0 ? ' WHERE ' + conds.join(' AND ') : '';
    const rs = await c.query(
      `SELECT ${EVENT_COLS} FROM events${where} ORDER BY at DESC, id DESC LIMIT ${limit + 1}`,
      vals,
    );
    const rows = rs.rows as AnyRow[];
    const more = rows.length > limit;
    if (more) rows.length = limit;
    const next =
      more && rows.length > 0
        ? encodeCursor(Number(rows[rows.length - 1].at), String(rows[rows.length - 1].id))
        : null;
    return ok({ events: rows.map(eventOut), next });
  }

  const routes: { re: RegExp; methods: Record<string, Handler> }[] = [
    { re: /^\/me$/, methods: { GET: getMe } },
    { re: /^\/grants$/, methods: { PUT: putGrant, DELETE: deleteGrant } },
    { re: /^\/events$/, methods: { GET: listEvents, POST: postEvent } },
    { re: /^\/events\/([^/]+)$/, methods: { GET: getEvent, PATCH: patchEvent, DELETE: deleteEvent } },
    { re: /^\/users\/([^/]+)$/, methods: { PUT: putUser, DELETE: deleteUser } },
  ];

  function send(res: http.ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}): void {
    const data = JSON.stringify(body ?? {});
    res.writeHead(status, {
      'content-type': 'application/json',
      'content-length': String(Buffer.byteLength(data)),
      ...headers,
    });
    res.end(data);
  }

  // Resolves the body text, or null when the body is over 64 KiB / aborted.
  function readBody(req: http.IncomingMessage): Promise<string | null> {
    return new Promise((resolve) => {
      const chunks: Buffer[] = [];
      let size = 0;
      req.on('data', (ch: Buffer) => {
        size += ch.length;
        if (size > MAX_BODY) {
          resolve(null);
          req.resume();
          return;
        }
        chunks.push(ch);
      });
      req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
      req.on('aborted', () => resolve(null));
      req.on('error', () => resolve(null));
    });
  }

  async function handle(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    const pathname = url.pathname;
    const method = req.method ?? 'GET';
    let picked: Handler | null = null;
    let match: RegExpMatchArray | null = null;
    for (const r of routes) {
      const mm = pathname.match(r.re);
      if (mm) {
        const f = r.methods[method];
        if (!f) {
          send(res, 405, { error: 'method not allowed' }, { allow: Object.keys(r.methods).join(', ') });
          return;
        }
        picked = f;
        match = mm;
        break;
      }
    }
    if (!picked || !match) {
      send(res, 404, { error: 'not found' });
      return;
    }
    const needBody =
      method === 'PUT' || method === 'POST' || method === 'PATCH' || (method === 'DELETE' && pathname === '/grants');
    let body: AnyRow = {};
    if (needBody) {
      const raw = await readBody(req);
      if (raw === null) {
        send(res, 413, { error: 'body too large' });
        return;
      }
      try {
        body = JSON.parse(raw) as AnyRow;
      } catch {
        send(res, 400, { error: 'invalid json' });
        return;
      }
      if (typeof body !== 'object' || body === null || Array.isArray(body)) {
        send(res, 400, { error: 'body must be a json object' });
        return;
      }
    } else {
      req.resume();
    }
    const xu = req.headers['x-user'];
    if (typeof xu !== 'string' || !USER_RE.test(xu)) {
      send(res, 401, { error: 'unauthorized' });
      return;
    }
    const params: Record<string, string> = {};
    if (match.length > 1) {
      try {
        params.id = decodeURIComponent(match[1]);
      } catch {
        send(res, 404, { error: 'not found' });
        return;
      }
    }
    const query = url.searchParams;
    const handler = picked;
    let out: Result;
    try {
      out = await withDb(async (c) => {
        await c.query('BEGIN');
        try {
          // Whenever users is empty, the $ADMIN user exists as admin (atomic, concurrent-safe).
          await c.query(BOOTSTRAP, [adminName]);
          const ur = await c.query('SELECT role FROM users WHERE id = $1', [xu]);
          if (!ur.rowCount) return bad(401, 'unknown user');
          return await handler(c, {
            name: xu,
            role: String((ur.rows as AnyRow[])[0].role),
            params,
            query,
            body,
            headers: req.headers,
          });
        } finally {
          try {
            await c.query('ROLLBACK'); // no-op when the handler already committed
          } catch {
            /* ignore */
          }
        }
      });
    } catch (e) {
      if (e instanceof Unavailable) {
        send(res, 503, { error: 'database unavailable' });
        return;
      }
      console.error('internal error:', e);
      send(res, 500, { error: 'internal error' });
      return;
    }
    send(res, out.status, out.body, out.headers);
  }

  const server = http.createServer((req, res) => {
    // Watchdog: every request gets an answer even if a handler hangs on a dead connection.
    const guard = setTimeout(() => {
      if (!res.headersSent) send(res, 503, { error: 'database unavailable' });
    }, REQUEST_DEADLINE_MS);
    handle(req, res)
      .catch(() => {
        if (!res.headersSent) send(res, 500, { error: 'internal error' });
        else res.destroy();
      })
      .finally(() => clearTimeout(guard));
  });
  server.on('clientError', (_err, socket) => {
    if (socket.writable) socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
  });
  server.on('error', (e) => {
    console.error('server error:', e);
  });

  const port = opts.port ?? Number(process.env.PORT || '3000');
  server.listen(port, '127.0.0.1');
  void acquire().catch(() => {
    /* schema init retried lazily per request */
  });

  return {
    server,
    close: async () => {
      server.closeAllConnections();
      await new Promise<void>((r) => server.close(() => r()));
      await pool.end();
    },
  };
}

// The service must keep answering (503) when the database dies; it must not exit.
// Keep the event loop alive through any async landmine from dead DB connections.
process.on('uncaughtException', (e) => {
  console.error('uncaught exception:', e);
});
process.on('unhandledRejection', (e) => {
  console.error('unhandled rejection:', e);
});

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  start();
}
