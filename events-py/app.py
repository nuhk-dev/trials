"""Events service: detection events in PostgreSQL with per-camera grants."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import uuid
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from types import TracebackType
from typing import Any

import asyncpg
from aiohttp import web

MAX_BODY = 64 * 1024
MAX_CONNS = 8  # stays under the limit of 10 even while a terminated socket is being reaped
REQUEST_TIMEOUT = 1.8
CONNECT_TIMEOUT = 1.5
MAX_BIGINT = 2**63 - 1

NAME_RE = re.compile(r"[a-z0-9-]{1,40}")
EVENT_ID_RE = re.compile(r"[0-9a-f]{32}")
DIGITS_RE = re.compile(r"[0-9]{1,19}")
LIMIT_RE = re.compile(r"[0-9]{1,3}")
CURSOR_RE = re.compile(r"(0|[1-9][0-9]{0,18})_([1-9][0-9]{0,18})")
ROLES = ("admin", "member", "device")
LEVELS: dict[str, int] = {"view": 1, "manage": 2}
KINDS = ("person", "vehicle", "animal", "motion")

ADMIN = os.environ.get("ADMIN", "")
SCHEMA_LOCK_SQL = "SELECT pg_advisory_xact_lock(7, 1)"
USERS_LOCK_SQL = "SELECT pg_advisory_xact_lock(7, 2)"
EVENT_COLS = "id, camera, at, kind, labels, note, version"

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id text PRIMARY KEY,
    role text NOT NULL
);
CREATE TABLE IF NOT EXISTS grants (
    user_id text NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    camera text NOT NULL,
    level text NOT NULL,
    PRIMARY KEY (user_id, camera)
);
CREATE TABLE IF NOT EXISTS events (
    seq bigserial PRIMARY KEY,
    id text NOT NULL UNIQUE,
    camera text NOT NULL,
    at bigint NOT NULL,
    kind text NOT NULL,
    labels text NOT NULL,
    note text NOT NULL,
    version bigint NOT NULL
);
CREATE INDEX IF NOT EXISTS events_at_seq ON events (at, seq);
CREATE INDEX IF NOT EXISTS events_camera_at_seq ON events (camera, at, seq);
CREATE TABLE IF NOT EXISTS idem (
    user_id text NOT NULL,
    key_hash text NOT NULL,
    body_hash text NOT NULL,
    response text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, key_hash)
);
"""


class ApiError(Exception):
    def __init__(self, status: int, message: str, allow: str | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.message = message
        self.allow = allow


@dataclass
class Principal:
    id: str
    role: str
    grants: dict[str, str]


@dataclass
class Ctx:
    request: web.Request
    params: list[str]
    raw: bytes
    uid: str


type Handler = Callable[[Ctx, asyncpg.Connection], Awaitable[tuple[int, Any]]]


class Tx:
    """Explicit transaction. On ApiError it rolls back; on any other error it does
    nothing, because the connection is then terminated (which rolls back server-side)."""

    def __init__(self, conn: asyncpg.Connection) -> None:
        self.conn = conn

    async def __aenter__(self) -> None:
        await self.conn.execute("BEGIN")

    async def __aexit__(
        self,
        et: type[BaseException] | None,
        ev: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        if et is None:
            await self.conn.execute("COMMIT")
        elif issubclass(et, ApiError):
            await self.conn.execute("ROLLBACK")


async def bootstrap_admin(conn: asyncpg.Connection) -> None:
    """Must run inside a transaction."""
    if NAME_RE.fullmatch(ADMIN) is None:
        return
    await conn.execute(USERS_LOCK_SQL)
    await conn.execute(
        "INSERT INTO users (id, role) SELECT $1::text, 'admin' "
        "WHERE NOT EXISTS (SELECT 1 FROM users) ON CONFLICT (id) DO NOTHING",
        ADMIN,
    )


class Database:
    def __init__(self, dsn: str) -> None:
        self.dsn = dsn
        self.sem = asyncio.Semaphore(MAX_CONNS)
        self.idle: list[asyncpg.Connection] = []
        self.schema_ready = False
        self.schema_lock = asyncio.Lock()

    async def acquire(self) -> asyncpg.Connection:
        await self.sem.acquire()
        try:
            while self.idle:
                conn = self.idle.pop()
                if not conn.is_closed():
                    return conn
            conn = await asyncpg.connect(self.dsn, timeout=CONNECT_TIMEOUT)
            return conn
        except BaseException:
            self.sem.release()
            raise

    def release(self, conn: asyncpg.Connection, reuse: bool) -> None:
        try:
            if reuse and not conn.is_closed() and not conn.is_in_transaction():
                self.idle.append(conn)
            else:
                conn.terminate()
        except Exception:
            pass
        finally:
            self.sem.release()

    async def ensure_schema(self, conn: asyncpg.Connection) -> None:
        if self.schema_ready:
            return
        async with self.schema_lock:
            if self.schema_ready:
                return
            async with Tx(conn):
                await conn.execute(SCHEMA_LOCK_SQL)
                await conn.execute(SCHEMA_SQL)
                await bootstrap_admin(conn)
            self.schema_ready = True

    async def run[T](self, fn: Callable[[asyncpg.Connection], Awaitable[T]]) -> T:
        conn: asyncpg.Connection | None = None
        reuse = False
        try:
            async with asyncio.timeout(REQUEST_TIMEOUT):
                conn = await self.acquire()
                await self.ensure_schema(conn)
                result = await fn(conn)
            reuse = True
            return result
        except ApiError:
            reuse = True
            raise
        except Exception as e:
            if isinstance(e, asyncpg.UndefinedTableError):
                self.schema_ready = False
            raise ApiError(503, "database unavailable") from e
        finally:
            if conn is not None:
                self.release(conn, reuse)


DB_KEY: web.AppKey[Database] = web.AppKey("db", Database)


# ---------------------------------------------------------------- helpers


def reject_constant(name: str) -> Any:
    raise ValueError(f"invalid constant {name}")


def parse_body(raw: bytes) -> dict[str, Any]:
    try:
        value = json.loads(raw, parse_constant=reject_constant)
    except (ValueError, RecursionError):
        raise ApiError(400, "invalid JSON body")
    if not isinstance(value, dict):
        raise ApiError(400, "body must be a JSON object")
    return value


def is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def valid_name(value: Any) -> bool:
    return isinstance(value, str) and NAME_RE.fullmatch(value) is not None


def valid_camera_or_star(value: Any) -> bool:
    return value == "*" or valid_name(value)


async def load_principal(conn: asyncpg.Connection, uid: str) -> Principal:
    sql = (
        "SELECT u.role, g.camera, g.level FROM users u "
        "LEFT JOIN grants g ON g.user_id = u.id WHERE u.id = $1"
    )
    rows = await conn.fetch(sql, uid)
    if not rows:
        async with Tx(conn):
            await bootstrap_admin(conn)
        rows = await conn.fetch(sql, uid)
        if not rows:
            raise ApiError(401, "unknown user")
    grants: dict[str, str] = {}
    for r in rows:
        if r["camera"] is not None:
            grants[r["camera"]] = r["level"]
    return Principal(id=uid, role=rows[0]["role"], grants=grants)


def require_admin(p: Principal) -> None:
    if p.role != "admin":
        raise ApiError(403, "admin only")


def level_for(p: Principal, camera: str) -> int:
    if p.role == "admin":
        return 2
    lv = max(LEVELS.get(p.grants.get(camera, ""), 0), LEVELS.get(p.grants.get("*", ""), 0))
    if p.role == "device":
        lv = min(lv, 1)
    return lv


def event_json(r: asyncpg.Record) -> dict[str, Any]:
    return {
        "id": r["id"],
        "camera": r["camera"],
        "at": r["at"],
        "kind": r["kind"],
        "labels": json.loads(r["labels"]),
        "note": json.loads(r["note"]),
        "version": r["version"],
    }


def jdump(value: Any) -> str:
    # ensure_ascii keeps NUL and lone surrogates as escapes, safe for PostgreSQL text
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"))


def event_id_param(ctx: Ctx) -> str:
    eid = ctx.params[0]
    if EVENT_ID_RE.fullmatch(eid) is None:
        raise ApiError(404, "event not found")
    return eid


# ---------------------------------------------------------------- users & grants


async def h_me(ctx: Ctx, conn: asyncpg.Connection) -> tuple[int, Any]:
    p = await load_principal(conn, ctx.uid)
    grants = [{"camera": c, "level": lv} for c, lv in sorted(p.grants.items())]
    return 200, {"user": p.id, "role": p.role, "grants": grants}


async def h_put_user(ctx: Ctx, conn: asyncpg.Connection) -> tuple[int, Any]:
    p = await load_principal(conn, ctx.uid)
    require_admin(p)
    uid = ctx.params[0]
    if NAME_RE.fullmatch(uid) is None:
        raise ApiError(400, "invalid user id")
    body = parse_body(ctx.raw)
    role = body.get("role")
    if not isinstance(role, str) or role not in ROLES:
        raise ApiError(400, "invalid role")
    async with Tx(conn):
        await conn.execute(USERS_LOCK_SQL)
        current = await conn.fetchval("SELECT role FROM users WHERE id = $1", uid)
        if current == "admin" and role != "admin":
            admins = await conn.fetchval("SELECT count(*) FROM users WHERE role = 'admin'")
            if admins <= 1:
                raise ApiError(409, "cannot demote the last admin")
        if role == "device":
            has_manage = await conn.fetchval(
                "SELECT EXISTS (SELECT 1 FROM grants WHERE user_id = $1 AND level = 'manage')",
                uid,
            )
            if has_manage:
                raise ApiError(409, "user has a manage grant")
        await conn.execute(
            "INSERT INTO users (id, role) VALUES ($1, $2) "
            "ON CONFLICT (id) DO UPDATE SET role = EXCLUDED.role",
            uid,
            role,
        )
    return 200, {}


async def h_delete_user(ctx: Ctx, conn: asyncpg.Connection) -> tuple[int, Any]:
    p = await load_principal(conn, ctx.uid)
    require_admin(p)
    uid = ctx.params[0]
    if NAME_RE.fullmatch(uid) is None:
        raise ApiError(404, "user not found")
    async with Tx(conn):
        await conn.execute(USERS_LOCK_SQL)
        current = await conn.fetchval("SELECT role FROM users WHERE id = $1", uid)
        if current is None:
            raise ApiError(404, "user not found")
        if current == "admin":
            admins = await conn.fetchval("SELECT count(*) FROM users WHERE role = 'admin'")
            if admins <= 1:
                raise ApiError(409, "cannot delete the last admin")
        await conn.execute("DELETE FROM users WHERE id = $1", uid)
        await conn.execute("DELETE FROM idem WHERE user_id = $1", uid)
    return 200, {}


async def h_put_grant(ctx: Ctx, conn: asyncpg.Connection) -> tuple[int, Any]:
    p = await load_principal(conn, ctx.uid)
    require_admin(p)
    body = parse_body(ctx.raw)
    user = body.get("user")
    camera = body.get("camera")
    level = body.get("level")
    if not valid_name(user):
        raise ApiError(400, "invalid user")
    if not valid_camera_or_star(camera):
        raise ApiError(400, "invalid camera")
    if not isinstance(level, str) or level not in LEVELS:
        raise ApiError(400, "invalid level")
    async with Tx(conn):
        await conn.execute(USERS_LOCK_SQL)
        role = await conn.fetchval("SELECT role FROM users WHERE id = $1", user)
        if role is None:
            raise ApiError(404, "user not found")
        if role == "device" and level == "manage":
            raise ApiError(422, "a device cannot be given manage")
        await conn.execute(
            "INSERT INTO grants (user_id, camera, level) VALUES ($1, $2, $3) "
            "ON CONFLICT (user_id, camera) DO UPDATE SET level = EXCLUDED.level",
            user,
            camera,
            level,
        )
    return 200, {}


async def h_delete_grant(ctx: Ctx, conn: asyncpg.Connection) -> tuple[int, Any]:
    p = await load_principal(conn, ctx.uid)
    require_admin(p)
    body = parse_body(ctx.raw)
    user = body.get("user")
    camera = body.get("camera")
    if not valid_name(user):
        raise ApiError(400, "invalid user")
    if not valid_camera_or_star(camera):
        raise ApiError(400, "invalid camera")
    deleted = await conn.fetchval(
        "DELETE FROM grants WHERE user_id = $1 AND camera = $2 RETURNING 1", user, camera
    )
    if deleted is None:
        raise ApiError(404, "grant not found")
    return 200, {}


# ---------------------------------------------------------------- events


def validate_new_event(body: dict[str, Any]) -> tuple[str, int, str, list[str]]:
    camera = body.get("camera")
    at = body.get("at")
    kind = body.get("kind")
    labels = body.get("labels")
    if not valid_name(camera):
        raise ApiError(400, "invalid camera")
    if not is_int(at) or at < 0 or at > MAX_BIGINT:
        raise ApiError(400, "invalid at")
    if not isinstance(kind, str) or kind not in KINDS:
        raise ApiError(400, "invalid kind")
    if not isinstance(labels, list) or len(labels) > 16:
        raise ApiError(400, "invalid labels")
    seen: set[str] = set()
    for label in labels:
        if not isinstance(label, str) or not 1 <= len(label) <= 40 or label in seen:
            raise ApiError(400, "invalid labels")
        seen.add(label)
    return camera, at, kind, list(labels)


async def h_post_event(ctx: Ctx, conn: asyncpg.Connection) -> tuple[int, Any]:
    p = await load_principal(conn, ctx.uid)
    body = parse_body(ctx.raw)
    camera, at, kind, labels = validate_new_event(body)
    key = ctx.request.headers.get("Idempotency-Key")
    if key is not None and not 1 <= len(key) <= 100:
        raise ApiError(400, "invalid Idempotency-Key")
    if level_for(p, camera) < 2:
        raise ApiError(403, "manage required")
    insert_sql = (
        "INSERT INTO events (id, camera, at, kind, labels, note, version) "
        f"VALUES ($1, $2, $3, $4, $5, $6, 1) RETURNING {EVENT_COLS}"
    )
    args = (uuid.uuid4().hex, camera, at, kind, jdump(labels), jdump(""))
    if key is None:
        row = await conn.fetchrow(insert_sql, *args)
        return 201, event_json(row)

    key_bytes = key.encode("utf-8", "surrogateescape")
    key_hash = hashlib.sha256(key_bytes).hexdigest()
    body_hash = hashlib.sha256(jdump([camera, at, kind, labels]).encode()).hexdigest()
    lock_digest = hashlib.sha256(ctx.uid.encode() + b"\x00" + key_bytes).digest()
    lock_key = int.from_bytes(lock_digest[:8], "big", signed=True)
    async with Tx(conn):
        await conn.execute("SELECT pg_advisory_xact_lock($1::bigint)", lock_key)
        existing = await conn.fetchrow(
            "SELECT body_hash, response, created_at > now() - interval '24 hours' AS fresh "
            "FROM idem WHERE user_id = $1 AND key_hash = $2",
            ctx.uid,
            key_hash,
        )
        if existing is not None and existing["fresh"]:
            if existing["body_hash"] != body_hash:
                raise ApiError(409, "Idempotency-Key reused with a different body")
            return 201, json.loads(existing["response"])
        row = await conn.fetchrow(insert_sql, *args)
        event = event_json(row)
        await conn.execute(
            "INSERT INTO idem (user_id, key_hash, body_hash, response, created_at) "
            "VALUES ($1, $2, $3, $4, now()) ON CONFLICT (user_id, key_hash) DO UPDATE SET "
            "body_hash = EXCLUDED.body_hash, response = EXCLUDED.response, "
            "created_at = EXCLUDED.created_at",
            ctx.uid,
            key_hash,
            body_hash,
            jdump(event),
        )
    return 201, event


async def h_get_event(ctx: Ctx, conn: asyncpg.Connection) -> tuple[int, Any]:
    p = await load_principal(conn, ctx.uid)
    eid = event_id_param(ctx)
    row = await conn.fetchrow(f"SELECT {EVENT_COLS} FROM events WHERE id = $1", eid)
    if row is None or level_for(p, row["camera"]) < 1:
        raise ApiError(404, "event not found")
    return 200, event_json(row)


def parse_if_match(value: str) -> int | None:
    v = value.strip()
    if v.startswith("W/"):
        v = v[2:]
    if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
        v = v[1:-1]
    if DIGITS_RE.fullmatch(v) is None:
        return None
    return int(v)


async def h_patch_event(ctx: Ctx, conn: asyncpg.Connection) -> tuple[int, Any]:
    p = await load_principal(conn, ctx.uid)
    eid = event_id_param(ctx)
    body = parse_body(ctx.raw)
    note = body.get("note")
    if not isinstance(note, str) or len(note) > 2000:
        raise ApiError(400, "invalid note")
    if_match = ctx.request.headers.get("If-Match")
    if if_match is None:
        raise ApiError(428, "If-Match required")
    expected = parse_if_match(if_match)
    async with Tx(conn):
        row = await conn.fetchrow(
            f"SELECT {EVENT_COLS} FROM events WHERE id = $1 FOR UPDATE", eid
        )
        if row is None:
            raise ApiError(404, "event not found")
        lv = level_for(p, row["camera"])
        if lv < 1:
            raise ApiError(404, "event not found")
        if lv < 2:
            raise ApiError(403, "manage required")
        if expected is None or expected != row["version"]:
            raise ApiError(412, "version is not current")
        updated = await conn.fetchrow(
            f"UPDATE events SET note = $2, version = version + 1 WHERE id = $1 "
            f"RETURNING {EVENT_COLS}",
            eid,
            jdump(note),
        )
    return 200, event_json(updated)


async def h_delete_event(ctx: Ctx, conn: asyncpg.Connection) -> tuple[int, Any]:
    p = await load_principal(conn, ctx.uid)
    eid = event_id_param(ctx)
    camera = await conn.fetchval("SELECT camera FROM events WHERE id = $1", eid)
    if camera is None:
        raise ApiError(404, "event not found")
    lv = level_for(p, camera)
    if lv < 1:
        raise ApiError(404, "event not found")
    if lv < 2:
        raise ApiError(403, "manage required")
    deleted = await conn.fetchval("DELETE FROM events WHERE id = $1 RETURNING 1", eid)
    if deleted is None:
        raise ApiError(404, "event not found")
    return 200, {}


def parse_bigint_param(value: str | None, name: str) -> int | None:
    if value is None:
        return None
    if DIGITS_RE.fullmatch(value) is None:
        raise ApiError(400, f"invalid {name}")
    n = int(value)
    if n > MAX_BIGINT:
        raise ApiError(400, f"invalid {name}")
    return n


async def h_list_events(ctx: Ctx, conn: asyncpg.Connection) -> tuple[int, Any]:
    p = await load_principal(conn, ctx.uid)
    q = ctx.request.query
    camera = q.get("camera")
    if camera is not None and NAME_RE.fullmatch(camera) is None:
        raise ApiError(400, "invalid camera")
    kind = q.get("kind")
    if kind is not None and kind not in KINDS:
        raise ApiError(400, "invalid kind")
    frm = parse_bigint_param(q.get("from"), "from")
    to = parse_bigint_param(q.get("to"), "to")
    limit = 50
    limit_s = q.get("limit")
    if limit_s is not None:
        if LIMIT_RE.fullmatch(limit_s) is None:
            raise ApiError(400, "invalid limit")
        limit = int(limit_s)
        if not 1 <= limit <= 500:
            raise ApiError(400, "invalid limit")
    cursor: tuple[int, int] | None = None
    after = q.get("after")
    if after is not None:
        m = CURSOR_RE.fullmatch(after)
        if m is None:
            raise ApiError(400, "invalid after")
        c_at, c_seq = int(m.group(1)), int(m.group(2))
        if c_at > MAX_BIGINT or c_seq > MAX_BIGINT:
            raise ApiError(400, "invalid after")
        cursor = (c_at, c_seq)

    conds: list[str] = []
    args: list[Any] = []

    def add(template: str, value: Any) -> None:
        args.append(value)
        conds.append(template.replace("$?", f"${len(args)}"))

    if p.role != "admin" and "*" not in p.grants:
        cams = sorted(p.grants.keys())
        if not cams:
            return 200, {"events": [], "next": None}
        add("camera = ANY($?::text[])", cams)
    if camera is not None:
        add("camera = $?", camera)
    if kind is not None:
        add("kind = $?", kind)
    if frm is not None:
        add("at >= $?::bigint", frm)
    if to is not None:
        add("at < $?::bigint", to)
    if cursor is not None:
        args.append(cursor[0])
        args.append(cursor[1])
        conds.append(f"(at, seq) < (${len(args) - 1}::bigint, ${len(args)}::bigint)")
    where = f"WHERE {' AND '.join(conds)}" if conds else ""
    sql = (
        f"SELECT seq, {EVENT_COLS} FROM events {where} "
        f"ORDER BY at DESC, seq DESC LIMIT {limit + 1}"
    )
    rows = await conn.fetch(sql, *args)
    next_cursor: str | None = None
    if len(rows) > limit:
        rows = rows[:limit]
        last = rows[-1]
        next_cursor = f"{last['at']}_{last['seq']}"
    return 200, {"events": [event_json(r) for r in rows], "next": next_cursor}


# ---------------------------------------------------------------- HTTP plumbing


def route(method: str, path: str) -> tuple[Handler, list[str]]:
    if not path.startswith("/"):
        raise ApiError(404, "not found")
    parts = path[1:].split("/")
    methods: dict[str, Handler]
    if parts == ["me"]:
        methods = {"GET": h_me}
    elif len(parts) == 2 and parts[0] == "users" and parts[1] != "":
        methods = {"PUT": h_put_user, "DELETE": h_delete_user}
    elif parts == ["grants"]:
        methods = {"PUT": h_put_grant, "DELETE": h_delete_grant}
    elif parts == ["events"]:
        methods = {"GET": h_list_events, "POST": h_post_event}
    elif len(parts) == 2 and parts[0] == "events" and parts[1] != "":
        methods = {"GET": h_get_event, "PATCH": h_patch_event, "DELETE": h_delete_event}
    else:
        raise ApiError(404, "not found")
    handler = methods.get(method)
    if handler is None:
        raise ApiError(405, "method not allowed", allow=", ".join(methods))
    return handler, parts[1:]


async def read_body(request: web.Request) -> bytes:
    length = request.content_length
    if length is not None and length > MAX_BODY:
        raise ApiError(413, "body too large")
    buf = bytearray()
    while True:
        chunk = await request.content.readany()
        if not chunk:
            break
        buf.extend(chunk)
        if len(buf) > MAX_BODY:
            raise ApiError(413, "body too large")
    return bytes(buf)


def json_response(status: int, payload: Any) -> web.Response:
    return web.Response(
        status=status,
        body=jdump(payload).encode("ascii"),
        content_type="application/json",
    )


async def handle(request: web.Request) -> web.StreamResponse:
    try:
        handler, params = route(request.method, request.path)
        raw = b""
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            raw = await read_body(request)
        uid = request.headers.get("X-User")
        if uid is None or NAME_RE.fullmatch(uid) is None:
            raise ApiError(401, "missing or invalid X-User")
        ctx = Ctx(request=request, params=params, raw=raw, uid=uid)
        db = request.app[DB_KEY]

        async def work(conn: asyncpg.Connection) -> tuple[int, Any]:
            return await handler(ctx, conn)

        status, payload = await db.run(work)
        return json_response(status, payload)
    except ApiError as e:
        resp = json_response(e.status, {"error": e.message})
        if e.allow is not None:
            resp.headers["Allow"] = e.allow
        return resp


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    dsn = os.environ.get("DATABASE_URL", "")
    app = web.Application(client_max_size=MAX_BODY + 1)
    app[DB_KEY] = Database(dsn)
    app.router.add_route("*", "/{tail:.*}", handle)
    web.run_app(app, host="127.0.0.1", port=port, access_log=None, print=None)


if __name__ == "__main__":
    main()
