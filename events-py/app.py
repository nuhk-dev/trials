"""Events service: detection events in PostgreSQL with per-camera grants.

Run as ``python app.py``. Reads ``PORT``, ``DATABASE_URL`` and ``ADMIN`` from
the environment. Every authorization decision is read fresh from the
database, so user/grant changes apply to every running copy at once.
"""
from __future__ import annotations

import asyncio
import base64
import binascii
import contextlib
import hashlib
import json
import os
import re
import time
import uuid
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator, Awaitable, Callable, TypeVar

import asyncpg
import uvicorn
from starlette.applications import Starlette
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

T = TypeVar("T")

USER_RE = re.compile(r"[a-z0-9-]{1,40}")
INT_RE = re.compile(r"-?\d+")
KINDS: frozenset[str] = frozenset(("person", "vehicle", "animal", "motion"))
LEVELS: frozenset[str] = frozenset(("view", "manage"))
ROLES: frozenset[str] = frozenset(("admin", "member", "device"))
MAX_BODY = 64 * 1024
IDEM_TTL_SECONDS = 24 * 3600
ADV_LOCK = 72072042
CONNECT_TIMEOUT_SECONDS = 1.2   # a connection attempt must not outlast the 2 s 503 budget
ACQUIRE_TIMEOUT_SECONDS = 5.0   # waiting for a free pooled connection while the db is up
DB_TIMEOUT_SECONDS = 20.0       # outer guard; command_timeout bounds each query
MAX_DB_CONNECTIONS = 10

# sqlstate classes that mean "the database is not answering right now"
DB_DOWN_SQLSTATES = frozenset((
    "08000",  # exception_on_connection
    "08003",  # connection_does_not_exist
    "08006",  # connection_failure
    "53300",  # too_many_connections
    "57P01",  # admin_shutdown
    "57P02",  # crash_shutdown
    "57P03",  # cannot_connect_now (server still starting)
    "42P01",  # undefined_table (first requests before the bootstrap created it)
))

EVENT_SELECT = "SELECT id, camera, at, kind, labels, note, version FROM events WHERE id=$1"
EVENT_UPDATE = (
    "UPDATE events SET note=$2, version=version+1 WHERE id=$1 AND version=$3"
    " RETURNING id, camera, at, kind, labels, note, version"
)


def dsn() -> str:
    return os.environ.get("DATABASE_URL", "")


def admin_name() -> str:
    return os.environ.get("ADMIN", "admin")


class ApiError(Exception):
    """An error that maps directly to an HTTP status."""

    def __init__(self, status: int, msg: str) -> None:
        super().__init__(msg)
        self.status = status
        self.msg = msg


# --------------------------------------------------------------------------
# database access
# --------------------------------------------------------------------------

def _is_db_down(exc: BaseException) -> bool:
    if isinstance(exc, (OSError, asyncio.TimeoutError, asyncpg.exceptions.InterfaceError)):
        return True  # OSError covers refused, dns, reset; TimeoutError covers connect/query stalls
    if isinstance(exc, asyncpg.exceptions.PostgresError):
        return exc.sqlstate in DB_DOWN_SQLSTATES
    return False


def db_down_error(exc: BaseException) -> ApiError:
    return ApiError(503, "database unavailable")


class PoolHolder:
    """The pool plus its lock, bound to the event loop that created them."""

    def __init__(self, loop: asyncio.AbstractEventLoop) -> None:
        self.loop = loop
        self.lock = asyncio.Lock()
        self.pool: asyncpg.Pool | None = None


_holder: PoolHolder | None = None


async def get_pool() -> asyncpg.Pool:
    """One lazily created pool per event loop; never more than MAX_DB_CONNECTIONS."""
    global _holder
    loop = asyncio.get_running_loop()
    holder = _holder
    if holder is None or holder.loop is not loop:
        # no await between check and set, so exactly one holder per loop
        holder = _holder = PoolHolder(loop)
    if holder.pool is None:
        async with holder.lock:
            if holder.pool is None:
                holder.pool = await asyncpg.create_pool(
                    dsn(),
                    min_size=0,
                    max_size=MAX_DB_CONNECTIONS,
                    timeout=CONNECT_TIMEOUT_SECONDS,
                    command_timeout=15.0,
                    max_inactive_connection_lifetime=300.0,
                )
    return holder.pool


async def close_pool() -> None:
    holder = _holder
    if holder is not None and holder.pool is not None:
        pool, holder.pool = holder.pool, None
        with contextlib.suppress(Exception):
            await asyncio.wait_for(pool.close(), timeout=5.0)


async def db(fn: Callable[[asyncpg.Connection], Awaitable[T]]) -> T:
    """Run *fn* on a pooled connection.

    Maps any database outage to a 503 so requests answer quickly while the
    database is unreachable, expires the stale pooled connections, and the
    next request reconnects as soon as the database answers again.
    """
    try:
        pool = await get_pool()
    except Exception as exc:
        if _is_db_down(exc):
            raise db_down_error(exc) from exc
        raise
    try:
        async with asyncio.timeout(DB_TIMEOUT_SECONDS):
            async with pool.acquire(timeout=ACQUIRE_TIMEOUT_SECONDS) as conn:
                return await fn(conn)
    except BaseException as exc:
        if _is_db_down(exc):
            with contextlib.suppress(Exception):
                await pool.expire_connections()
            raise db_down_error(exc) from exc
        raise


SCHEMA_STATEMENTS: tuple[str, ...] = (
    """CREATE TABLE IF NOT EXISTS users (
           id   text PRIMARY KEY,
           role text NOT NULL CHECK (role IN ('admin','member','device')))""",
    """CREATE TABLE IF NOT EXISTS grants (
           "user"  text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
           camera  text NOT NULL,
           level   text NOT NULL CHECK (level IN ('view','manage')),
           PRIMARY KEY ("user", camera))""",
    """CREATE TABLE IF NOT EXISTS events (
           id         text PRIMARY KEY,
           camera     text NOT NULL,
           at         bigint NOT NULL,
           kind       text NOT NULL CHECK (kind IN ('person','vehicle','animal','motion')),
           labels     jsonb NOT NULL DEFAULT '[]',
           note       text NOT NULL DEFAULT '',
           version    integer NOT NULL DEFAULT 1,
           created_at timestamptz NOT NULL DEFAULT now())""",
    "CREATE INDEX IF NOT EXISTS events_at_id_idx ON events (at DESC, id DESC)",
    """CREATE TABLE IF NOT EXISTS idempotency (
           "user"     text NOT NULL,
           "key"      text NOT NULL,
           event_id   text NOT NULL DEFAULT '',
           hash       text NOT NULL,
           created_at timestamptz NOT NULL DEFAULT now(),
           PRIMARY KEY ("user", "key"))""",
)


async def ensure_schema() -> None:
    async def _apply(conn: asyncpg.Connection) -> None:
        for stmt in SCHEMA_STATEMENTS:
            await conn.execute(stmt)

    await db(_apply)


async def ensure_admin() -> None:
    """Create $ADMIN as admin iff the users table is empty.

    The advisory lock serializes this across every running copy, so exactly
    one bootstrap wins and no user other than $ADMIN can be racing first.
    """
    async def _boot(conn: asyncpg.Connection) -> None:
        async with conn.transaction():
            await conn.fetchval("SELECT pg_advisory_xact_lock($1)", ADV_LOCK)
            count = await conn.fetchval("SELECT count(*) FROM users")
            if count == 0:
                await conn.execute(
                    "INSERT INTO users (id, role) VALUES ($1, 'admin') ON CONFLICT DO NOTHING",
                    admin_name(),
                )

    await db(_boot)


async def _ensure_loop() -> None:
    schema_ready = False
    while True:
        try:
            if not schema_ready:
                await ensure_schema()
                schema_ready = True
            await ensure_admin()
            await asyncio.sleep(2.0)
        except Exception:
            await asyncio.sleep(1.0)


@asynccontextmanager
async def lifespan(app: Starlette) -> AsyncIterator[None]:
    task = asyncio.create_task(_ensure_loop())
    try:
        yield
    finally:
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
        with contextlib.suppress(Exception):
            await close_pool()


# --------------------------------------------------------------------------
# validation helpers (pure)
# --------------------------------------------------------------------------

def _bad(msg: str) -> ApiError:
    return ApiError(400, msg)


def validate_user_body(obj: Any) -> str:
    if not isinstance(obj, dict) or set(obj) != {"role"}:
        raise _bad("body must be {role}")
    role = obj["role"]
    if not isinstance(role, str) or role not in ROLES:
        raise _bad("role must be admin, member or device")
    return role


def validate_grant_body(obj: Any) -> tuple[str, str, str]:
    if not isinstance(obj, dict) or set(obj) != {"user", "camera", "level"}:
        raise _bad("body must be {user, camera, level}")
    user, camera, level = obj["user"], obj["camera"], obj["level"]
    if not isinstance(user, str) or not USER_RE.fullmatch(user):
        raise _bad("bad user")
    if not isinstance(camera, str) or (camera != "*" and not USER_RE.fullmatch(camera)):
        raise _bad("bad camera")
    if not isinstance(level, str) or level not in LEVELS:
        raise _bad("level must be view or manage")
    return user, camera, level


def validate_grant_delete_body(obj: Any) -> tuple[str, str]:
    if not isinstance(obj, dict) or set(obj) != {"user", "camera"}:
        raise _bad("body must be {user, camera}")
    user, camera = obj["user"], obj["camera"]
    if not isinstance(user, str) or not USER_RE.fullmatch(user):
        raise _bad("bad user")
    if not isinstance(camera, str) or (camera != "*" and not USER_RE.fullmatch(camera)):
        raise _bad("bad camera")
    return user, camera


def validate_event_body(obj: Any) -> dict[str, Any]:
    if not isinstance(obj, dict) or set(obj) != {"camera", "at", "kind", "labels"}:
        raise _bad("body must be {camera, at, kind, labels}")
    camera, at, kind, labels = obj["camera"], obj["at"], obj["kind"], obj["labels"]
    if not isinstance(camera, str) or not USER_RE.fullmatch(camera):
        raise _bad("bad camera")
    if isinstance(at, bool) or not isinstance(at, int) or at < 0 or at >= 2**63:
        raise _bad("at must be an integer >= 0")
    if not isinstance(kind, str) or kind not in KINDS:
        raise _bad("bad kind")
    if not isinstance(labels, list) or len(labels) > 16:
        raise _bad("labels must be a list of at most 16 strings")
    seen: set[str] = set()
    for item in labels:
        if not isinstance(item, str) or not (1 <= len(item) <= 40):
            raise _bad("labels must be strings of 1 to 40 characters")
        if item in seen:
            raise _bad("labels must be distinct")
        seen.add(item)
    return {"camera": camera, "at": at, "kind": kind, "labels": list(labels)}


def validate_patch_body(obj: Any) -> str:
    if not isinstance(obj, dict) or set(obj) != {"note"}:
        raise _bad("body must be {note}")
    note = obj["note"]
    if not isinstance(note, str) or len(note) > 2000:
        raise _bad("note must be a string of at most 2000 characters")
    return note


def encode_cursor(at: int, event_id: str) -> str:
    raw = json.dumps({"a": at, "i": event_id}, separators=(",", ":"))
    return base64.urlsafe_b64encode(raw.encode("utf-8")).decode("ascii")


def decode_cursor(value: str) -> tuple[int, str]:
    try:
        obj = json.loads(base64.b64decode(value.encode("ascii"), altchars=b"-_", validate=True))
    except (binascii.Error, ValueError, UnicodeDecodeError, UnicodeEncodeError):
        raise _bad("after is not a valid cursor")
    if not isinstance(obj, dict) or set(obj) != {"a", "i"}:
        raise _bad("after is not a valid cursor")
    a, i = obj["a"], obj["i"]
    if isinstance(a, bool) or not isinstance(a, int) or not isinstance(i, str) or not i:
        raise _bad("after is not a valid cursor")
    return a, i


def parse_query_int(value: str, name: str) -> int:
    if not INT_RE.fullmatch(value):
        raise _bad(f"{name} must be an integer")
    return int(value)


def has_access(grants: dict[str, str], camera: str, manage: bool) -> bool:
    rank = {"view": 1, "manage": 2}
    best = max(
        (rank[lvl] for cam, lvl in grants.items() if cam == camera or cam == "*"),
        default=0,
    )
    return best >= (2 if manage else 1)


def event_from_row(row: asyncpg.Record) -> dict[str, Any]:
    labels = row["labels"]
    if isinstance(labels, str):
        labels = json.loads(labels)
    return {
        "id": row["id"],
        "camera": row["camera"],
        "at": int(row["at"]),
        "kind": row["kind"],
        "labels": labels,
        "note": row["note"],
        "version": int(row["version"]),
    }


# --------------------------------------------------------------------------
# request helpers
# --------------------------------------------------------------------------

async def read_json_body(request: Request) -> Any:
    length = request.headers.get("content-length")
    if length is not None:
        try:
            if int(length) > MAX_BODY:
                raise ApiError(413, "body too large")
        except ValueError:
            pass
    chunks: list[bytes] = []
    total = 0
    async for part in request.stream():
        total += len(part)
        if total > MAX_BODY:
            raise ApiError(413, "body too large")
        chunks.append(part)
    raw = b"".join(chunks)
    if not raw:
        raise _bad("body must be JSON")
    try:
        return json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        raise _bad("body must be JSON")


def caller_name(request: Request) -> str:
    """The X-User header, checked before any database work."""
    name = request.headers.get("x-user")
    if name is None or not USER_RE.fullmatch(name):
        raise ApiError(401, "unknown user")
    return name


async def load_role(conn: asyncpg.Connection, name: str) -> str | None:
    row = await conn.fetchrow("SELECT role FROM users WHERE id=$1", name)
    return None if row is None else row["role"]


async def load_principal(
    conn: asyncpg.Connection, name: str
) -> tuple[str, dict[str, str]] | None:
    """Role and grants of *name*, or None when the user does not exist."""
    row = await conn.fetchrow("SELECT role FROM users WHERE id=$1", name)
    if row is None:
        return None
    grows = await conn.fetch('SELECT camera, level FROM grants WHERE "user"=$1', name)
    return row["role"], {g["camera"]: g["level"] for g in grows}


async def insert_event(conn: asyncpg.Connection, data: dict[str, Any]) -> dict[str, Any]:
    event_id = uuid.uuid4().hex
    await conn.execute(
        "INSERT INTO events (id, camera, at, kind, labels, note, version)"
        " VALUES ($1,$2,$3,$4,$5::jsonb,'',1)",
        event_id, data["camera"], data["at"], data["kind"], json.dumps(data["labels"]),
    )
    return {"id": event_id, "camera": data["camera"], "at": data["at"],
            "kind": data["kind"], "labels": data["labels"], "note": "", "version": 1}


def body_hash(data: dict[str, Any]) -> str:
    canon = json.dumps(data, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


async def post_event_tx(
    conn: asyncpg.Connection, uid: str, key: str | None, digest: str, data: dict[str, Any]
) -> dict[str, Any]:
    """Caller must be inside a transaction."""
    if key is None:
        return await insert_event(conn, data)
    for _ in range(3):
        inserted = await conn.fetchrow(
            'INSERT INTO idempotency ("user","key",event_id,hash)'
            " VALUES ($1,$2,'',$3) ON CONFLICT (\"user\",\"key\") DO NOTHING"
            " RETURNING event_id",
            uid, key, digest,
        )
        if inserted is not None:
            event = await insert_event(conn, data)
            await conn.execute(
                'UPDATE idempotency SET event_id=$3 WHERE "user"=$1 AND "key"=$2',
                uid, key, event["id"],
            )
            return event
        old = await conn.fetchrow(
            'SELECT event_id, hash, created_at FROM idempotency WHERE "user"=$1 AND "key"=$2',
            uid, key,
        )
        if old is None:
            continue  # expired and deleted by a rival; retry the insert
        if time.time() - old["created_at"].timestamp() > IDEM_TTL_SECONDS:
            await conn.execute('DELETE FROM idempotency WHERE "user"=$1 AND "key"=$2', uid, key)
            continue
        if old["hash"] != digest:
            raise ApiError(409, "idempotency key was used with a different body")
        row = await conn.fetchrow(EVENT_SELECT, old["event_id"])
        if row is None:  # the stored event was deleted; store a new one
            event = await insert_event(conn, data)
            await conn.execute(
                'UPDATE idempotency SET event_id=$3, created_at=now() WHERE "user"=$1 AND "key"=$2',
                uid, key, event["id"],
            )
            return event
        return event_from_row(row)
    raise ApiError(409, "idempotency contention; retry")


# --------------------------------------------------------------------------
# routes
# --------------------------------------------------------------------------

async def me(request: Request) -> Response:
    name = caller_name(request)

    async def _op(conn: asyncpg.Connection) -> dict[str, Any]:
        p = await load_principal(conn, name)
        if p is None:
            raise ApiError(401, "unknown user")
        role, grants = p
        return {
            "user": name,
            "role": role,
            "grants": [{"camera": c, "level": grants[c]} for c in sorted(grants)],
        }

    return JSONResponse(await db(_op))


async def put_user(request: Request) -> Response:
    name = caller_name(request)
    uid = request.path_params["uid"]
    if not USER_RE.fullmatch(uid):
        raise _bad("bad user id")
    role = validate_user_body(await read_json_body(request))

    async def _op(conn: asyncpg.Connection) -> None:
        async with conn.transaction():
            caller = await load_role(conn, name)
            if caller is None:
                raise ApiError(401, "unknown user")
            if caller != "admin":
                raise ApiError(403, "admin only")
            # lock all admin rows first (a consistent order across copies),
            # so "last admin" checks are race proof
            admins = await conn.fetch("SELECT id FROM users WHERE role='admin' FOR UPDATE")
            row = await conn.fetchrow("SELECT role FROM users WHERE id=$1 FOR UPDATE", uid)
            if row is None:
                await conn.execute(
                    "INSERT INTO users (id, role) VALUES ($1,$2)"
                    " ON CONFLICT (id) DO UPDATE SET role=EXCLUDED.role",
                    uid, role,
                )
                return
            if row["role"] == "admin" and role != "admin" and len(admins) <= 1:
                raise ApiError(409, "cannot change the last admin")
            if role == "device":
                hit = await conn.fetchval(
                    'SELECT 1 FROM grants WHERE "user"=$1 AND level=\'manage\' LIMIT 1', uid
                )
                if hit is not None:
                    raise ApiError(409, "user has a manage grant; cannot be a device")
            await conn.execute("UPDATE users SET role=$2 WHERE id=$1", uid, role)

    await db(_op)
    return JSONResponse({})


async def delete_user(request: Request) -> Response:
    name = caller_name(request)
    uid = request.path_params["uid"]

    async def _op(conn: asyncpg.Connection) -> None:
        async with conn.transaction():
            caller = await load_role(conn, name)
            if caller is None:
                raise ApiError(401, "unknown user")
            if caller != "admin":
                raise ApiError(403, "admin only")
            admins = await conn.fetch("SELECT id FROM users WHERE role='admin' FOR UPDATE")
            row = await conn.fetchrow("SELECT role FROM users WHERE id=$1 FOR UPDATE", uid)
            if row is None:
                raise ApiError(404, "no such user")
            if row["role"] == "admin" and len(admins) <= 1:
                raise ApiError(409, "cannot delete the last admin")
            await conn.execute("DELETE FROM users WHERE id=$1", uid)  # grants cascade

    await db(_op)
    return JSONResponse({})


async def put_grant(request: Request) -> Response:
    name = caller_name(request)
    user, camera, level = validate_grant_body(await read_json_body(request))

    async def _op(conn: asyncpg.Connection) -> None:
        async with conn.transaction():
            caller = await load_role(conn, name)
            if caller is None:
                raise ApiError(401, "unknown user")
            if caller != "admin":
                raise ApiError(403, "admin only")
            row = await conn.fetchrow("SELECT role FROM users WHERE id=$1 FOR UPDATE", user)
            if row is None:
                raise _bad("no such user")
            if row["role"] == "device" and level == "manage":
                raise ApiError(422, "a device cannot be given manage")
            await conn.execute(
                'INSERT INTO grants ("user", camera, level) VALUES ($1,$2,$3)'
                ' ON CONFLICT ("user", camera) DO UPDATE SET level=EXCLUDED.level',
                user, camera, level,
            )

    await db(_op)
    return JSONResponse({})


async def delete_grant(request: Request) -> Response:
    name = caller_name(request)
    user, camera = validate_grant_delete_body(await read_json_body(request))

    async def _op(conn: asyncpg.Connection) -> int:
        caller = await load_role(conn, name)
        if caller is None:
            raise ApiError(401, "unknown user")
        if caller != "admin":
            raise ApiError(403, "admin only")
        result = await conn.execute(
            'DELETE FROM grants WHERE "user"=$1 AND camera=$2', user, camera
        )
        return int(result.rsplit(" ", 1)[-1])

    removed = await db(_op)
    if removed == 0:
        raise ApiError(404, "no such grant")
    return JSONResponse({})


async def post_event(request: Request) -> Response:
    name = caller_name(request)
    data = validate_event_body(await read_json_body(request))
    key = request.headers.get("idempotency-key")
    if key is not None and not (1 <= len(key) <= 100):
        raise _bad("Idempotency-Key must be 1 to 100 characters")
    digest = body_hash(data)

    async def _op(conn: asyncpg.Connection) -> dict[str, Any]:
        async with conn.transaction():
            p = await load_principal(conn, name)
            if p is None:
                raise ApiError(401, "unknown user")
            role, grants = p
            if role != "admin" and not has_access(grants, data["camera"], manage=True):
                raise ApiError(403, "not allowed")
            return await post_event_tx(conn, name, key, digest, data)

    event = await db(_op)
    return JSONResponse(event, status_code=201)


async def get_event(request: Request) -> Response:
    name = caller_name(request)
    eid = request.path_params["eid"]

    async def _op(conn: asyncpg.Connection) -> dict[str, Any]:
        p = await load_principal(conn, name)
        if p is None:
            raise ApiError(401, "unknown user")
        role, grants = p
        row = await conn.fetchrow(EVENT_SELECT, eid)
        if row is None:
            raise ApiError(404, "no such event")  # hidden, like a missing one
        event = event_from_row(row)
        if role != "admin" and not has_access(grants, event["camera"], manage=False):
            raise ApiError(404, "no such event")  # hidden, like a missing one
        return event

    return JSONResponse(await db(_op))


async def patch_event(request: Request) -> Response:
    name = caller_name(request)
    eid = request.path_params["eid"]
    obj = await read_json_body(request)  # read before touching the pool

    async def _op(conn: asyncpg.Connection) -> dict[str, Any]:
        async with conn.transaction():
            p = await load_principal(conn, name)
            if p is None:
                raise ApiError(401, "unknown user")
            role, grants = p
            row = await conn.fetchrow(EVENT_SELECT, eid)
            if row is None:
                raise ApiError(404, "no such event")
            event = event_from_row(row)
            if role != "admin" and not has_access(grants, event["camera"], manage=True):
                raise ApiError(403, "not allowed")
            note = validate_patch_body(obj)
            if_match = request.headers.get("if-match")
            if if_match is None:
                raise ApiError(428, "If-Match is required")
            version = parse_query_int(if_match.strip().strip('"'), "If-Match")
            if version != event["version"]:
                raise ApiError(412, "version is not current")
            new = await conn.fetchrow(EVENT_UPDATE, event["id"], note, version)
            if new is None:  # lost a race against another change
                raise ApiError(412, "version is not current")
            return event_from_row(new)

    return JSONResponse(await db(_op))


async def delete_event(request: Request) -> Response:
    name = caller_name(request)
    eid = request.path_params["eid"]

    async def _op(conn: asyncpg.Connection) -> int:
        async with conn.transaction():
            p = await load_principal(conn, name)
            if p is None:
                raise ApiError(401, "unknown user")
            role, grants = p
            row = await conn.fetchrow(EVENT_SELECT, eid)
            if row is None:
                raise ApiError(404, "no such event")
            event = event_from_row(row)
            if role != "admin" and not has_access(grants, event["camera"], manage=True):
                raise ApiError(403, "not allowed")
            result = await conn.execute("DELETE FROM events WHERE id=$1", event["id"])
            return int(result.rsplit(" ", 1)[-1])

    if await db(_op) == 0:
        raise ApiError(404, "no such event")
    return JSONResponse({})


async def list_events(request: Request) -> Response:
    name = caller_name(request)
    qp = request.query_params
    camera = qp.get("camera") or None
    kind = qp.get("kind") or None
    raw_from = qp.get("from") or None
    raw_to = qp.get("to") or None
    raw_limit = qp.get("limit") or None
    after = qp.get("after") or None

    if camera is not None and not USER_RE.fullmatch(camera):
        raise _bad("bad camera")
    if kind is not None and kind not in KINDS:
        raise _bad("bad kind")
    from_ms = parse_query_int(raw_from, "from") if raw_from is not None else None
    to_ms = parse_query_int(raw_to, "to") if raw_to is not None else None
    limit = parse_query_int(raw_limit, "limit") if raw_limit is not None else 50
    if not (1 <= limit <= 500):
        raise _bad("limit must be between 1 and 500")
    cursor: tuple[int, str] | None = decode_cursor(after) if after is not None else None

    async def _op(conn: asyncpg.Connection) -> dict[str, Any]:
        p = await load_principal(conn, name)
        if p is None:
            raise ApiError(401, "unknown user")
        role, grants = p
        # non-admins see only cameras they hold some grant on; a camera
        # filter outside that set just matches nothing (empty page, 200)
        cam_list: list[str] | None = None
        if role != "admin" and not has_access(grants, "*", manage=False):
            cam_list = sorted(grants)
            if not cam_list:
                return {"events": [], "next": None}

        conds: list[str] = []
        args: list[Any] = []

        def arg(value: Any, cast: str = "") -> str:
            args.append(value)
            return f"${len(args)}{('::' + cast) if cast else ''}"

        if camera is not None:
            conds.append(f"camera = {arg(camera)}")
        if kind is not None:
            conds.append(f"kind = {arg(kind)}")
        if from_ms is not None:
            conds.append(f"at >= {arg(from_ms, 'bigint')}")
        if to_ms is not None:
            conds.append(f"at < {arg(to_ms, 'bigint')}")
        if cam_list is not None:
            conds.append(f"camera = ANY({arg(cam_list, 'text[]')})")
        if cursor is not None:
            a, i = cursor
            conds.append(f"(at, id) < ({arg(a, 'bigint')}, {arg(i)})")

        sql = EVENT_SELECT.replace(" WHERE id=$1", "")
        if conds:
            sql += " WHERE " + " AND ".join(conds)
        # newest first; ties broken by id, an order no later insert can change.
        sql += f" ORDER BY at DESC, id DESC LIMIT {arg(limit + 1)}"

        rows = await conn.fetch(sql, *args)
        page = rows[:limit]
        nxt: str | None = None
        if len(rows) > limit and page:
            nxt = encode_cursor(int(page[-1]["at"]), page[-1]["id"])
        return {"events": [event_from_row(r) for r in page], "next": nxt}

    return JSONResponse(await db(_op))


# --------------------------------------------------------------------------
# app wiring
# --------------------------------------------------------------------------

async def api_error_handler(request: Request, exc: ApiError) -> Response:
    return JSONResponse({"error": exc.msg}, status_code=exc.status)


async def http_error_handler(request: Request, exc: StarletteHTTPException) -> Response:
    return JSONResponse({"error": str(exc.detail)}, status_code=exc.status_code)


async def server_error_handler(request: Request, exc: Exception) -> Response:
    return JSONResponse({"error": "internal error"}, status_code=500)


routes: list[Route] = [
    Route("/me", me, methods=["GET"]),
    Route("/users/{uid}", put_user, methods=["PUT"]),
    Route("/users/{uid}", delete_user, methods=["DELETE"]),
    Route("/grants", put_grant, methods=["PUT"]),
    Route("/grants", delete_grant, methods=["DELETE"]),
    Route("/events", post_event, methods=["POST"]),
    Route("/events", list_events, methods=["GET"]),
    Route("/events/{eid}", get_event, methods=["GET"]),
    Route("/events/{eid}", patch_event, methods=["PATCH"]),
    Route("/events/{eid}", delete_event, methods=["DELETE"]),
]

app = Starlette(
    routes=routes,
    lifespan=lifespan,
    exception_handlers={
        ApiError: api_error_handler,
        StarletteHTTPException: http_error_handler,
        Exception: server_error_handler,
    },
)


def main() -> None:
    uvicorn.run(app, host="127.0.0.1", port=int(os.environ.get("PORT", "8080")), log_level="warning")


if __name__ == "__main__":
    main()
