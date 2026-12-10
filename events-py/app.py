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
DB_TIMEOUT_SECONDS = 1.8
CONNECT_TIMEOUT_SECONDS = 1.2
MAX_DB_CONNECTIONS = 10

_sem = asyncio.Semaphore(MAX_DB_CONNECTIONS)

EVENT_SELECT = "SELECT id, camera, at, kind, labels, note, version FROM events WHERE id=$1"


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
        return True  # OSError covers TimeoutError, refused, dns, reset
    if isinstance(exc, asyncpg.exceptions.PostgresError):
        name = type(exc).__name__
        return name in ("UndefinedTableError", "TooManyConnectionsError", "TooManyConnections")
    return False


async def db(fn: Callable[[asyncpg.Connection], Awaitable[T]]) -> T:
    """Run *fn* on a fresh connection, at most MAX_DB_CONNECTIONS at a time.

    Maps any database outage to a 503 so requests answer quickly while the
    database is unreachable, and recover as soon as it answers again.
    """
    acquired = False
    conn: asyncpg.Connection | None = None
    try:
        async with asyncio.timeout(DB_TIMEOUT_SECONDS):
            await _sem.acquire()
            acquired = True
            conn = await asyncpg.connect(dsn(), timeout=CONNECT_TIMEOUT_SECONDS, command_timeout=5.0)
            return await fn(conn)
    except BaseException as exc:
        if _is_db_down(exc):
            raise ApiError(503, "database unavailable") from exc
        raise
    finally:
        if conn is not None:
            with contextlib.suppress(Exception):
                await conn.close()
        if acquired:
            _sem.release()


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
    while True:
        try:
            await ensure_schema()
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


async def get_user(request: Request) -> dict[str, str]:
    name = request.headers.get("x-user")
    if name is None or not USER_RE.fullmatch(name):
        raise ApiError(401, "unknown user")
    row = await db(lambda conn: conn.fetchrow("SELECT id, role FROM users WHERE id=$1", name))
    if row is None:
        raise ApiError(401, "unknown user")
    return {"id": name, "role": row["role"]}


async def require_admin(request: Request) -> dict[str, str]:
    user = await get_user(request)
    if user["role"] != "admin":
        raise ApiError(403, "admin only")
    return user


async def fetch_grants(user_id: str) -> dict[str, str]:
    rows = await db(
        lambda conn: conn.fetch('SELECT camera, level FROM grants WHERE "user"=$1', user_id)
    )
    return {r["camera"]: r["level"] for r in rows}


async def require_access(user: dict[str, str], camera: str, manage: bool) -> None:
    if user["role"] == "admin":
        return
    grants = await fetch_grants(user["id"])
    if not has_access(grants, camera, manage):
        raise ApiError(403, "not allowed")


async def fetch_event(event_id: str) -> dict[str, Any] | None:
    row = await db(lambda conn: conn.fetchrow(EVENT_SELECT, event_id))
    return None if row is None else event_from_row(row)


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
    async with conn.transaction():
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
    user = await get_user(request)
    rows = await db(
        lambda conn: conn.fetch(
            'SELECT camera, level FROM grants WHERE "user"=$1 ORDER BY camera', user["id"]
        )
    )
    return JSONResponse({
        "user": user["id"],
        "role": user["role"],
        "grants": [{"camera": r["camera"], "level": r["level"]} for r in rows],
    })


async def put_user(request: Request) -> Response:
    admin = await require_admin(request)
    uid = request.path_params["uid"]
    if not USER_RE.fullmatch(uid):
        raise _bad("bad user id")
    role = validate_user_body(await read_json_body(request))

    async def _tx(conn: asyncpg.Connection) -> None:
        async with conn.transaction():
            # lock all admin rows first (a consistent order across copies),
            # so "last admin" checks are race proof
            admins = await conn.fetch("SELECT id FROM users WHERE role='admin' FOR UPDATE")
            row = await conn.fetchrow("SELECT role FROM users WHERE id=$1 FOR UPDATE", uid)
            if row is None:
                await conn.execute(
                    "INSERT INTO users (id, role) VALUES ($1,$2) ON CONFLICT (id) DO UPDATE SET role=EXCLUDED.role",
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

    await db(_tx)
    return JSONResponse({})


async def delete_user(request: Request) -> Response:
    admin = await require_admin(request)
    uid = request.path_params["uid"]

    async def _tx(conn: asyncpg.Connection) -> None:
        async with conn.transaction():
            admins = await conn.fetch("SELECT id FROM users WHERE role='admin' FOR UPDATE")
            row = await conn.fetchrow("SELECT role FROM users WHERE id=$1 FOR UPDATE", uid)
            if row is None:
                raise ApiError(404, "no such user")
            if row["role"] == "admin" and len(admins) <= 1:
                raise ApiError(409, "cannot delete the last admin")
            await conn.execute("DELETE FROM users WHERE id=$1", uid)  # grants cascade

    await db(_tx)
    return JSONResponse({})


async def put_grant(request: Request) -> Response:
    admin = await require_admin(request)
    user, camera, level = validate_grant_body(await read_json_body(request))

    async def _tx(conn: asyncpg.Connection) -> None:
        async with conn.transaction():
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

    await db(_tx)
    return JSONResponse({})


async def delete_grant(request: Request) -> Response:
    admin = await require_admin(request)
    user, camera = validate_grant_delete_body(await read_json_body(request))

    async def _tx(conn: asyncpg.Connection) -> int:
        result = await conn.execute(
            'DELETE FROM grants WHERE "user"=$1 AND camera=$2', user, camera
        )
        return int(result.rsplit(" ", 1)[-1])

    removed = await db(_tx)
    if removed == 0:
        raise ApiError(404, "no such grant")
    return JSONResponse({})


async def post_event(request: Request) -> Response:
    user = await get_user(request)
    data = validate_event_body(await read_json_body(request))
    await require_access(user, data["camera"], manage=True)
    key = request.headers.get("idempotency-key")
    if key is not None and not (1 <= len(key) <= 100):
        raise _bad("Idempotency-Key must be 1 to 100 characters")
    digest = body_hash(data)
    event = await db(lambda conn: post_event_tx(conn, user["id"], key, digest, data))
    return JSONResponse(event, status_code=201)


async def get_event(request: Request) -> Response:
    user = await get_user(request)
    event = await fetch_event(request.path_params["eid"])
    if event is None:
        raise ApiError(404, "no such event")
    if user["role"] != "admin":
        grants = await fetch_grants(user["id"])
        if not has_access(grants, event["camera"], manage=False):
            raise ApiError(404, "no such event")  # hidden, like a missing one
    return JSONResponse(event)


async def patch_event(request: Request) -> Response:
    user = await get_user(request)
    event = await fetch_event(request.path_params["eid"])
    if event is None:
        raise ApiError(404, "no such event")
    await require_access(user, event["camera"], manage=True)
    note = validate_patch_body(await read_json_body(request))
    if_match = request.headers.get("if-match")
    if if_match is None:
        raise ApiError(428, "If-Match is required")
    version = parse_query_int(if_match.strip().strip('"'), "If-Match")
    if version != event["version"]:
        raise ApiError(412, "version is not current")

    async def _tx(conn: asyncpg.Connection) -> asyncpg.Record | None:
        return await conn.fetchrow(
            "UPDATE events SET note=$2, version=version+1 WHERE id=$1 AND version=$3 RETURNING id, camera, at, kind, labels, note, version",
            event["id"], note, version,
        )

    row = await db(_tx)
    if row is None:  # lost a race against another change
        raise ApiError(412, "version is not current")
    return JSONResponse(event_from_row(row))


async def delete_event(request: Request) -> Response:
    user = await get_user(request)
    event = await fetch_event(request.path_params["eid"])
    if event is None:
        raise ApiError(404, "no such event")
    await require_access(user, event["camera"], manage=True)

    async def _tx(conn: asyncpg.Connection) -> int:
        result = await conn.execute("DELETE FROM events WHERE id=$1", event["id"])
        return int(result.rsplit(" ", 1)[-1])

    if await db(_tx) == 0:
        raise ApiError(404, "no such event")
    return JSONResponse({})


async def list_events(request: Request) -> Response:
    user = await get_user(request)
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

    cam_list: list[str] | None = None
    if user["role"] != "admin":
        grants = await fetch_grants(user["id"])
        if camera is not None:
            if not has_access(grants, camera, manage=False):
                raise ApiError(403, "not allowed")
        elif has_access(grants, "*", manage=False):
            pass  # a '*' grant lets the caller view every camera
        else:
            cam_list = sorted(grants.keys())
            if not cam_list:
                return JSONResponse({"events": [], "next": None})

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

    sql = "SELECT id, camera, at, kind, labels, note, version FROM events"
    if conds:
        sql += " WHERE " + " AND ".join(conds)
    # newest first; ties broken by id, an order no later insert can change.
    sql += f" ORDER BY at DESC, id DESC LIMIT {arg(limit + 1)}"

    rows = await db(lambda conn: conn.fetch(sql, *args))
    page = rows[:limit]
    nxt: str | None = None
    if len(rows) > limit and page:
        nxt = encode_cursor(int(page[-1]["at"]), page[-1]["id"])
    return JSONResponse({"events": [event_from_row(r) for r in page], "next": nxt})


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
