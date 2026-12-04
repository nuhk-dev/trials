"""Events service: detection events in PostgreSQL with per-camera grants."""

from __future__ import annotations

import asyncio
import json
import os
import re
import secrets
import sys
import traceback
from dataclasses import dataclass, field
from typing import Any, NoReturn

import asyncpg
from aiohttp import web

NAME_RE = re.compile(r"[a-z0-9-]{1,40}")
CURSOR_RE = re.compile(r"([0-9]{1,19})\.([0-9a-f]{32})")
QUERY_INT_RE = re.compile(r"[0-9]{1,30}")
LIMIT_RE = re.compile(r"[0-9]{1,4}")
VERSION_RE = re.compile(r"[0-9]{1,18}")

MAX_BODY = 64 * 1024
INT64_MAX = 2**63 - 1
KINDS = ("person", "vehicle", "animal", "motion")
ROLES = ("admin", "member", "device")
LEVELS: dict[str, int] = {"view": 1, "manage": 2}

LOCK_SCHEMA = 7346200
LOCK_USERS = 7346201

REQUEST_BUDGET = 1.8  # seconds; keeps 503 answers under 2 s
CONNECT_TIMEOUT = 1.5
COMMAND_TIMEOUT = 1.7
POOL_MAX = 10

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    role TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS grants (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    camera TEXT NOT NULL,
    level TEXT NOT NULL,
    PRIMARY KEY (user_id, camera)
);
CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY,
    camera TEXT NOT NULL,
    at BIGINT NOT NULL,
    kind TEXT NOT NULL,
    labels TEXT NOT NULL,
    note TEXT NOT NULL,
    version BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_at_id ON events (at DESC, id DESC);
CREATE INDEX IF NOT EXISTS events_camera_at_id ON events (camera, at DESC, id DESC);
CREATE TABLE IF NOT EXISTS idempotency (
    user_id TEXT NOT NULL,
    key TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    event_id TEXT NOT NULL,
    event TEXT NOT NULL,
    created TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (user_id, key)
);
"""

BOOTSTRAP_SQL = (
    "INSERT INTO users (id, role) SELECT $1::text, 'admin' "
    "WHERE NOT EXISTS (SELECT 1 FROM users) ON CONFLICT (id) DO NOTHING"
)

AUTH_SQL = (
    "SELECT u.role, g.camera, g.level FROM users u "
    "LEFT JOIN grants g ON g.user_id = u.id WHERE u.id = $1"
)

EVENT_COLS = "id, camera, at, kind, labels, note, version"

DB_ERRORS: tuple[type[BaseException], ...] = (
    OSError,
    asyncpg.exceptions.InterfaceError,
    asyncpg.exceptions.PostgresConnectionError,
    asyncpg.exceptions.OperatorInterventionError,
    asyncpg.exceptions.InsufficientResourcesError,
)


class ApiError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


def fail(status: int, message: str) -> NoReturn:
    raise ApiError(status, message)


def json_response(status: int, payload: Any) -> web.Response:
    return web.Response(
        status=status,
        body=json.dumps(payload).encode("utf-8"),
        content_type="application/json",
    )


@dataclass
class Caller:
    id: str
    role: str
    grants: dict[str, str] = field(default_factory=dict)

    def level(self, camera: str) -> int:
        if self.role == "admin":
            return 2
        lvl = max(
            LEVELS.get(self.grants.get(camera, ""), 0),
            LEVELS.get(self.grants.get("*", ""), 0),
        )
        if self.role == "device":
            lvl = min(lvl, 1)
        return lvl

    def require_admin(self) -> None:
        if self.role != "admin":
            fail(403, "admin only")


class State:
    def __init__(self, dsn: str, admin: str) -> None:
        self.dsn = dsn
        self.admin = admin
        self.pool: asyncpg.Pool | None = None
        self.ready = False
        self.lock = asyncio.Lock()
        self.task: asyncio.Task[None] | None = None

    def admin_valid(self) -> bool:
        return NAME_RE.fullmatch(self.admin) is not None

    async def get_pool(self) -> asyncpg.Pool:
        pool = self.pool
        if pool is not None and self.ready:
            return pool
        async with self.lock:
            if self.pool is None:
                # min_size=0: creating the pool does not touch the network.
                self.pool = await asyncpg.create_pool(
                    dsn=self.dsn or None,
                    min_size=0,
                    max_size=POOL_MAX,
                    max_inactive_connection_lifetime=60.0,
                    timeout=CONNECT_TIMEOUT,
                    command_timeout=COMMAND_TIMEOUT,
                )
            pool = self.pool
            if not self.ready:
                await init_schema(pool, self)
                self.ready = True
        return pool

    async def expire(self) -> None:
        pool = self.pool
        if pool is not None:
            try:
                await pool.expire_connections()
            except Exception:
                pass


STATE_KEY = web.AppKey("state", State)


async def init_schema(pool: asyncpg.Pool, state: State) -> None:
    async with pool.acquire() as conn:
        async with conn.transaction():
            await conn.execute(f"SELECT pg_advisory_xact_lock({LOCK_SCHEMA})")
            await conn.execute(SCHEMA_SQL)
            if state.admin_valid():
                await conn.execute(BOOTSTRAP_SQL, state.admin)


# ---------------------------------------------------------------- validation


def parse_object(body: bytes) -> dict[str, Any]:
    if not body:
        fail(400, "a JSON object body is required")
    try:
        data = json.loads(body)
    except (ValueError, RecursionError):
        fail(400, "invalid JSON")
    if not isinstance(data, dict):
        fail(400, "body must be a JSON object")
    return data


def req_name(value: Any, what: str) -> str:
    if not isinstance(value, str) or NAME_RE.fullmatch(value) is None:
        fail(400, f"invalid {what}")
    return value


def req_grant_camera(value: Any) -> str:
    if isinstance(value, str) and value == "*":
        return value
    return req_name(value, "camera")


def req_choice(value: Any, choices: tuple[str, ...], what: str) -> str:
    if not isinstance(value, str) or value not in choices:
        fail(400, f"invalid {what}")
    return value


def req_at(value: Any) -> int:
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or value < 0
        or value > INT64_MAX
    ):
        fail(400, "invalid at")
    return value


def req_labels(value: Any) -> list[str]:
    if not isinstance(value, list) or len(value) > 16:
        fail(400, "invalid labels")
    seen: set[str] = set()
    out: list[str] = []
    for item in value:
        if not isinstance(item, str) or not (1 <= len(item) <= 40) or item in seen:
            fail(400, "invalid labels")
        seen.add(item)
        out.append(item)
    return out


def event_from_row(row: asyncpg.Record) -> dict[str, Any]:
    return {
        "id": row["id"],
        "camera": row["camera"],
        "at": row["at"],
        "kind": row["kind"],
        "labels": json.loads(row["labels"]),
        "note": json.loads(row["note"]),
        "version": row["version"],
    }


def query_int(value: str, what: str) -> int:
    if QUERY_INT_RE.fullmatch(value) is None:
        fail(400, f"invalid {what}")
    return min(int(value), INT64_MAX)


def parse_if_match(value: str) -> int:
    v = value.strip()
    if v.startswith("W/"):
        v = v[2:]
    if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
        v = v[1:-1]
    if VERSION_RE.fullmatch(v) is None:
        fail(400, "invalid If-Match")
    return int(v)


def count_of(status: str) -> int:
    try:
        return int(status.rsplit(" ", 1)[-1])
    except ValueError:
        return 0


# ------------------------------------------------------------------- auth


async def load_caller(conn: asyncpg.Connection, state: State, uid: str) -> Caller:
    rows = await conn.fetch(AUTH_SQL, uid)
    if not rows and state.admin_valid():
        # Whenever the database holds no users, $ADMIN becomes an admin.
        await conn.execute(BOOTSTRAP_SQL, state.admin)
        if uid == state.admin:
            rows = await conn.fetch(AUTH_SQL, uid)
    if not rows:
        fail(401, "unknown user")
    caller = Caller(uid, str(rows[0]["role"]))
    for r in rows:
        if r["camera"] is not None:
            caller.grants[str(r["camera"])] = str(r["level"])
    return caller


# --------------------------------------------------------------- handlers


async def put_user(
    conn: asyncpg.Connection, caller: Caller, uid: str, body: bytes
) -> web.Response:
    caller.require_admin()
    if NAME_RE.fullmatch(uid) is None:
        fail(400, "invalid user id")
    data = parse_object(body)
    role = req_choice(data.get("role"), ROLES, "role")
    async with conn.transaction():
        await conn.execute(f"SELECT pg_advisory_xact_lock({LOCK_USERS})")
        current = await conn.fetchval("SELECT role FROM users WHERE id = $1", uid)
        if current == "admin" and role != "admin":
            admins = await conn.fetchval(
                "SELECT count(*) FROM users WHERE role = 'admin'"
            )
            if admins <= 1:
                fail(409, "cannot demote the last admin")
        if role == "device":
            has_manage = await conn.fetchval(
                "SELECT EXISTS (SELECT 1 FROM grants "
                "WHERE user_id = $1 AND level = 'manage')",
                uid,
            )
            if has_manage:
                fail(409, "user has a manage grant")
        await conn.execute(
            "INSERT INTO users (id, role) VALUES ($1, $2) "
            "ON CONFLICT (id) DO UPDATE SET role = EXCLUDED.role",
            uid,
            role,
        )
    return json_response(200, {})


async def delete_user(
    conn: asyncpg.Connection, caller: Caller, uid: str
) -> web.Response:
    caller.require_admin()
    if NAME_RE.fullmatch(uid) is None:
        fail(404, "no such user")
    async with conn.transaction():
        await conn.execute(f"SELECT pg_advisory_xact_lock({LOCK_USERS})")
        current = await conn.fetchval("SELECT role FROM users WHERE id = $1", uid)
        if current is None:
            fail(404, "no such user")
        if current == "admin":
            admins = await conn.fetchval(
                "SELECT count(*) FROM users WHERE role = 'admin'"
            )
            if admins <= 1:
                fail(409, "cannot delete the last admin")
        await conn.execute("DELETE FROM idempotency WHERE user_id = $1", uid)
        await conn.execute("DELETE FROM users WHERE id = $1", uid)
    return json_response(200, {})


async def put_grant(
    conn: asyncpg.Connection, caller: Caller, body: bytes
) -> web.Response:
    caller.require_admin()
    data = parse_object(body)
    user = req_name(data.get("user"), "user")
    camera = req_grant_camera(data.get("camera"))
    level = req_choice(data.get("level"), ("view", "manage"), "level")
    async with conn.transaction():
        await conn.execute(f"SELECT pg_advisory_xact_lock({LOCK_USERS})")
        role = await conn.fetchval("SELECT role FROM users WHERE id = $1", user)
        if role is None:
            fail(404, "no such user")
        if role == "device" and level == "manage":
            fail(422, "a device cannot be given manage")
        await conn.execute(
            "INSERT INTO grants (user_id, camera, level) VALUES ($1, $2, $3) "
            "ON CONFLICT (user_id, camera) DO UPDATE SET level = EXCLUDED.level",
            user,
            camera,
            level,
        )
    return json_response(200, {})


async def delete_grant(
    conn: asyncpg.Connection, caller: Caller, body: bytes
) -> web.Response:
    caller.require_admin()
    data = parse_object(body)
    user = req_name(data.get("user"), "user")
    camera = req_grant_camera(data.get("camera"))
    status = await conn.execute(
        "DELETE FROM grants WHERE user_id = $1 AND camera = $2", user, camera
    )
    if count_of(status) == 0:
        fail(404, "no such grant")
    return json_response(200, {})


async def get_me(caller: Caller) -> web.Response:
    grants = [
        {"camera": cam, "level": lvl} for cam, lvl in sorted(caller.grants.items())
    ]
    return json_response(
        200, {"user": caller.id, "role": caller.role, "grants": grants}
    )


async def insert_event(conn: asyncpg.Connection, event: dict[str, Any]) -> None:
    await conn.execute(
        "INSERT INTO events (id, camera, at, kind, labels, note, version) "
        "VALUES ($1, $2, $3, $4, $5, $6, $7)",
        event["id"],
        event["camera"],
        event["at"],
        event["kind"],
        json.dumps(event["labels"]),
        json.dumps(event["note"]),
        event["version"],
    )


async def post_event(
    conn: asyncpg.Connection, caller: Caller, request: web.Request, body: bytes
) -> web.Response:
    data = parse_object(body)
    camera = req_name(data.get("camera"), "camera")
    at = req_at(data.get("at"))
    kind = req_choice(data.get("kind"), KINDS, "kind")
    labels = req_labels(data.get("labels"))
    key = request.headers.get("Idempotency-Key")
    if key is not None and not (1 <= len(key) <= 100):
        fail(400, "invalid Idempotency-Key")
    if caller.level(camera) < 2:
        fail(403, "manage needed on camera")
    event: dict[str, Any] = {
        "id": secrets.token_hex(16),
        "camera": camera,
        "at": at,
        "kind": kind,
        "labels": labels,
        "note": "",
        "version": 1,
    }
    if key is None:
        await insert_event(conn, event)
        return json_response(201, event)

    fingerprint = json.dumps([camera, at, kind, labels])
    key_text = json.dumps(key)
    async with conn.transaction():
        # The unique key serialises concurrent requests with the same key:
        # the losers wait for the winner's commit and then see its row.
        claimed = await conn.fetchrow(
            "INSERT INTO idempotency "
            "(user_id, key, fingerprint, event_id, event, created) "
            "VALUES ($1, $2, $3, $4, $5, now()) "
            "ON CONFLICT (user_id, key) DO UPDATE SET "
            "fingerprint = EXCLUDED.fingerprint, event_id = EXCLUDED.event_id, "
            "event = EXCLUDED.event, created = EXCLUDED.created "
            "WHERE idempotency.created < now() - interval '24 hours' "
            "RETURNING event_id",
            caller.id,
            key_text,
            fingerprint,
            event["id"],
            json.dumps(event),
        )
        if claimed is not None:
            await insert_event(conn, event)
            return json_response(201, event)
        existing = await conn.fetchrow(
            "SELECT fingerprint, event_id, event FROM idempotency "
            "WHERE user_id = $1 AND key = $2",
            caller.id,
            key_text,
        )
        if existing is None or existing["fingerprint"] != fingerprint:
            fail(409, "Idempotency-Key reused with a different body")
        row = await conn.fetchrow(
            f"SELECT {EVENT_COLS} FROM events WHERE id = $1", existing["event_id"]
        )
    if row is not None:
        return json_response(201, event_from_row(row))
    return json_response(201, json.loads(existing["event"]))


async def get_event(
    conn: asyncpg.Connection, caller: Caller, event_id: str
) -> web.Response:
    row = await conn.fetchrow(f"SELECT {EVENT_COLS} FROM events WHERE id = $1", event_id)
    if row is None or caller.level(row["camera"]) < 1:
        fail(404, "no such event")
    return json_response(200, event_from_row(row))


async def patch_event(
    conn: asyncpg.Connection,
    caller: Caller,
    request: web.Request,
    event_id: str,
    body: bytes,
) -> web.Response:
    data = parse_object(body)
    note = data.get("note")
    if not isinstance(note, str) or len(note) > 2000:
        fail(400, "invalid note")
    if_match = request.headers.get("If-Match")
    async with conn.transaction():
        row = await conn.fetchrow(
            f"SELECT {EVENT_COLS} FROM events WHERE id = $1 FOR UPDATE", event_id
        )
        if row is None or caller.level(row["camera"]) < 1:
            fail(404, "no such event")
        if caller.level(row["camera"]) < 2:
            fail(403, "manage needed on camera")
        if if_match is None:
            fail(428, "If-Match required")
        version = parse_if_match(if_match)
        if version != row["version"]:
            fail(412, "version is not current")
        updated = await conn.fetchrow(
            "UPDATE events SET note = $2, version = version + 1 WHERE id = $1 "
            f"RETURNING {EVENT_COLS}",
            event_id,
            json.dumps(note),
        )
    if updated is None:
        fail(404, "no such event")
    return json_response(200, event_from_row(updated))


async def delete_event(
    conn: asyncpg.Connection, caller: Caller, event_id: str
) -> web.Response:
    async with conn.transaction():
        row = await conn.fetchrow(
            "SELECT camera FROM events WHERE id = $1 FOR UPDATE", event_id
        )
        if row is None or caller.level(row["camera"]) < 1:
            fail(404, "no such event")
        if caller.level(row["camera"]) < 2:
            fail(403, "manage needed on camera")
        await conn.execute("DELETE FROM events WHERE id = $1", event_id)
    return json_response(200, {})


async def list_events(
    conn: asyncpg.Connection, caller: Caller, request: web.Request
) -> web.Response:
    q = request.query
    camera = q.get("camera")
    kind = q.get("kind")
    from_s = q.get("from")
    to_s = q.get("to")
    limit_s = q.get("limit")
    after = q.get("after")

    if camera is not None:
        req_name(camera, "camera")
    if kind is not None:
        req_choice(kind, KINDS, "kind")
    from_v = query_int(from_s, "from") if from_s is not None else None
    to_v = query_int(to_s, "to") if to_s is not None else None
    limit = 50
    if limit_s is not None:
        if LIMIT_RE.fullmatch(limit_s) is None:
            fail(400, "invalid limit")
        limit = int(limit_s)
        if not (1 <= limit <= 500):
            fail(400, "invalid limit")
    after_at: int | None = None
    after_id: str | None = None
    if after is not None:
        m = CURSOR_RE.fullmatch(after)
        if m is None:
            fail(400, "invalid after")
        after_at = int(m.group(1))
        if after_at > INT64_MAX:
            fail(400, "invalid after")
        after_id = m.group(2)

    conds: list[str] = []
    args: list[Any] = []

    def add(fragment: str, value: Any) -> None:
        args.append(value)
        conds.append(fragment.replace("?", f"${len(args)}"))

    if caller.role != "admin" and "*" not in caller.grants:
        cameras = sorted(c for c, lvl in caller.grants.items() if LEVELS.get(lvl, 0) >= 1)
        if not cameras:
            return json_response(200, {"events": [], "next": None})
        add("camera = ANY(?::text[])", cameras)
    if camera is not None:
        add("camera = ?", camera)
    if kind is not None:
        add("kind = ?", kind)
    if from_v is not None:
        add("at >= ?", from_v)
    if to_v is not None:
        add("at < ?", to_v)
    if after_at is not None and after_id is not None:
        args.append(after_at)
        args.append(after_id)
        conds.append(f"(at, id) < (${len(args) - 1}::bigint, ${len(args)}::text)")
    args.append(limit + 1)
    where = (" WHERE " + " AND ".join(conds)) if conds else ""
    sql = (
        f"SELECT {EVENT_COLS} FROM events{where} "
        f"ORDER BY at DESC, id DESC LIMIT ${len(args)}"
    )
    rows = await conn.fetch(sql, *args)
    next_cursor: str | None = None
    if len(rows) > limit:
        rows = rows[:limit]
        last = rows[-1]
        next_cursor = f"{last['at']}.{last['id']}"
    return json_response(
        200, {"events": [event_from_row(r) for r in rows], "next": next_cursor}
    )


# ---------------------------------------------------------------- routing


async def read_body(request: web.Request) -> bytes:
    length = request.content_length
    if length is not None and length > MAX_BODY:
        fail(413, "body too large")
    buf = bytearray()
    while True:
        chunk = await request.content.read(MAX_BODY + 1 - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
        if len(buf) > MAX_BODY:
            fail(413, "body too large")
    return bytes(buf)


async def dispatch(state: State, request: web.Request) -> web.Response:
    path = request.path
    method = request.method
    arg = ""
    if path == "/me":
        route, allowed = "me", ("GET",)
    elif path == "/grants":
        route, allowed = "grants", ("PUT", "DELETE")
    elif path == "/events":
        route, allowed = "events", ("GET", "POST")
    elif path.startswith("/events/") and len(path) > 8 and "/" not in path[8:]:
        route, allowed, arg = "event", ("GET", "PATCH", "DELETE"), path[8:]
    elif path.startswith("/users/") and len(path) > 7 and "/" not in path[7:]:
        route, allowed, arg = "user", ("PUT", "DELETE"), path[7:]
    else:
        fail(404, "not found")
    if method not in allowed:
        fail(405, "method not allowed")

    body = b""
    if method in ("PUT", "POST", "PATCH") or (method == "DELETE" and route == "grants"):
        body = await read_body(request)

    uid = request.headers.get("X-User")
    if uid is None or NAME_RE.fullmatch(uid) is None:
        fail(401, "missing or invalid X-User")

    pool = await state.get_pool()
    async with pool.acquire() as conn:
        caller = await load_caller(conn, state, uid)
        if route == "me":
            return await get_me(caller)
        if route == "grants":
            if method == "PUT":
                return await put_grant(conn, caller, body)
            return await delete_grant(conn, caller, body)
        if route == "user":
            if method == "PUT":
                return await put_user(conn, caller, arg, body)
            return await delete_user(conn, caller, arg)
        if route == "events":
            if method == "POST":
                return await post_event(conn, caller, request, body)
            return await list_events(conn, caller, request)
        # route == "event"
        if method == "GET":
            return await get_event(conn, caller, arg)
        if method == "PATCH":
            return await patch_event(conn, caller, request, arg, body)
        return await delete_event(conn, caller, arg)


async def handle(request: web.Request) -> web.Response:
    state = request.app[STATE_KEY]
    try:
        async with asyncio.timeout(REQUEST_BUDGET):
            return await dispatch(state, request)
    except ApiError as e:
        return json_response(e.status, {"error": e.message})
    except TimeoutError:
        await state.expire()
        return json_response(503, {"error": "database unavailable"})
    except DB_ERRORS:
        await state.expire()
        return json_response(503, {"error": "database unavailable"})
    except Exception:
        traceback.print_exc(file=sys.stderr)
        return json_response(500, {"error": "internal error"})


async def warmup(state: State) -> None:
    while not state.ready:
        try:
            async with asyncio.timeout(5):
                await state.get_pool()
        except Exception:
            await asyncio.sleep(1)


async def on_startup(app: web.Application) -> None:
    state = app[STATE_KEY]
    state.task = asyncio.create_task(warmup(state))


async def on_cleanup(app: web.Application) -> None:
    state = app[STATE_KEY]
    if state.task is not None:
        state.task.cancel()
    if state.pool is not None:
        try:
            await asyncio.wait_for(state.pool.close(), 2)
        except Exception:
            state.pool.terminate()


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    state = State(os.environ.get("DATABASE_URL", ""), os.environ.get("ADMIN", ""))
    app = web.Application()
    app[STATE_KEY] = state
    app.router.add_route("*", "/{tail:.*}", handle)
    app.on_startup.append(on_startup)
    app.on_cleanup.append(on_cleanup)
    web.run_app(app, host="127.0.0.1", port=port, access_log=None, print=None)


if __name__ == "__main__":
    main()
