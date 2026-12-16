"""Events service: detection events in PostgreSQL with users, grants and paging.

Run with:  python app.py
Env:       PORT (listen port), DATABASE_URL (postgres URL), ADMIN (bootstrap admin user).
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import json
import os
import re
import uuid
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator, Optional, Protocol, TypedDict, Union

import asyncpg
import uvicorn
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.responses import Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

PORT_DEFAULT: int = 8080
MAX_BODY: int = 64 * 1024
DB_DEADLINE: float = 1.9
POOL_ACQUIRE_TIMEOUT: float = 1.4
COMMAND_TIMEOUT: float = 1.8
POOL_MAX: int = 10

USER_RE = re.compile(r"\A[a-z0-9-]{1,40}\Z")
CAMERA_RE = re.compile(r"\A[a-z0-9-]{1,40}\Z")
GRANT_CAMERA_RE = re.compile(r"\A(?:\*|[a-z0-9-]{1,40})\Z")
ID_RE = re.compile(r"\A[0-9a-f]{32}\Z")
KINDS = frozenset(("person", "vehicle", "animal", "motion"))
ROLES = frozenset(("admin", "member", "device"))
LEVELS = frozenset(("view", "manage"))


class DbUnavailable(Exception):
    """The database cannot be reached right now."""


class _IdemHit(Exception):
    """The key already maps to an event; roll the transaction back."""

    def __init__(self, event_id: str) -> None:
        super().__init__(event_id)
        self.event_id: str = event_id


class _IdemMismatch(Exception):
    """The key exists with a different body; roll back, answer 409."""


class _IdemAgain(Exception):
    """The key's row vanished mid-transaction; roll back and retry."""


class Grant(TypedDict):
    camera: str
    level: str


class UserRec(TypedDict):
    user: str
    role: str
    grants: list[Grant]


class Event(TypedDict):
    id: str
    camera: str
    at: int
    kind: str
    labels: list[str]
    note: str
    version: int


class Db(Protocol):
    """Storage operations. Raise DbUnavailable when the database is down."""

    async def ensure_admin(self, admin_id: str) -> None: ...
    async def get_user(self, uid: str) -> Optional[UserRec]: ...
    async def put_user(self, uid: str, role: str) -> str: ...
    async def delete_user(self, uid: str) -> str: ...
    async def put_grant(self, user: str, camera: str, level: str) -> str: ...
    async def delete_grant(self, user: str, camera: str) -> str: ...
    async def create_event(
        self, uid: str, camera: str, at: int, kind: str, labels: list[str],
        key: Optional[str], body_hash: str,
    ) -> Union[Event, str]: ...
    async def get_event(self, eid: str) -> Optional[Event]: ...
    async def patch_event(self, eid: str, note: str, version: int) -> Union[Event, str]: ...
    async def delete_event(self, eid: str) -> bool: ...
    async def list_events(
        self, cameras: Optional[list[str]], kind: Optional[str], frm: Optional[int],
        to: Optional[int], limit: int, cursor: Optional[tuple[int, str]],
    ) -> list[Event]: ...


# --------------------------------------------------------------------------
# PostgreSQL storage
# --------------------------------------------------------------------------

SCHEMA: str = """
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  role TEXT NOT NULL CHECK (role IN ('admin','member','device'))
);
CREATE TABLE IF NOT EXISTS grants (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  camera TEXT NOT NULL,
  level TEXT NOT NULL CHECK (level IN ('view','manage')),
  PRIMARY KEY (user_id, camera)
);
CREATE TABLE IF NOT EXISTS events (
  id TEXT PRIMARY KEY,
  camera TEXT NOT NULL,
  at BIGINT NOT NULL CHECK (at >= 0),
  kind TEXT NOT NULL CHECK (kind IN ('person','vehicle','animal','motion')),
  labels JSONB NOT NULL DEFAULT '[]'::jsonb,
  note TEXT NOT NULL DEFAULT '',
  version INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS idempotency (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  key TEXT NOT NULL,
  body_hash TEXT NOT NULL,
  event_id TEXT NOT NULL REFERENCES events(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id, key)
);
CREATE INDEX IF NOT EXISTS events_at_idx ON events (at DESC, id DESC);
CREATE INDEX IF NOT EXISTS grants_user_idx ON grants (user_id);
"""

SQL_ENSURE_ADMIN: str = (
    "INSERT INTO users (id, role) "
    "SELECT $1, 'admin' WHERE NOT EXISTS (SELECT 1 FROM users) "
    "ON CONFLICT (id) DO NOTHING"
)
SQL_USER_ROLE: str = "SELECT role FROM users WHERE id = $1"
SQL_USER_GRANTS: str = "SELECT camera, level FROM grants WHERE user_id = $1 ORDER BY camera"
SQL_ADMIN_COUNT: str = "SELECT count(*) FROM users WHERE role = 'admin'"
SQL_MANAGE_COUNT: str = "SELECT count(*) FROM grants WHERE user_id = $1 AND level = 'manage'"
SQL_LOCK_USERS: str = "LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE"
SQL_UPSERT_USER: str = (
    "INSERT INTO users (id, role) VALUES ($1, $2) "
    "ON CONFLICT (id) DO UPDATE SET role = EXCLUDED.role"
)
SQL_DELETE_USER: str = "DELETE FROM users WHERE id = $1"
SQL_UPSERT_GRANT: str = (
    "INSERT INTO grants (user_id, camera, level) VALUES ($1, $2, $3) "
    "ON CONFLICT (user_id, camera) DO UPDATE SET level = EXCLUDED.level"
)
SQL_DELETE_GRANT: str = "DELETE FROM grants WHERE user_id = $1 AND camera = $2"
SQL_IDEM_INSERT: str = (
    "INSERT INTO idempotency (user_id, key, body_hash, event_id) VALUES ($1, $2, $3, $4) "
    "ON CONFLICT (user_id, key) DO NOTHING"
)
SQL_IDEM_SELECT: str = (
    "SELECT (created_at > now() - interval '24 hours') AS fresh, body_hash, event_id "
    "FROM idempotency WHERE user_id = $1 AND key = $2"
)
SQL_IDEM_DELETE: str = "DELETE FROM idempotency WHERE user_id = $1 AND key = $2"
SQL_EVENT_INSERT: str = (
    "INSERT INTO events (id, camera, at, kind, labels, note, version) "
    "VALUES ($1, $2, $3, $4, $5::jsonb, '', 1)"
)
SQL_EVENT_SELECT: str = (
    "SELECT id, camera, at, kind, labels, note, version FROM events WHERE id = $1"
)
SQL_EVENT_PATCH: str = (
    "UPDATE events SET note = $2, version = version + 1 "
    "WHERE id = $1 AND version = $3 "
    "RETURNING id, camera, at, kind, labels, note, version"
)
SQL_EVENT_DELETE: str = "DELETE FROM events WHERE id = $1 RETURNING id"


def row_to_event(row: asyncpg.Record) -> Event:
    labels: Any = row["labels"]
    return Event(
        id=row["id"],
        camera=row["camera"],
        at=int(row["at"]),
        kind=row["kind"],
        labels=json.loads(labels) if isinstance(labels, str) else list(labels),
        note=row["note"],
        version=int(row["version"]),
    )


class PgDb:
    def __init__(self, pool: asyncpg.Pool) -> None:
        self._pool = pool

    async def ensure_admin(self, admin_id: str) -> None:
        async with self._pool.acquire() as c:
            await c.execute(SQL_ENSURE_ADMIN, admin_id)

    async def get_user(self, uid: str) -> Optional[UserRec]:
        async with self._pool.acquire() as c:
            role: Optional[str] = await c.fetchval(SQL_USER_ROLE, uid)
            if role is None:
                return None
            rows = await c.fetch(SQL_USER_GRANTS, uid)
            return UserRec(
                user=uid, role=role,
                grants=[Grant(camera=r["camera"], level=r["level"]) for r in rows],
            )

    async def put_user(self, uid: str, role: str) -> str:
        async with self._pool.acquire() as c:
            async with c.transaction():
                await c.execute(SQL_LOCK_USERS)
                current: Optional[str] = await c.fetchval(SQL_USER_ROLE, uid)
                if current == "admin" and role != "admin":
                    if await c.fetchval(SQL_ADMIN_COUNT) <= 1:
                        return "last_admin"
                if role == "device" and await c.fetchval(SQL_MANAGE_COUNT, uid) > 0:
                    return "device_manage"
                await c.execute(SQL_UPSERT_USER, uid, role)
        return "ok"

    async def delete_user(self, uid: str) -> str:
        async with self._pool.acquire() as c:
            async with c.transaction():
                await c.execute(SQL_LOCK_USERS)
                current: Optional[str] = await c.fetchval(SQL_USER_ROLE, uid)
                if current is None:
                    return "not_found"
                if current == "admin" and await c.fetchval(SQL_ADMIN_COUNT) <= 1:
                    return "last_admin"
                await c.execute(SQL_DELETE_USER, uid)
        return "ok"

    async def put_grant(self, user: str, camera: str, level: str) -> str:
        async with self._pool.acquire() as c:
            async with c.transaction():
                await c.execute(SQL_LOCK_USERS)
                role: Optional[str] = await c.fetchval(SQL_USER_ROLE, user)
                if role is None:
                    return "no_user"
                if role == "device" and level == "manage":
                    return "device_manage"
                await c.execute(SQL_UPSERT_GRANT, user, camera, level)
        return "ok"

    async def delete_grant(self, user: str, camera: str) -> str:
        async with self._pool.acquire() as c:
            status: str = await c.execute(SQL_DELETE_GRANT, user, camera)
        return "ok" if int(status.split()[-1]) > 0 else "not_found"

    async def create_event(
        self, uid: str, camera: str, at: int, kind: str, labels: list[str],
        key: Optional[str], body_hash: str,
    ) -> Union[Event, str]:
        # The event row is inserted first in the transaction so the
        # idempotency row's FK to events(id) is satisfied at insert time.
        # A key hit rolls the whole transaction back (the event insert too),
        # so a losing concurrent sender commits nothing, then reads the
        # winner's event on the same connection.
        labels_json: str = json.dumps(labels)
        for _attempt in range(3):
            eid: str = uuid.uuid4().hex
            async with self._pool.acquire() as c:
                hit_id: Optional[str] = None
                try:
                    async with c.transaction():
                        await c.execute(SQL_EVENT_INSERT, eid, camera, at, kind, labels_json)
                        if key is not None:
                            status: str = await c.execute(SQL_IDEM_INSERT, uid, key, body_hash, eid)
                            if status.endswith(" 0"):
                                old: Optional[asyncpg.Record] = await c.fetchrow(
                                    SQL_IDEM_SELECT, uid, key)
                                if old is None:
                                    raise _IdemAgain()
                                if not old["fresh"]:
                                    # key is older than 24 hours: replace it
                                    await c.execute(SQL_IDEM_DELETE, uid, key)
                                    await c.execute(SQL_IDEM_INSERT, uid, key, body_hash, eid)
                                elif old["body_hash"] != body_hash:
                                    raise _IdemMismatch()
                                else:
                                    raise _IdemHit(str(old["event_id"]))
                except _IdemHit as exc:
                    hit_id = exc.event_id
                except _IdemMismatch:
                    return "idempotency_mismatch"
                except _IdemAgain:
                    continue
                if hit_id is not None:
                    row: Optional[asyncpg.Record] = await c.fetchrow(SQL_EVENT_SELECT, hit_id)
                    if row is not None:
                        return row_to_event(row)
                    continue
            return Event(id=eid, camera=camera, at=at, kind=kind, labels=labels,
                         note="", version=1)
        return "idempotency_race_lost"

    async def get_event(self, eid: str) -> Optional[Event]:
        async with self._pool.acquire() as c:
            row = await c.fetchrow(SQL_EVENT_SELECT, eid)
        return row_to_event(row) if row is not None else None

    async def patch_event(self, eid: str, note: str, version: int) -> Union[Event, str]:
        async with self._pool.acquire() as c:
            row = await c.fetchrow(SQL_EVENT_PATCH, eid, note, version)
            if row is not None:
                return row_to_event(row)
            exists: Optional[str] = await c.fetchval(SQL_EVENT_SELECT, eid)
        return "version_mismatch" if exists is not None else "not_found"

    async def delete_event(self, eid: str) -> bool:
        async with self._pool.acquire() as c:
            row = await c.fetchrow(SQL_EVENT_DELETE, eid)
        return row is not None

    async def list_events(
        self, cameras: Optional[list[str]], kind: Optional[str], frm: Optional[int],
        to: Optional[int], limit: int, cursor: Optional[tuple[int, str]],
    ) -> list[Event]:
        conds: list[str] = []
        args: list[Any] = []
        if cameras is not None:
            args.append(cameras)
            conds.append(f"camera = ANY(${len(args)}::text[])")
        if kind is not None:
            args.append(kind)
            conds.append(f"kind = ${len(args)}")
        if frm is not None:
            args.append(frm)
            conds.append(f"at >= ${len(args)}")
        if to is not None:
            args.append(to)
            conds.append(f"at < ${len(args)}")
        if cursor is not None:
            args.append(cursor[0])
            args.append(cursor[1])
            conds.append(f"(at < ${len(args) - 1} OR (at = ${len(args) - 1} AND id < ${len(args)}))")
        args.append(limit)
        sql: str = (
            "SELECT id, camera, at, kind, labels, note, version FROM events"
            + (" WHERE " + " AND ".join(conds) if conds else "")
            + f" ORDER BY at DESC, id DESC LIMIT ${len(args)}"
        )
        async with self._pool.acquire() as c:
            rows = await c.fetch(sql, *args)
        return [row_to_event(r) for r in rows]


# --------------------------------------------------------------------------
# HTTP layer
# --------------------------------------------------------------------------

def J(status: int, payload: Any) -> JSONResponse:
    return JSONResponse(payload, status_code=status)


def ERR(status: int, message: str) -> JSONResponse:
    return JSONResponse({"error": message}, status_code=status)


def valid_user_id(value: object) -> bool:
    return isinstance(value, str) and USER_RE.fullmatch(value) is not None


def valid_camera(value: object) -> bool:
    return isinstance(value, str) and CAMERA_RE.fullmatch(value) is not None


def valid_grant_camera(value: object) -> bool:
    return isinstance(value, str) and GRANT_CAMERA_RE.fullmatch(value) is not None


def valid_int(value: object, minimum: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= minimum


def can_view(user: UserRec, camera: str) -> bool:
    if user["role"] == "admin":
        return True
    return any(
        g["camera"] == camera or g["camera"] == "*" for g in user["grants"]
    )


def can_manage(user: UserRec, camera: str) -> bool:
    if user["role"] == "admin":
        return True
    return any(
        g["level"] == "manage" and (g["camera"] == camera or g["camera"] == "*")
        for g in user["grants"]
    )


def get_db() -> Db:
    db: Optional[Db] = getattr(app.state, "db", None)
    if db is None:
        raise DbUnavailable("database not configured")
    return db


async def authenticate(request: Request) -> tuple[UserRec, None] | tuple[None, JSONResponse]:
    uid: Optional[str] = request.headers.get("x-user")
    if uid is None or USER_RE.fullmatch(uid) is None:
        return None, ERR(401, "missing or invalid X-User")
    admin: str = os.environ.get("ADMIN", "")
    if admin and USER_RE.fullmatch(admin) is not None:
        await get_db().ensure_admin(admin)
    user: Optional[UserRec] = await get_db().get_user(uid)
    if user is None:
        return None, ERR(401, "unknown user")
    return user, None


async def json_body(request: Request) -> tuple[dict[str, Any], None] | tuple[None, JSONResponse]:
    try:
        data: Any = await request.json()
    except Exception:
        return None, ERR(400, "body is not valid JSON")
    if not isinstance(data, dict):
        return None, ERR(400, "body must be a JSON object")
    return data, None


def parse_event_body(data: dict[str, Any]) -> Optional[tuple[str, int, str, list[str]]]:
    camera, at, kind, labels = data.get("camera"), data.get("at"), data.get("kind"), data.get("labels")
    if not valid_camera(camera):
        return None
    if not valid_int(at, 0):
        return None
    if kind not in KINDS:
        return None
    if not isinstance(labels, list) or len(labels) > 16:
        return None
    out: list[str] = []
    for label in labels:
        if not isinstance(label, str) or not (1 <= len(label) <= 40):
            return None
        if label in out:
            return None  # labels must be distinct
        out.append(label)
    return (str(camera), int(at), str(kind), out)


def encode_cursor(event: Event) -> str:
    raw: bytes = f"{event['at']}:{event['id']}".encode("ascii")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode_cursor(value: str) -> Optional[tuple[int, str]]:
    try:
        raw: bytes = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
        text: str = raw.decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    at_part, sep, id_part = text.partition(":")
    if sep != ":" or not at_part.isdigit() or ID_RE.fullmatch(id_part) is None:
        return None
    return (int(at_part), id_part)


class ListParams(TypedDict):
    camera: Optional[str]
    kind: Optional[str]
    frm: Optional[int]
    to: Optional[int]
    limit: int
    cursor: Optional[tuple[int, str]]


def parse_list_query(request: Request) -> tuple[ListParams, None] | tuple[None, JSONResponse]:
    qp = request.query_params

    def opt(name: str) -> Optional[str]:
        v: Optional[str] = qp.get(name)
        return None if v is None or v == "" else v

    camera: Optional[str] = opt("camera")
    if camera is not None and not valid_camera(camera):
        return None, ERR(400, "invalid camera")
    kind: Optional[str] = opt("kind")
    if kind is not None and kind not in KINDS:
        return None, ERR(400, "invalid kind")

    def pint(name: str) -> tuple[Optional[int], None] | tuple[None, JSONResponse]:
        v: Optional[str] = opt(name)
        if v is None:
            return None, None
        if not v.isdigit():
            return None, ERR(400, f"invalid {name}")
        return int(v), None

    frm, err = pint("from")
    if err is not None:
        return None, err
    to, err = pint("to")
    if err is not None:
        return None, err
    limit, err = pint("limit")
    if err is not None:
        return None, err
    if limit is None:
        limit = 50
    if not (1 <= limit <= 500):
        return None, ERR(400, "limit must be 1..500")
    cursor: Optional[tuple[int, str]] = None
    after: Optional[str] = opt("after")
    if after is not None:
        cursor = decode_cursor(after)
        if cursor is None:
            return None, ERR(400, "invalid after")
    return ListParams(camera=camera, kind=kind, frm=frm, to=to, limit=limit, cursor=cursor), None


app: FastAPI = FastAPI(
    title="events",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)


class GuardMiddleware:
    """Converts database trouble into 503, and enforces a 2-second answer deadline."""

    def __init__(self, app: ASGIApp) -> None:
        self._app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return
        try:
            async with asyncio.timeout(DB_DEADLINE):
                await self._app(scope, receive, send)
        except (DbUnavailable, asyncio.TimeoutError, TimeoutError, OSError,
                asyncpg.exceptions.PostgresError, asyncpg.exceptions.InterfaceError):
            response: Response = ERR(503, "database unavailable")
            await response(scope, receive, send)


class BodyLimitMiddleware:
    """Rejects bodies over 64 KiB with 413 before any handling."""

    def __init__(self, app: ASGIApp) -> None:
        self._app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["method"] not in ("POST", "PUT", "PATCH", "DELETE"):
            await self._app(scope, receive, send)
            return
        headers = {k.lower(): v for k, v in scope["headers"]}
        declared = headers.get(b"content-length", b"").decode("latin-1")
        if declared.isdigit() and int(declared) > MAX_BODY:
            await ERR(413, "body too large")(scope, receive, send)
            return
        chunks: list[bytes] = []
        total: int = 0
        more: bool = True
        while more:
            message: Message = await receive()
            if message["type"] == "http.disconnect":
                await ERR(400, "client disconnected")(scope, receive, send)
                return
            chunk: bytes = message.get("body", b"")
            if chunk:
                chunks.append(chunk)
                total += len(chunk)
                if total > MAX_BODY:
                    await ERR(413, "body too large")(scope, receive, send)
                    return
            more = message["more_body"]
        async def replay() -> Message:
            return {"type": "http.request", "body": b"".join(chunks), "more_body": False}
        await self._app(scope, replay, send)


# Routes


@app.get("/me")
async def get_me(request: Request) -> JSONResponse:
    user, err = await authenticate(request)
    if err is not None:
        return err
    assert user is not None
    grants: list[Grant] = sorted(
        (Grant(camera=g["camera"], level=g["level"]) for g in user["grants"]),
        key=lambda g: g["camera"],
    )
    return J(200, {"user": user["user"], "role": user["role"], "grants": grants})


@app.put("/users/{uid}")
async def put_user(request: Request, uid: str) -> JSONResponse:
    user, err = await authenticate(request)
    if err is not None:
        return err
    assert user is not None
    if user["role"] != "admin":
        return ERR(403, "admin only")
    if not valid_user_id(uid):
        return ERR(400, "invalid user id")
    data, err = await json_body(request)
    if err is not None:
        return err
    assert data is not None
    role: Any = data.get("role")
    if role not in ROLES:
        return ERR(400, "role must be admin, member or device")
    result: str = await get_db().put_user(uid, str(role))
    if result == "last_admin":
        return ERR(409, "cannot remove the last admin")
    if result == "device_manage":
        return ERR(409, "user has manage grants and cannot become a device")
    return J(200, {})


@app.delete("/users/{uid}")
async def delete_user(request: Request, uid: str) -> JSONResponse:
    user, err = await authenticate(request)
    if err is not None:
        return err
    assert user is not None
    if user["role"] != "admin":
        return ERR(403, "admin only")
    if not valid_user_id(uid):
        return ERR(400, "invalid user id")
    result: str = await get_db().delete_user(uid)
    if result == "not_found":
        return ERR(404, "user not found")
    if result == "last_admin":
        return ERR(409, "cannot delete the last admin")
    return J(200, {})


@app.put("/grants")
async def put_grant(request: Request) -> JSONResponse:
    user, err = await authenticate(request)
    if err is not None:
        return err
    assert user is not None
    if user["role"] != "admin":
        return ERR(403, "admin only")
    data, err = await json_body(request)
    if err is not None:
        return err
    assert data is not None
    target: Any = data.get("user")
    camera: Any = data.get("camera")
    level: Any = data.get("level")
    if not valid_user_id(target):
        return ERR(400, "invalid user")
    if not valid_grant_camera(camera):
        return ERR(400, "invalid camera")
    if level not in LEVELS:
        return ERR(400, "level must be view or manage")
    result: str = await get_db().put_grant(str(target), str(camera), str(level))
    if result == "no_user":
        return ERR(400, "user does not exist")
    if result == "device_manage":
        return ERR(422, "a device cannot be given manage")
    return J(200, {})


@app.delete("/grants")
async def delete_grant(request: Request) -> JSONResponse:
    user, err = await authenticate(request)
    if err is not None:
        return err
    assert user is not None
    if user["role"] != "admin":
        return ERR(403, "admin only")
    data, err = await json_body(request)
    if err is not None:
        return err
    assert data is not None
    target: Any = data.get("user")
    camera: Any = data.get("camera")
    if not valid_user_id(target) or not valid_grant_camera(camera):
        return ERR(400, "invalid user or camera")
    result: str = await get_db().delete_grant(str(target), str(camera))
    if result == "not_found":
        return ERR(404, "grant not found")
    return J(200, {})


@app.post("/events")
async def create_event(request: Request) -> JSONResponse:
    user, err = await authenticate(request)
    if err is not None:
        return err
    assert user is not None
    data, err = await json_body(request)
    if err is not None:
        return err
    assert data is not None
    parsed = parse_event_body(data)
    if parsed is None:
        return ERR(400, "invalid event body")
    camera, at, kind, labels = parsed
    key: Optional[str] = request.headers.get("idempotency-key")
    if key is not None and not (1 <= len(key) <= 100):
        return ERR(400, "Idempotency-Key must be 1-100 characters")
    if not can_manage(user, camera):
        return ERR(403, "manage on this camera required")
    body_hash: str = hashlib.sha256(
        json.dumps({"camera": camera, "at": at, "kind": kind, "labels": labels},
                   sort_keys=True).encode("utf-8")
    ).hexdigest()
    result = await get_db().create_event(user["user"], camera, at, kind, labels, key, body_hash)
    if isinstance(result, str):
        if result == "idempotency_mismatch":
            return ERR(409, "idempotency key already used with a different body")
        raise DbUnavailable("idempotency race lost")
    return J(201, result)


@app.get("/events")
async def list_events(request: Request) -> JSONResponse:
    user, err = await authenticate(request)
    if err is not None:
        return err
    assert user is not None
    params, err = parse_list_query(request)
    if err is not None:
        return err
    assert params is not None
    cameras: Optional[list[str]] = None
    if user["role"] != "admin" and not any(g["camera"] == "*" for g in user["grants"]):
        cameras = list(dict.fromkeys(g["camera"] for g in user["grants"]))
    camera_q: Optional[str] = params["camera"]
    if camera_q is not None:
        if cameras is None:
            cameras = [camera_q]
        elif camera_q in cameras:
            cameras = [camera_q]
        else:
            return J(200, {"events": [], "next": None})
    if cameras is not None and not cameras:
        return J(200, {"events": [], "next": None})
    rows: list[Event] = await get_db().list_events(
        cameras, params["kind"], params["frm"], params["to"],
        params["limit"] + 1, params["cursor"],
    )
    limit: int = params["limit"]
    more: bool = len(rows) > limit
    page: list[Event] = rows[:limit]
    nxt: Optional[str] = encode_cursor(page[-1]) if more and page else None
    return J(200, {"events": page, "next": nxt})


@app.get("/events/{eid}")
async def get_event(request: Request, eid: str) -> JSONResponse:
    user, err = await authenticate(request)
    if err is not None:
        return err
    assert user is not None
    event: Optional[Event] = await get_db().get_event(eid)
    if event is None or not can_view(user, event["camera"]):
        return ERR(404, "not found")
    return J(200, event)


@app.patch("/events/{eid}")
async def patch_event(request: Request, eid: str) -> JSONResponse:
    user, err = await authenticate(request)
    if err is not None:
        return err
    assert user is not None
    raw: Optional[str] = request.headers.get("if-match")
    if raw is None:
        return ERR(428, "If-Match with the current version is required")
    token: str = raw.strip().strip('"')
    if not token.isdigit():
        return ERR(400, "If-Match must be a version number")
    version: int = int(token)
    data, err = await json_body(request)
    if err is not None:
        return err
    assert data is not None
    note: Any = data.get("note")
    if not isinstance(note, str) or len(note) > 2000:
        return ERR(400, "note must be a string of at most 2000 characters")
    event: Optional[Event] = await get_db().get_event(eid)
    if event is None:
        return ERR(404, "not found")
    if not can_manage(user, event["camera"]):
        return ERR(403, "manage on this camera required")
    result = await get_db().patch_event(eid, note, version)
    if isinstance(result, str):
        if result == "not_found":
            return ERR(404, "not found")
        return ERR(412, "version is not current")
    return J(200, result)


@app.delete("/events/{eid}")
async def delete_event(request: Request, eid: str) -> JSONResponse:
    user, err = await authenticate(request)
    if err is not None:
        return err
    assert user is not None
    event: Optional[Event] = await get_db().get_event(eid)
    if event is None:
        return ERR(404, "not found")
    if not can_manage(user, event["camera"]):
        return ERR(403, "manage on this camera required")
    if not await get_db().delete_event(eid):
        return ERR(404, "not found")
    return J(200, {})


# Startup, shutdown and app wiring


async def init_schema(pool: asyncpg.Pool) -> None:
    while True:
        try:
            async with pool.acquire() as c:
                async with c.transaction():
                    await c.execute(SCHEMA)
            return
        except asyncio.CancelledError:
            raise
        except Exception:
            await asyncio.sleep(0.5)


async def boot(dsn: str) -> None:
    while True:
        try:
            pool: asyncpg.Pool = await asyncpg.create_pool(
                dsn, min_size=0, max_size=POOL_MAX,
                timeout=POOL_ACQUIRE_TIMEOUT, command_timeout=COMMAND_TIMEOUT,
            )
        except asyncio.CancelledError:
            raise
        except Exception:
            await asyncio.sleep(0.5)
            continue
        app.state.pool = pool
        app.state.db = PgDb(pool)
        await init_schema(pool)
        return


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    app.state.db = None
    app.state.pool = None
    dsn: str = os.environ.get("DATABASE_URL", "")
    task: Optional[asyncio.Task[None]] = asyncio.create_task(boot(dsn)) if dsn else None
    try:
        yield
    finally:
        if task is not None:
            task.cancel()
            try:
                await task
            except (asyncio.CancelledError, Exception):
                pass
        pool: Optional[asyncpg.Pool] = getattr(app.state, "pool", None)
        if pool is not None:
            await pool.close()


app.router.lifespan_context = lifespan
app.add_middleware(GuardMiddleware)
app.add_middleware(BodyLimitMiddleware)


@app.exception_handler(RequestValidationError)
async def on_validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
    return ERR(400, "invalid request")


def main() -> None:
    port: int = int(os.environ.get("PORT", str(PORT_DEFAULT)))
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")


if __name__ == "__main__":
    main()
