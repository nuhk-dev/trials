"""Events service: detection events in PostgreSQL with per-camera grants."""

from __future__ import annotations

import asyncio
import json
import os
import re
import sys
import traceback
import uuid
from typing import Any

import asyncpg
from aiohttp import web
from multidict import MultiDictProxy

NAME_RE = re.compile(r"[a-z0-9-]{1,40}")
EVENT_ID_RE = re.compile(r"[0-9a-f]{32}")
CURSOR_RE = re.compile(r"([0-9]{1,19})_([0-9a-f]{32})")
INT_RE = re.compile(r"[0-9]{1,19}")
MAX_BIGINT = 2**63 - 1
BODY_LIMIT = 64 * 1024
ROLES = ("admin", "member", "device")
LEVELS = ("view", "manage")
KINDS = ("person", "vehicle", "animal", "motion")
DB_TIMEOUT = 1.8
CONNECT_TIMEOUT = 1.5
POOL_MAX = 8

EVENT_COLS = "id, camera, at, kind, labels, note, version"

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id text PRIMARY KEY,
    role text NOT NULL
);
CREATE TABLE IF NOT EXISTS grants (
    user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    camera text NOT NULL,
    level text NOT NULL,
    PRIMARY KEY (user_id, camera)
);
CREATE TABLE IF NOT EXISTS events (
    id text COLLATE "C" PRIMARY KEY,
    camera text NOT NULL,
    at bigint NOT NULL,
    kind text NOT NULL,
    labels text NOT NULL,
    note text NOT NULL,
    version bigint NOT NULL
);
CREATE INDEX IF NOT EXISTS events_at_id ON events (at DESC, id DESC);
CREATE INDEX IF NOT EXISTS events_camera_at_id ON events (camera, at DESC, id DESC);
CREATE TABLE IF NOT EXISTS idem (
    user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    key text NOT NULL,
    request text NOT NULL,
    event_id text NOT NULL,
    response text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, key)
);
"""


class HTTPError(Exception):
    def __init__(self, status: int, message: str, headers: dict[str, str] | None = None) -> None:
        super().__init__(message)
        self.status: int = status
        self.message: str = message
        self.headers: dict[str, str] = headers or {}


def json_response(status: int, body: Any, headers: dict[str, str] | None = None) -> web.Response:
    return web.Response(
        status=status,
        text=json.dumps(body),
        content_type="application/json",
        headers=headers,
    )


class Caller:
    def __init__(self, uid: str, role: str, grants: dict[str, str]) -> None:
        self.uid: str = uid
        self.role: str = role
        self.grants: dict[str, str] = grants

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"

    def level(self, camera: str) -> int:
        """0 = nothing, 1 = view, 2 = manage."""
        if self.is_admin:
            return 2
        best = 0
        for key in (camera, "*"):
            lv = self.grants.get(key)
            if lv == "manage":
                best = 2
            elif lv == "view" and best < 1:
                best = 1
        if self.role == "device" and best > 1:
            best = 1
        return best


class Req:
    def __init__(
        self,
        name: str,
        arg: str | None,
        method: str,
        uid: str,
        body: bytes,
        query: MultiDictProxy[str],
        if_match: str | None,
        idem_key: str | None,
    ) -> None:
        self.name: str = name
        self.arg: str | None = arg
        self.method: str = method
        self.uid: str = uid
        self.body: bytes = body
        self.query: MultiDictProxy[str] = query
        self.if_match: str | None = if_match
        self.idem_key: str | None = idem_key


def route(path: str) -> tuple[str, str | None, tuple[str, ...]] | None:
    if path == "/me":
        return ("me", None, ("GET",))
    if path == "/grants":
        return ("grants", None, ("PUT", "DELETE"))
    if path == "/events":
        return ("events", None, ("GET", "POST"))
    parts = path.split("/")
    if len(parts) == 3 and parts[0] == "" and parts[2] != "":
        if parts[1] == "users":
            return ("user", parts[2], ("PUT", "DELETE"))
        if parts[1] == "events":
            return ("event", parts[2], ("GET", "PATCH", "DELETE"))
    return None


async def read_body(request: web.Request) -> bytes:
    length = request.content_length
    if length is not None and length > BODY_LIMIT:
        raise HTTPError(413, "body too large")
    buf = bytearray()
    while True:
        chunk = await request.content.read(65536)
        if not chunk:
            break
        buf += chunk
        if len(buf) > BODY_LIMIT:
            raise HTTPError(413, "body too large")
    return bytes(buf)


def parse_object(body: bytes) -> dict[str, Any]:
    try:
        data = json.loads(body)
    except Exception:
        raise HTTPError(400, "invalid JSON") from None
    if not isinstance(data, dict):
        raise HTTPError(400, "body must be a JSON object")
    return data


def is_name(value: Any) -> bool:
    return isinstance(value, str) and NAME_RE.fullmatch(value) is not None


def parse_new_event(data: dict[str, Any]) -> tuple[str, int, str, list[str]]:
    camera = data.get("camera")
    if not is_name(camera):
        raise HTTPError(400, "invalid camera")
    at = data.get("at")
    if type(at) is not int or at < 0 or at > MAX_BIGINT:
        raise HTTPError(400, "invalid at")
    kind = data.get("kind")
    if not isinstance(kind, str) or kind not in KINDS:
        raise HTTPError(400, "invalid kind")
    labels = data.get("labels", [])
    if not isinstance(labels, list) or len(labels) > 16:
        raise HTTPError(400, "invalid labels")
    seen: set[str] = set()
    out: list[str] = []
    for label in labels:
        if not isinstance(label, str) or not (1 <= len(label) <= 40) or label in seen:
            raise HTTPError(400, "invalid labels")
        seen.add(label)
        out.append(label)
    assert isinstance(camera, str)
    return camera, at, kind, out


def event_out(row: asyncpg.Record) -> dict[str, Any]:
    return {
        "id": row["id"],
        "camera": row["camera"],
        "at": row["at"],
        "kind": row["kind"],
        "labels": json.loads(row["labels"]),
        "note": json.loads(row["note"]),
        "version": row["version"],
    }


def parse_query_int(value: str | None, name: str) -> int | None:
    if value is None:
        return None
    if INT_RE.fullmatch(value) is None:
        raise HTTPError(400, f"invalid {name}")
    n = int(value)
    if n > MAX_BIGINT:
        raise HTTPError(400, f"invalid {name}")
    return n


def parse_if_match(value: str) -> int | None:
    v = value.strip()
    if v.startswith("W/"):
        v = v[2:]
    if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
        v = v[1:-1]
    if INT_RE.fullmatch(v) is None:
        return None
    return int(v)


async def lock_users(conn: asyncpg.Connection) -> None:
    await conn.execute("SELECT pg_advisory_xact_lock(1, 0)")


class Service:
    def __init__(self, dsn: str, admin: str | None) -> None:
        self.dsn: str = dsn
        self.admin: str | None = admin if admin is not None and NAME_RE.fullmatch(admin) else None
        self.pool: asyncpg.Pool | None = None
        self.pool_lock: asyncio.Lock = asyncio.Lock()
        self.schema_ready: bool = False

    async def get_pool(self) -> asyncpg.Pool:
        if self.pool is not None:
            return self.pool
        async with self.pool_lock:
            if self.pool is None:
                self.pool = await asyncpg.create_pool(
                    self.dsn,
                    min_size=0,
                    max_size=POOL_MAX,
                    timeout=CONNECT_TIMEOUT,
                    max_inactive_connection_lifetime=60.0,
                )
            return self.pool

    async def init_schema(self, conn: asyncpg.Connection) -> None:
        async with conn.transaction():
            await conn.execute("SELECT pg_advisory_xact_lock(0, 0)")
            await conn.execute(SCHEMA)
            if self.admin is not None:
                await conn.execute(
                    "INSERT INTO users (id, role) SELECT $1, 'admin' "
                    "WHERE NOT EXISTS (SELECT 1 FROM users) ON CONFLICT (id) DO NOTHING",
                    self.admin,
                )
        self.schema_ready = True

    # ---------------------------------------------------------------- HTTP

    async def handle(self, request: web.Request) -> web.StreamResponse:
        try:
            r = route(request.path)
            if r is None:
                raise HTTPError(404, "not found")
            name, arg, methods = r
            if request.method not in methods:
                raise HTTPError(405, "method not allowed", {"Allow": ", ".join(methods)})
            uid = request.headers.get("X-User")
            if uid is None or NAME_RE.fullmatch(uid) is None:
                raise HTTPError(401, "unauthenticated")
            body = b""
            if request.method in ("POST", "PUT", "PATCH", "DELETE"):
                body = await read_body(request)
            req = Req(
                name=name,
                arg=arg,
                method=request.method,
                uid=uid,
                body=body,
                query=request.query,
                if_match=request.headers.get("If-Match"),
                idem_key=request.headers.get("Idempotency-Key"),
            )
            return await self.run(req)
        except HTTPError as e:
            resp = json_response(e.status, {"error": e.message}, e.headers)
            if e.status == 413:
                resp.force_close()
            return resp

    async def run(self, req: Req) -> web.Response:
        try:
            async with asyncio.timeout(DB_TIMEOUT):
                attempt = 0
                while True:
                    try:
                        pool = await self.get_pool()
                        async with pool.acquire() as conn:
                            if not self.schema_ready:
                                await self.init_schema(conn)
                            caller = await self.authenticate(conn, req.uid)
                            return await self.dispatch(conn, caller, req)
                    except (
                        asyncpg.exceptions.SerializationError,
                        asyncpg.exceptions.DeadlockDetectedError,
                    ):
                        attempt += 1
                        if attempt >= 5:
                            raise
        except HTTPError:
            raise
        except Exception:
            traceback.print_exc(file=sys.stderr)
            pool_now = self.pool
            if pool_now is not None:
                try:
                    await pool_now.expire_connections()
                except Exception:
                    pass
            return json_response(503, {"error": "database unavailable"})

    async def authenticate(self, conn: asyncpg.Connection, uid: str) -> Caller:
        sql = (
            "SELECT u.role, g.camera, g.level FROM users u "
            "LEFT JOIN grants g ON g.user_id = u.id WHERE u.id = $1"
        )
        rows = await conn.fetch(sql, uid)
        if not rows and self.admin is not None:
            await conn.execute(
                "INSERT INTO users (id, role) SELECT $1, 'admin' "
                "WHERE NOT EXISTS (SELECT 1 FROM users) ON CONFLICT (id) DO NOTHING",
                self.admin,
            )
            rows = await conn.fetch(sql, uid)
        if not rows:
            raise HTTPError(401, "unknown user")
        role: str = rows[0]["role"]
        grants: dict[str, str] = {}
        for row in rows:
            if row["camera"] is not None:
                grants[row["camera"]] = row["level"]
        return Caller(uid, role, grants)

    async def dispatch(self, conn: asyncpg.Connection, caller: Caller, req: Req) -> web.Response:
        name = req.name
        method = req.method
        if name == "me":
            return self.get_me(caller)
        if name == "user":
            assert req.arg is not None
            if method == "PUT":
                return await self.put_user(conn, caller, req.arg, req.body)
            return await self.delete_user(conn, caller, req.arg)
        if name == "grants":
            if method == "PUT":
                return await self.put_grant(conn, caller, req.body)
            return await self.delete_grant(conn, caller, req.body)
        if name == "events":
            if method == "POST":
                return await self.post_event(conn, caller, req)
            return await self.list_events(conn, caller, req.query)
        assert req.arg is not None
        if method == "GET":
            return await self.get_event(conn, caller, req.arg)
        if method == "PATCH":
            return await self.patch_event(conn, caller, req)
        return await self.delete_event(conn, caller, req.arg)

    # ---------------------------------------------------------- users, grants

    def get_me(self, caller: Caller) -> web.Response:
        grants = [{"camera": c, "level": caller.grants[c]} for c in sorted(caller.grants)]
        return json_response(200, {"user": caller.uid, "role": caller.role, "grants": grants})

    async def put_user(self, conn: asyncpg.Connection, caller: Caller, target: str, body: bytes) -> web.Response:
        if not caller.is_admin:
            raise HTTPError(403, "admin only")
        if NAME_RE.fullmatch(target) is None:
            raise HTTPError(400, "invalid user id")
        data = parse_object(body)
        role = data.get("role")
        if not isinstance(role, str) or role not in ROLES:
            raise HTTPError(400, "invalid role")
        async with conn.transaction():
            await lock_users(conn)
            current = await conn.fetchval("SELECT role FROM users WHERE id = $1", target)
            if current == "admin" and role != "admin":
                admins = await conn.fetchval("SELECT count(*) FROM users WHERE role = 'admin'")
                if admins <= 1:
                    raise HTTPError(409, "cannot remove the last admin")
            if role == "device":
                has_manage = await conn.fetchval(
                    "SELECT EXISTS (SELECT 1 FROM grants WHERE user_id = $1 AND level = 'manage')",
                    target,
                )
                if has_manage:
                    raise HTTPError(409, "user has a manage grant")
            await conn.execute(
                "INSERT INTO users (id, role) VALUES ($1, $2) "
                "ON CONFLICT (id) DO UPDATE SET role = EXCLUDED.role",
                target,
                role,
            )
        return json_response(200, {})

    async def delete_user(self, conn: asyncpg.Connection, caller: Caller, target: str) -> web.Response:
        if not caller.is_admin:
            raise HTTPError(403, "admin only")
        if NAME_RE.fullmatch(target) is None:
            raise HTTPError(400, "invalid user id")
        async with conn.transaction():
            await lock_users(conn)
            current = await conn.fetchval("SELECT role FROM users WHERE id = $1", target)
            if current is None:
                raise HTTPError(404, "no such user")
            if current == "admin":
                admins = await conn.fetchval("SELECT count(*) FROM users WHERE role = 'admin'")
                if admins <= 1:
                    raise HTTPError(409, "cannot remove the last admin")
            await conn.execute("DELETE FROM users WHERE id = $1", target)
        return json_response(200, {})

    def parse_grant_target(self, data: dict[str, Any]) -> tuple[str, str]:
        user = data.get("user")
        if not is_name(user):
            raise HTTPError(400, "invalid user")
        camera = data.get("camera")
        if not (camera == "*" or is_name(camera)):
            raise HTTPError(400, "invalid camera")
        assert isinstance(user, str) and isinstance(camera, str)
        return user, camera

    async def put_grant(self, conn: asyncpg.Connection, caller: Caller, body: bytes) -> web.Response:
        if not caller.is_admin:
            raise HTTPError(403, "admin only")
        data = parse_object(body)
        user, camera = self.parse_grant_target(data)
        level = data.get("level")
        if not isinstance(level, str) or level not in LEVELS:
            raise HTTPError(400, "invalid level")
        async with conn.transaction():
            await lock_users(conn)
            role = await conn.fetchval("SELECT role FROM users WHERE id = $1", user)
            if role is None:
                raise HTTPError(404, "no such user")
            if role == "device" and level == "manage":
                raise HTTPError(422, "a device cannot have manage")
            await conn.execute(
                "INSERT INTO grants (user_id, camera, level) VALUES ($1, $2, $3) "
                "ON CONFLICT (user_id, camera) DO UPDATE SET level = EXCLUDED.level",
                user,
                camera,
                level,
            )
        return json_response(200, {})

    async def delete_grant(self, conn: asyncpg.Connection, caller: Caller, body: bytes) -> web.Response:
        if not caller.is_admin:
            raise HTTPError(403, "admin only")
        data = parse_object(body)
        user, camera = self.parse_grant_target(data)
        async with conn.transaction():
            await lock_users(conn)
            deleted = await conn.fetchval(
                "DELETE FROM grants WHERE user_id = $1 AND camera = $2 RETURNING 1",
                user,
                camera,
            )
            if deleted is None:
                raise HTTPError(404, "no such grant")
        return json_response(200, {})

    # ----------------------------------------------------------------- events

    async def insert_event(
        self, conn: asyncpg.Connection, camera: str, at: int, kind: str, labels: list[str]
    ) -> asyncpg.Record:
        row = await conn.fetchrow(
            f"INSERT INTO events ({EVENT_COLS}) VALUES ($1, $2, $3, $4, $5, $6, 1) "
            f"RETURNING {EVENT_COLS}",
            uuid.uuid4().hex,
            camera,
            at,
            kind,
            json.dumps(labels),
            json.dumps(""),
        )
        assert row is not None
        return row

    async def post_event(self, conn: asyncpg.Connection, caller: Caller, req: Req) -> web.Response:
        data = parse_object(req.body)
        camera, at, kind, labels = parse_new_event(data)
        if caller.level(camera) < 2:
            raise HTTPError(403, "manage needed")
        key = req.idem_key
        if key is None:
            row = await self.insert_event(conn, camera, at, kind, labels)
            return json_response(201, event_out(row))
        if not (1 <= len(key) <= 100):
            raise HTTPError(400, "invalid Idempotency-Key")
        stored_key = json.dumps(key)
        fingerprint = json.dumps([camera, at, kind, labels])
        async with conn.transaction():
            await conn.execute(
                "SELECT pg_advisory_xact_lock(2, hashtext($1 || '/' || $2))",
                caller.uid,
                stored_key,
            )
            prior = await conn.fetchrow(
                "SELECT request, event_id, response, "
                "created_at > now() - interval '24 hours' AS fresh "
                "FROM idem WHERE user_id = $1 AND key = $2",
                caller.uid,
                stored_key,
            )
            if prior is not None and prior["fresh"]:
                if prior["request"] != fingerprint:
                    raise HTTPError(409, "Idempotency-Key reused with a different body")
                current = await conn.fetchrow(
                    f"SELECT {EVENT_COLS} FROM events WHERE id = $1", prior["event_id"]
                )
                if current is not None:
                    return json_response(201, event_out(current))
                return json_response(201, json.loads(prior["response"]))
            if prior is not None:
                await conn.execute(
                    "DELETE FROM idem WHERE user_id = $1 AND key = $2", caller.uid, stored_key
                )
            row = await self.insert_event(conn, camera, at, kind, labels)
            out = event_out(row)
            await conn.execute(
                "INSERT INTO idem (user_id, key, request, event_id, response) "
                "VALUES ($1, $2, $3, $4, $5)",
                caller.uid,
                stored_key,
                fingerprint,
                row["id"],
                json.dumps(out),
            )
        return json_response(201, out)

    async def get_event(self, conn: asyncpg.Connection, caller: Caller, eid: str) -> web.Response:
        if EVENT_ID_RE.fullmatch(eid) is None:
            raise HTTPError(404, "no such event")
        row = await conn.fetchrow(f"SELECT {EVENT_COLS} FROM events WHERE id = $1", eid)
        if row is None or caller.level(row["camera"]) < 1:
            raise HTTPError(404, "no such event")
        return json_response(200, event_out(row))

    async def patch_event(self, conn: asyncpg.Connection, caller: Caller, req: Req) -> web.Response:
        data = parse_object(req.body)
        note = data.get("note")
        if not isinstance(note, str) or len(note) > 2000:
            raise HTTPError(400, "invalid note")
        eid = req.arg
        assert eid is not None
        if EVENT_ID_RE.fullmatch(eid) is None:
            raise HTTPError(404, "no such event")
        async with conn.transaction():
            row = await conn.fetchrow(
                f"SELECT {EVENT_COLS} FROM events WHERE id = $1 FOR UPDATE", eid
            )
            if row is None:
                raise HTTPError(404, "no such event")
            lv = caller.level(row["camera"])
            if lv < 1:
                raise HTTPError(404, "no such event")
            if lv < 2:
                raise HTTPError(403, "manage needed")
            if req.if_match is None:
                raise HTTPError(428, "If-Match required")
            version = parse_if_match(req.if_match)
            if version is None or version != row["version"]:
                raise HTTPError(412, "version is not current")
            updated = await conn.fetchrow(
                f"UPDATE events SET note = $2, version = version + 1 WHERE id = $1 "
                f"RETURNING {EVENT_COLS}",
                eid,
                json.dumps(note),
            )
            assert updated is not None
        return json_response(200, event_out(updated))

    async def delete_event(self, conn: asyncpg.Connection, caller: Caller, eid: str) -> web.Response:
        if EVENT_ID_RE.fullmatch(eid) is None:
            raise HTTPError(404, "no such event")
        async with conn.transaction():
            camera = await conn.fetchval(
                "SELECT camera FROM events WHERE id = $1 FOR UPDATE", eid
            )
            if camera is None:
                raise HTTPError(404, "no such event")
            lv = caller.level(camera)
            if lv < 1:
                raise HTTPError(404, "no such event")
            if lv < 2:
                raise HTTPError(403, "manage needed")
            await conn.execute("DELETE FROM events WHERE id = $1", eid)
        return json_response(200, {})

    async def list_events(
        self, conn: asyncpg.Connection, caller: Caller, query: MultiDictProxy[str]
    ) -> web.Response:
        camera = query.get("camera")
        if camera is not None and NAME_RE.fullmatch(camera) is None:
            raise HTTPError(400, "invalid camera")
        kind = query.get("kind")
        if kind is not None and kind not in KINDS:
            raise HTTPError(400, "invalid kind")
        frm = parse_query_int(query.get("from"), "from")
        to = parse_query_int(query.get("to"), "to")
        limit = 50
        limit_s = query.get("limit")
        if limit_s is not None:
            parsed = parse_query_int(limit_s, "limit")
            if parsed is None or not (1 <= parsed <= 500):
                raise HTTPError(400, "invalid limit")
            limit = parsed
        cursor: tuple[int, str] | None = None
        after = query.get("after")
        if after is not None:
            m = CURSOR_RE.fullmatch(after)
            if m is None or int(m.group(1)) > MAX_BIGINT:
                raise HTTPError(400, "invalid after")
            cursor = (int(m.group(1)), m.group(2))

        conds: list[str] = []
        args: list[Any] = []

        def param(value: Any) -> str:
            args.append(value)
            return f"${len(args)}"

        if not caller.is_admin and "*" not in caller.grants:
            cams = sorted(caller.grants)
            if not cams:
                return json_response(200, {"events": [], "next": None})
            conds.append(f"camera = ANY({param(cams)}::text[])")
        if camera is not None:
            conds.append(f"camera = {param(camera)}::text")
        if kind is not None:
            conds.append(f"kind = {param(kind)}::text")
        if frm is not None:
            conds.append(f"at >= {param(frm)}::bigint")
        if to is not None:
            conds.append(f"at < {param(to)}::bigint")
        if cursor is not None:
            conds.append(f"(at, id) < ({param(cursor[0])}::bigint, {param(cursor[1])}::text)")
        where = f"WHERE {' AND '.join(conds)}" if conds else ""
        sql = (
            f"SELECT {EVENT_COLS} FROM events {where} "
            f"ORDER BY at DESC, id DESC LIMIT {param(limit + 1)}::int"
        )
        rows = await conn.fetch(sql, *args)
        page = rows[:limit]
        next_cursor: str | None = None
        if len(rows) > limit and page:
            last = page[-1]
            next_cursor = f"{last['at']}_{last['id']}"
        return json_response(200, {"events": [event_out(r) for r in page], "next": next_cursor})


async def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    dsn = os.environ.get("DATABASE_URL", "")
    service = Service(dsn, os.environ.get("ADMIN"))
    app = web.Application()
    app.router.add_route("*", "/{tail:.*}", service.handle)
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", port)
    await site.start()
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main())
