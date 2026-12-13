"""Lease service: decides who holds each camera.

State lives in ``$DATA_DIR/leases.db`` (SQLite); the service answers JSON on
``127.0.0.1:$PORT``.  Every 200 reply is backed by an fsynced commit, so a
``kill -9`` can never lose a decision that was already answered.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from typing import Any, Final

import uvicorn
from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

MAX_BODY_BYTES: Final[int] = 64 * 1024
MAX_ID_LEN: Final[int] = 200
MIN_TTL_MS: Final[int] = 1
MAX_TTL_MS: Final[int] = 86_400_000
NS_PER_MS: Final[int] = 1_000_000


def _is_id(value: object) -> bool:
    """camera / holder: non-empty string of at most 200 characters."""
    return isinstance(value, str) and 1 <= len(value) <= MAX_ID_LEN


def _is_ttl_ms(value: object) -> bool:
    """ttl_ms: whole number 1 .. 86400000 (bools are not whole numbers here)."""
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and MIN_TTL_MS <= value <= MAX_TTL_MS
    )


def _is_token(value: object) -> bool:
    """token: whole number >= 1."""
    return isinstance(value, int) and not isinstance(value, bool) and value >= 1


class Store:
    """Serialized lease state in one SQLite file.

    A single ``threading.Lock`` serializes every state change, so of any number
    of simultaneous acquires exactly one wins.  Mutations run in one
    ``BEGIN IMMEDIATE`` ... ``COMMIT`` with ``synchronous=FULL``, which fsyncs
    before ``COMMIT`` returns; only then is the 200 sent.
    """

    def __init__(self, data_dir: str) -> None:
        os.makedirs(data_dir, exist_ok=True)
        self._lock: threading.Lock = threading.Lock()
        self._conn: sqlite3.Connection = sqlite3.connect(
            os.path.join(data_dir, "leases.db"),
            isolation_level=None,  # autocommit: we drive transactions by hand
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=FULL")
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS cameras ("
            " camera TEXT PRIMARY KEY,"
            " holder TEXT,"
            " token INTEGER NOT NULL DEFAULT 0,"
            " expires_ns INTEGER NOT NULL DEFAULT 0,"
            " max_token INTEGER NOT NULL DEFAULT 0)"
        )

    def acquire(self, camera: str, holder: str, ttl_ms: int) -> tuple[int, dict[str, Any]]:
        now = time.time_ns()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            row = self._conn.execute(
                "SELECT holder, expires_ns, max_token FROM cameras WHERE camera = ?",
                (camera,),
            ).fetchone()
            if row is not None and row["expires_ns"] > now:
                self._conn.execute("ROLLBACK")
                return 409, {"holder": str(row["holder"])}
            token = int(row["max_token"] if row is not None else 0) + 1
            self._conn.execute(
                "INSERT INTO cameras (camera, holder, token, expires_ns, max_token)"
                " VALUES (?, ?, ?, ?, ?)"
                " ON CONFLICT (camera) DO UPDATE SET"
                "  holder = excluded.holder,"
                "  token = excluded.token,"
                "  expires_ns = excluded.expires_ns,"
                "  max_token = excluded.max_token",
                (camera, holder, token, now + ttl_ms * NS_PER_MS, token),
            )
            self._conn.execute("COMMIT")
            return 200, {"token": token}

    def renew(
        self, camera: str, holder: str, token: int, ttl_ms: int
    ) -> tuple[int, dict[str, Any]]:
        now = time.time_ns()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            row = self._conn.execute(
                "SELECT holder, token, expires_ns FROM cameras WHERE camera = ?",
                (camera,),
            ).fetchone()
            if (
                row is None
                or row["holder"] != holder
                or int(row["token"]) != token
                or int(row["expires_ns"]) <= now
            ):
                self._conn.execute("ROLLBACK")
                return 409, {}
            self._conn.execute(
                "UPDATE cameras SET expires_ns = ? WHERE camera = ?",
                (now + ttl_ms * NS_PER_MS, camera),
            )
            self._conn.execute("COMMIT")
            return 200, {}

    def release(self, camera: str, holder: str, token: int) -> tuple[int, dict[str, Any]]:
        now = time.time_ns()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            row = self._conn.execute(
                "SELECT holder, token, expires_ns FROM cameras WHERE camera = ?",
                (camera,),
            ).fetchone()
            if (
                row is None
                or row["holder"] != holder
                or int(row["token"]) != token
                or int(row["expires_ns"]) <= now
            ):
                self._conn.execute("ROLLBACK")
                return 409, {}
            # Free the camera but keep max_token: tokens only ever rise for the
            # life of the folder, and /write needs the newest token ever issued.
            self._conn.execute(
                "UPDATE cameras SET holder = NULL, token = 0, expires_ns = 0"
                " WHERE camera = ?",
                (camera,),
            )
            self._conn.execute("COMMIT")
            return 200, {}

    def get_lease(self, camera: str) -> tuple[int, dict[str, Any]]:
        now = time.time_ns()
        with self._lock:
            row = self._conn.execute(
                "SELECT holder, token, expires_ns FROM cameras WHERE camera = ?",
                (camera,),
            ).fetchone()
        if row is None or row["holder"] is None or int(row["expires_ns"]) <= now:
            return 404, {}
        return 200, {"holder": str(row["holder"]), "token": int(row["token"])}

    def write_allowed(self, camera: str, token: int) -> tuple[int, dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT max_token FROM cameras WHERE camera = ?",
                (camera,),
            ).fetchone()
        if row is not None and int(row["max_token"]) == token:
            return 200, {}
        return 409, {}


_store: Final[Store] = Store(os.environ.get("DATA_DIR", "."))
app: Final[FastAPI] = FastAPI()


@app.exception_handler(StarletteHTTPException)
async def _http_exception_handler(
    request: Request, exc: StarletteHTTPException
) -> JSONResponse:
    return JSONResponse(status_code=int(exc.status_code), content={})


async def _json_object_body(request: Request) -> dict[str, Any]:
    """Read the body (counting bytes); answer 413 over 64 KiB, 400 on junk."""
    chunks: list[bytes] = []
    total = 0
    try:
        async for chunk in request.stream():
            total += len(chunk)
            if total > MAX_BODY_BYTES:
                raise StarletteHTTPException(status_code=413)
            chunks.append(chunk)
    except StarletteHTTPException:
        raise
    except Exception:  # client disconnect mid-body, bad transfer, ...
        raise StarletteHTTPException(status_code=400)
    try:
        data = json.loads(bytes(chunks))
    except (ValueError, UnicodeDecodeError):
        raise StarletteHTTPException(status_code=400)
    if not isinstance(data, dict):
        raise StarletteHTTPException(status_code=400)
    return data


@app.post("/acquire")
async def acquire(request: Request) -> JSONResponse:
    body = await _json_object_body(request)
    camera, holder, ttl_ms = body.get("camera"), body.get("holder"), body.get("ttl_ms")
    if not (_is_id(camera) and _is_id(holder) and _is_ttl_ms(ttl_ms)):
        raise StarletteHTTPException(status_code=400)
    code, payload = await run_in_threadpool(_store.acquire, camera, holder, ttl_ms)
    return JSONResponse(status_code=code, content=payload)


@app.post("/renew")
async def renew(request: Request) -> JSONResponse:
    body = await _json_object_body(request)
    camera = body.get("camera")
    holder = body.get("holder")
    token = body.get("token")
    ttl_ms = body.get("ttl_ms")
    if not (
        _is_id(camera)
        and _is_id(holder)
        and _is_token(token)
        and _is_ttl_ms(ttl_ms)
    ):
        raise StarletteHTTPException(status_code=400)
    code, payload = await run_in_threadpool(_store.renew, camera, holder, token, ttl_ms)
    return JSONResponse(status_code=code, content=payload)


@app.post("/release")
async def release(request: Request) -> JSONResponse:
    body = await _json_object_body(request)
    camera, holder, token = body.get("camera"), body.get("holder"), body.get("token")
    if not (_is_id(camera) and _is_id(holder) and _is_token(token)):
        raise StarletteHTTPException(status_code=400)
    code, payload = await run_in_threadpool(_store.release, camera, holder, token)
    return JSONResponse(status_code=code, content=payload)


@app.get("/lease")
async def lease(request: Request) -> JSONResponse:
    camera = request.query_params.get("camera")
    if not _is_id(camera):
        raise StarletteHTTPException(status_code=400)
    code, payload = await run_in_threadpool(_store.get_lease, camera)
    return JSONResponse(status_code=code, content=payload)


@app.post("/write")
async def write(request: Request) -> JSONResponse:
    body = await _json_object_body(request)
    camera, token = body.get("camera"), body.get("token")
    if not (_is_id(camera) and _is_token(token)):
        raise StarletteHTTPException(status_code=400)
    code, payload = await run_in_threadpool(_store.write_allowed, camera, token)
    return JSONResponse(status_code=code, content=payload)


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    uvicorn.run(
        app,
        host="127.0.0.1",
        port=port,
        log_level="warning",
        access_log=False,
        timeout_keep_alive=5,
        backlog=2048,
    )


if __name__ == "__main__":
    main()
