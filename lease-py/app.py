"""Durable camera-lease service.

Run with ``PORT`` and ``DATA_DIR`` set::

    python app.py

All state lives in ``$DATA_DIR/lease.db`` (SQLite, WAL mode).  Every
state-changing request is committed and fsynced before its response is
written, so a ``kill -9`` cannot lose anything answered with ``200``.
"""

from __future__ import annotations

import json
import os
import queue
import re
import sqlite3
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from socketserver import BaseServer, TCPServer
from typing import Any, Final, TypeGuard, cast
from urllib.parse import parse_qs, urlsplit

# Bodies are capped at 64 KiB; lifting Python's integer digit limit keeps the
# parser from rejecting an otherwise valid (but large) JSON integer token.
if hasattr(sys, "set_int_max_str_digits"):
    sys.set_int_max_str_digits(0)

MAX_BODY_BYTES: Final[int] = 64 * 1024
MAX_NAME_CHARS: Final[int] = 200
MAX_TTL_MS: Final[int] = 86_400_000

_CONTENT_LENGTH_RE: Final[re.Pattern[str]] = re.compile(r"[0-9]+")

_POST_PATHS: Final[frozenset[str]] = frozenset(
    {"/acquire", "/renew", "/release", "/write"}
)
_GET_PATHS: Final[frozenset[str]] = frozenset({"/lease"})
_KNOWN_PATHS: Final[frozenset[str]] = _POST_PATHS | _GET_PATHS


def _now_ms() -> int:
    return time.time_ns() // 1_000_000


def _valid_name(value: object) -> TypeGuard[str]:
    if not isinstance(value, str):
        return False
    if not 1 <= len(value) <= MAX_NAME_CHARS:
        return False
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        # Lone surrogates cannot be stored as SQLite TEXT.
        return False
    return True


def _valid_ttl(value: object) -> TypeGuard[int]:
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and 1 <= value <= MAX_TTL_MS
    )


def _valid_token(value: object) -> TypeGuard[int]:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 1


@dataclass(frozen=True)
class Reply:
    status: int
    body: dict[str, Any]


@dataclass
class _Job:
    run: Callable[[int], Reply]
    done: threading.Event = field(default_factory=threading.Event)
    reply: Reply | None = None


class Store:
    """Serialises every state decision and persists it before replying."""

    def __init__(self, data_dir: str) -> None:
        os.makedirs(data_dir, exist_ok=True)
        db_path = os.path.join(data_dir, "lease.db")
        self._db: sqlite3.Connection = sqlite3.connect(
            db_path, check_same_thread=False, isolation_level=None
        )
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=FULL")
        self._db.execute("PRAGMA busy_timeout=10000")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS cameras ("
            "camera TEXT PRIMARY KEY,"
            "max_token INTEGER NOT NULL,"
            "holder TEXT,"
            "end_ms INTEGER"
            ")"
        )
        self._jobs: queue.Queue[_Job] = queue.Queue()
        worker = threading.Thread(target=self._work, name="lease-writer", daemon=True)
        worker.start()

    # -- public API -------------------------------------------------

    def acquire(self, camera: str, holder: str, ttl_ms: int) -> Reply:
        return self._submit(lambda now: self._acquire(camera, holder, ttl_ms, now))

    def renew(self, camera: str, holder: str, token: int, ttl_ms: int) -> Reply:
        return self._submit(lambda now: self._renew(camera, holder, token, ttl_ms, now))

    def release(self, camera: str, holder: str, token: int) -> Reply:
        return self._submit(lambda now: self._release(camera, holder, token, now))

    def lease(self, camera: str) -> Reply:
        return self._submit(lambda now: self._lease(camera, now))

    def write(self, camera: str, token: int) -> Reply:
        return self._submit(lambda now: self._write(camera, token))

    # -- batching writer --------------------------------------------

    def _submit(self, run: Callable[[int], Reply]) -> Reply:
        job = _Job(run=run)
        self._jobs.put(job)
        job.done.wait()
        if job.reply is None:
            return Reply(500, {"error": "internal error"})
        return job.reply

    def _work(self) -> None:
        while True:
            batch = [self._jobs.get()]
            # Give requests that are already in flight a moment to join this
            # commit, so concurrent operations share one fsync.
            time.sleep(0.001)
            while True:
                try:
                    batch.append(self._jobs.get_nowait())
                except queue.Empty:
                    break

            now = _now_ms()
            replies: list[Reply] = []
            committed = False
            try:
                self._db.execute("BEGIN IMMEDIATE")
                for job in batch:
                    replies.append(job.run(now))
                self._db.execute("COMMIT")
                committed = True
            except Exception:
                try:
                    self._db.execute("ROLLBACK")
                except Exception:
                    pass

            for index, job in enumerate(batch):
                job.reply = (
                    replies[index]
                    if committed
                    else Reply(500, {"error": "internal error"})
                )
                job.done.set()

    # -- state transitions (writer thread only) ---------------------

    def _row(self, camera: str) -> tuple[int, str | None, int | None] | None:
        row = self._db.execute(
            "SELECT max_token, holder, end_ms FROM cameras WHERE camera = ?",
            (camera,),
        ).fetchone()
        if row is None:
            return None
        holder = row[1]
        end_ms = row[2]
        return (
            int(row[0]),
            None if holder is None else str(holder),
            None if end_ms is None else int(end_ms),
        )

    def _acquire(self, camera: str, holder: str, ttl_ms: int, now: int) -> Reply:
        row = self._row(camera)
        if row is not None:
            max_token, current_holder, end_ms = row
            if current_holder is not None and end_ms is not None and end_ms > now:
                return Reply(409, {"holder": current_holder})
            token = max_token + 1
            self._db.execute(
                "UPDATE cameras SET max_token = ?, holder = ?, end_ms = ? "
                "WHERE camera = ?",
                (token, holder, now + ttl_ms, camera),
            )
            return Reply(200, {"token": token})

        token = 1
        self._db.execute(
            "INSERT INTO cameras (camera, max_token, holder, end_ms) "
            "VALUES (?, ?, ?, ?)",
            (camera, token, holder, now + ttl_ms),
        )
        return Reply(200, {"token": token})

    def _renew(
        self, camera: str, holder: str, token: int, ttl_ms: int, now: int
    ) -> Reply:
        row = self._row(camera)
        if row is None:
            return Reply(409, {})
        max_token, current_holder, end_ms = row
        if (
            current_holder != holder
            or max_token != token
            or end_ms is None
            or end_ms <= now
        ):
            return Reply(409, {})
        self._db.execute(
            "UPDATE cameras SET end_ms = ? WHERE camera = ?",
            (now + ttl_ms, camera),
        )
        return Reply(200, {})

    def _release(self, camera: str, holder: str, token: int, now: int) -> Reply:
        row = self._row(camera)
        if row is None:
            return Reply(409, {})
        max_token, current_holder, end_ms = row
        if (
            current_holder != holder
            or max_token != token
            or end_ms is None
            or end_ms <= now
        ):
            return Reply(409, {})
        self._db.execute(
            "UPDATE cameras SET holder = NULL, end_ms = NULL WHERE camera = ?",
            (camera,),
        )
        return Reply(200, {})

    def _lease(self, camera: str, now: int) -> Reply:
        row = self._row(camera)
        if row is None:
            return Reply(404, {})
        max_token, holder, end_ms = row
        if holder is None or end_ms is None or end_ms <= now:
            return Reply(404, {})
        return Reply(200, {"holder": holder, "token": max_token})

    def _write(self, camera: str, token: int) -> Reply:
        row = self._row(camera)
        if row is None:
            return Reply(409, {})
        if row[0] != token:
            return Reply(409, {})
        return Reply(200, {})


class _BadBody(Exception):
    """Malformed or unsupported request body."""


class _BodyTooLarge(Exception):
    """Declared body exceeds the 64 KiB limit."""


class _LeaseHandler(BaseHTTPRequestHandler):
    protocol_version: str = "HTTP/1.1"
    server_version: str = "LeaseService/1.0"
    sys_version: str = ""
    timeout: float = 30.0

    def log_message(self, format: str, *args: Any) -> None:
        return

    def send_error(
        self, code: int, message: str | None = None, explain: str | None = None
    ) -> None:
        # http.server emits 501 when no do_<METHOD> exists; the API wants 405.
        if code == 501:
            self._reply(405, {"error": "method not allowed"}, close=True)
            return
        super().send_error(code, message, explain)

    def do_GET(self) -> None:
        self._handle("GET")

    def do_POST(self) -> None:
        self._handle("POST")

    def do_PUT(self) -> None:
        self._handle("PUT")

    def do_DELETE(self) -> None:
        self._handle("DELETE")

    def do_PATCH(self) -> None:
        self._handle("PATCH")

    def do_HEAD(self) -> None:
        self._handle("HEAD")

    def do_OPTIONS(self) -> None:
        self._handle("OPTIONS")

    def do_TRACE(self) -> None:
        self._handle("TRACE")

    def do_CONNECT(self) -> None:
        self._handle("CONNECT")

    # -- request routing --------------------------------------------

    def _handle(self, method: str) -> None:
        try:
            body = self._read_body()
        except _BodyTooLarge:
            self._reply(413, {"error": "body too large"}, close=True)
            return
        except _BadBody:
            self._reply(400, {"error": "bad request"}, close=True)
            return
        except OSError:
            self.close_connection = True
            return

        try:
            target = urlsplit(self.path)
        except ValueError:
            self._reply(400, {"error": "bad request"})
            return

        path = target.path
        if path not in _KNOWN_PATHS:
            self._reply(404, {"error": "not found"})
            return

        if path in _POST_PATHS:
            if method != "POST":
                self._reply(405, {"error": "method not allowed"})
                return
            self._handle_post(path, body)
            return

        if method != "GET":
            self._reply(405, {"error": "method not allowed"})
            return
        self._handle_get(target.query)

    def _handle_get(self, query: str) -> None:
        params = parse_qs(query, keep_blank_values=True)
        cameras = params.get("camera")
        if cameras is None or len(cameras) != 1 or not _valid_name(cameras[0]):
            self._reply(400, {"error": "invalid camera"})
            return
        reply = _get_store(self.server).lease(cameras[0])
        self._reply(reply.status, reply.body)

    def _handle_post(self, path: str, raw: bytes) -> None:
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (ValueError, RecursionError):
            self._reply(400, {"error": "invalid json"})
            return
        if not isinstance(payload, dict):
            self._reply(400, {"error": "invalid json"})
            return

        camera = payload.get("camera")
        if not _valid_name(camera):
            self._reply(400, {"error": "invalid camera"})
            return

        store = _get_store(self.server)
        if path == "/acquire":
            holder = payload.get("holder")
            ttl_ms = payload.get("ttl_ms")
            if not _valid_name(holder) or not _valid_ttl(ttl_ms):
                self._reply(400, {"error": "invalid request"})
                return
            reply = store.acquire(camera, holder, ttl_ms)
        elif path == "/renew":
            holder = payload.get("holder")
            token = payload.get("token")
            ttl_ms = payload.get("ttl_ms")
            if (
                not _valid_name(holder)
                or not _valid_token(token)
                or not _valid_ttl(ttl_ms)
            ):
                self._reply(400, {"error": "invalid request"})
                return
            reply = store.renew(camera, holder, token, ttl_ms)
        elif path == "/release":
            holder = payload.get("holder")
            token = payload.get("token")
            if not _valid_name(holder) or not _valid_token(token):
                self._reply(400, {"error": "invalid request"})
                return
            reply = store.release(camera, holder, token)
        else:  # /write; seq is deliberately ignored
            token = payload.get("token")
            if not _valid_token(token):
                self._reply(400, {"error": "invalid request"})
                return
            reply = store.write(camera, token)
        self._reply(reply.status, reply.body)

    # -- body and response helpers ----------------------------------

    def _read_body(self) -> bytes:
        transfer = self.headers.get("Transfer-Encoding")
        lengths = self.headers.get_all("Content-Length")
        if transfer is not None:
            # Chunked is the only supported coding; Content-Length together
            # with Transfer-Encoding is a request-smuggling hazard.
            if lengths is not None or transfer.strip().lower() != "chunked":
                raise _BadBody()
            return self._read_chunked()
        if lengths is None:
            return b""
        if len(lengths) != 1:
            raise _BadBody()
        value = lengths[0].strip()
        if _CONTENT_LENGTH_RE.fullmatch(value) is None:
            raise _BadBody()
        digits = value.lstrip("0") or "0"
        if len(digits) > 5:
            raise _BodyTooLarge()
        length = int(digits)
        if length > MAX_BODY_BYTES:
            raise _BodyTooLarge()
        if length == 0:
            return b""
        data = self.rfile.read(length)
        if len(data) != length:
            raise _BadBody()
        return data

    def _read_chunked(self) -> bytes:
        body = bytearray()
        while True:
            line = self.rfile.readline(65537)
            if not line or len(line) > 65536 or not line.endswith(b"\n"):
                raise _BadBody()
            size_text = line.split(b";", 1)[0].strip()
            try:
                size = int(size_text, 16)
            except ValueError:
                raise _BadBody() from None
            if size < 0:
                raise _BadBody()
            if size == 0:
                trailer_bytes = 0
                while True:
                    trailer = self.rfile.readline(65537)
                    if not trailer or not trailer.endswith(b"\n"):
                        raise _BadBody()
                    trailer_bytes += len(trailer)
                    if trailer_bytes > MAX_BODY_BYTES:
                        raise _BodyTooLarge()
                    if trailer in (b"\r\n", b"\n"):
                        return bytes(body)
            if len(body) + size > MAX_BODY_BYTES:
                raise _BodyTooLarge()
            chunk = self.rfile.read(size)
            if len(chunk) != size:
                raise _BadBody()
            body.extend(chunk)
            if self.rfile.read(2) != b"\r\n":
                raise _BadBody()

    def _reply(self, status: int, body: dict[str, Any], close: bool = False) -> None:
        data = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode(
            "utf-8"
        )
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            if close:
                self.close_connection = True
                self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)
                self.wfile.flush()
        except OSError:
            self.close_connection = True


def _get_store(server: BaseServer) -> Store:
    return cast(_LeaseServer, server).store


class _LeaseServer(ThreadingHTTPServer):
    daemon_threads: bool = True
    allow_reuse_address: bool = True
    request_queue_size: int = 128

    store: Store

    def __init__(
        self,
        server_address: tuple[str, int],
        handler: type[BaseHTTPRequestHandler],
        store: Store,
    ) -> None:
        super().__init__(server_address, handler)
        self.store = store

    def server_bind(self) -> None:
        # HTTPServer.server_bind() calls socket.getfqdn(), which can block on
        # reverse DNS.  Nothing here needs the FQDN, and startup must be fast.
        TCPServer.server_bind(self)
        address = self.server_address
        self.server_name = str(address[0])
        self.server_port = int(address[1])


def main() -> None:
    port_text = os.environ.get("PORT")
    data_dir = os.environ.get("DATA_DIR")
    if port_text is None or data_dir is None:
        print("PORT and DATA_DIR must be set", file=sys.stderr)
        raise SystemExit(2)
    try:
        port = int(port_text)
    except ValueError:
        print("PORT must be an integer", file=sys.stderr)
        raise SystemExit(2)
    if not 0 <= port <= 65535:
        print("PORT is out of range", file=sys.stderr)
        raise SystemExit(2)

    store = Store(data_dir)
    server = _LeaseServer(("127.0.0.1", port), _LeaseHandler, store)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
