"""Lease service: decides which holder owns each camera.

Listens on 127.0.0.1:$PORT, keeps state in $DATA_DIR as an append-only
write-ahead log so that everything acknowledged with 200 survives kill -9.
Python 3.13 standard library only.
"""

from __future__ import annotations

import json
import os
import threading
import time
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

MAX_BODY_BYTES = 64 * 1024  # 64 KiB
MAX_NAME_CHARS = 200
MIN_TTL_MS = 1
MAX_TTL_MS = 86_400_000
MIN_TOKEN = 1
WAL_FILENAME = "wal.log"
IDLE_TIMEOUT_SECONDS = 60

# Known paths and the methods each one allows. Anything else is 404,
# a known path with a method not listed here is 405.
ROUTES: dict[str, tuple[str, ...]] = {
    "/acquire": ("POST",),
    "/renew": ("POST",),
    "/release": ("POST",),
    "/write": ("POST",),
    "/lease": ("GET",),
}


def now_ms() -> int:
    """Current wall-clock time in milliseconds since the epoch."""
    return int(time.time() * 1000.0)


@dataclass
class Lease:
    """The lease on a camera; may be time-expired, callers must check."""

    holder: str
    token: int
    expires_at_ms: int


def _fsync_dir(path: str) -> None:
    """fsync a directory so a newly created file name survives a crash."""
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class Store:
    """Lease state in memory, persisted as an append-only WAL.

    One lock covers every check-and-mutate so concurrent requests
    serialize; exactly one concurrent acquire can win a camera.
    """

    def __init__(self, data_dir: str) -> None:
        self._lock = threading.Lock()
        self._leases: dict[str, Lease] = {}
        self._last_issued: dict[str, int] = {}
        os.makedirs(data_dir, exist_ok=True)
        self._wal_path = os.path.join(data_dir, WAL_FILENAME)
        existed = os.path.exists(self._wal_path)
        self._replay()
        self._wal = open(self._wal_path, "a", encoding="utf-8")
        if not existed:
            _fsync_dir(data_dir)

    # ---- persistence -------------------------------------------------

    def _replay(self) -> None:
        """Rebuild state by applying every committed WAL record in order.

        A torn trailing line (process killed before its fsync, hence never
        acknowledged) fails UTF-8 or JSON decoding and is skipped.
        """
        try:
            handle = open(self._wal_path, "rb")
        except FileNotFoundError:
            return
        with handle:
            for raw_line in handle:
                self._apply_record(raw_line)

    def _apply_record(self, raw_line: bytes) -> None:
        try:
            text = raw_line.decode("utf-8")
        except UnicodeDecodeError:
            return
        stripped = text.strip()
        if not stripped:
            return
        try:
            record: Any = json.loads(stripped)
        except ValueError:
            return
        if not isinstance(record, dict):
            return
        op = record.get("op")
        camera = record.get("camera")
        token = record.get("token")
        if not isinstance(op, str) or not isinstance(camera, str):
            return
        if isinstance(token, bool) or not isinstance(token, int) or token < MIN_TOKEN:
            return
        if op == "acquire":
            holder = record.get("holder")
            expires = record.get("expires_at_ms")
            if (
                isinstance(holder, str)
                and isinstance(expires, int)
                and not isinstance(expires, bool)
            ):
                self._leases[camera] = Lease(holder, token, expires)
        elif op == "renew":
            expires = record.get("expires_at_ms")
            if isinstance(expires, int) and not isinstance(expires, bool):
                current = self._leases.get(camera)
                if current is not None and current.token == token:
                    current.expires_at_ms = expires
        elif op == "release":
            current = self._leases.get(camera)
            if current is not None and current.token == token:
                del self._leases[camera]
        else:
            return
        if token > self._last_issued.get(camera, 0):
            self._last_issued[camera] = token

    def _commit(self, record: dict[str, Any]) -> None:
        """Append one record and force it to disk before the caller replies.

        Raises on any write failure; the caller then must not answer 200.
        """
        line = json.dumps(record, separators=(",", ":")) + "\n"
        self._wal.write(line)
        self._wal.flush()
        os.fsync(self._wal.fileno())

    # ---- operations (return values drive the HTTP replies) -----------

    def acquire(
        self, camera: str, holder: str, ttl_ms: int
    ) -> tuple[int | None, str | None]:
        """Issue a token if the camera is free, else return the holder."""
        with self._lock:
            now = now_ms()
            lease = self._leases.get(camera)
            if lease is not None and lease.expires_at_ms > now:
                return None, lease.holder
            token = self._last_issued.get(camera, 0) + 1
            expires_at = now + ttl_ms
            self._commit(
                {
                    "op": "acquire",
                    "camera": camera,
                    "holder": holder,
                    "token": token,
                    "expires_at_ms": expires_at,
                }
            )
            self._leases[camera] = Lease(holder, token, expires_at)
            self._last_issued[camera] = token
            return token, None

    def renew(self, camera: str, holder: str, token: int, ttl_ms: int) -> bool:
        """Extend the current, unexpired lease if holder and token match."""
        with self._lock:
            now = now_ms()
            lease = self._leases.get(camera)
            if (
                lease is None
                or lease.holder != holder
                or lease.token != token
                or lease.expires_at_ms <= now
            ):
                return False
            expires_at = now + ttl_ms
            self._commit(
                {
                    "op": "renew",
                    "camera": camera,
                    "token": token,
                    "expires_at_ms": expires_at,
                }
            )
            lease.expires_at_ms = expires_at
            return True

    def release(self, camera: str, holder: str, token: int) -> bool:
        """Free the camera if holder and token name the current lease."""
        with self._lock:
            lease = self._leases.get(camera)
            if (
                lease is None
                or lease.holder != holder
                or lease.token != token
                or lease.expires_at_ms <= now_ms()
            ):
                return False
            self._commit({"op": "release", "camera": camera, "token": token})
            del self._leases[camera]
            return True

    def held(self, camera: str) -> tuple[str, int] | None:
        """Holder and token of an unexpired lease, or None."""
        now = now_ms()
        with self._lock:
            lease = self._leases.get(camera)
            if lease is None or lease.expires_at_ms <= now:
                return None
            return lease.holder, lease.token

    def may_write(self, camera: str, token: int) -> bool:
        """True iff token is the newest token ever issued for the camera."""
        with self._lock:
            return self._last_issued.get(camera) == token


def get_str(data: dict[str, Any], key: str) -> str | None:
    """A non-empty string of at most MAX_NAME_CHARS, or None."""
    value = data.get(key)
    if isinstance(value, str) and 1 <= len(value) <= MAX_NAME_CHARS:
        return value
    return None


def get_int(data: dict[str, Any], key: str, lo: int, hi: int | None) -> int | None:
    """An integer in [lo, hi] (hi=None means unbounded), or None.

    Rejects booleans, which are ints in Python but are not whole numbers
    in the sense the API means, and floats such as 5.0.
    """
    value = data.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    if value < lo:
        return None
    if hi is not None and value > hi:
        return None
    return value


class Handler(BaseHTTPRequestHandler):
    """HTTP/1.1 endpoint mapping JSON requests onto Store operations."""

    protocol_version = "HTTP/1.1"
    timeout = IDLE_TIMEOUT_SECONDS
    store: Store

    # ---- entry points -------------------------------------------------

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def do_PUT(self) -> None:
        self._dispatch("PUT")

    def do_DELETE(self) -> None:
        self._dispatch("DELETE")

    def do_PATCH(self) -> None:
        self._dispatch("PATCH")

    def do_HEAD(self) -> None:
        self._dispatch("HEAD")

    def do_OPTIONS(self) -> None:
        self._dispatch("OPTIONS")

    def do_TRACE(self) -> None:
        self._dispatch("TRACE")

    def log_message(self, fmt: str, *args: object) -> None:
        return None

    # ---- routing --------------------------------------------------------

    def _dispatch(self, method: str) -> None:
        try:
            self._handle(method)
        except (ConnectionError, TimeoutError, OSError):
            self.close_connection = True
        except Exception:
            try:
                self._send(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "internal"})
            except Exception:
                pass
            self.close_connection = True

    def _handle(self, method: str) -> None:
        path = urlparse(self.path).path
        allowed = ROUTES.get(path)
        if allowed is None:
            self._send(HTTPStatus.NOT_FOUND, {"error": "not found"})
            self._discard_body()
            return
        if method not in allowed:
            self._send(
                HTTPStatus.METHOD_NOT_ALLOWED,
                {"error": "method not allowed"},
                {"Allow": ", ".join(allowed)},
            )
            self._discard_body()
            return
        if path == "/lease":
            self._lease()
            return
        body = self._json_body()
        if body is None:
            return  # 400/413 already sent, connection may need closing
        if path == "/acquire":
            self._acquire(body)
        elif path == "/renew":
            self._renew(body)
        elif path == "/release":
            self._release(body)
        else:
            self._write(body)

    # ---- request reading --------------------------------------------------

    def _discard_body(self) -> None:
        """The reply was sent without reading the request body.

        Leave no unread bytes on a kept-alive connection: close it instead.
        """
        if self.headers.get("Content-Length") is not None:
            self.close_connection = True

    def _json_body(self) -> dict[str, Any] | None:
        """Parse the JSON object body, or send 400/413 and return None."""
        raw_len = self.headers.get("Content-Length")
        length = 0
        if raw_len is not None:
            try:
                length = int(raw_len.strip())
            except ValueError:
                length = -1
            if length < 0:
                self._send(HTTPStatus.BAD_REQUEST, {"error": "bad Content-Length"})
                self.close_connection = True
                return None
        if length > MAX_BODY_BYTES:
            self._send(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "body too large"})
            self.close_connection = True
            return None
        raw = self.rfile.read(length) if length > 0 else b""
        try:
            data = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            self._send(HTTPStatus.BAD_REQUEST, {"error": "invalid JSON"})
            return None
        if not isinstance(data, dict):
            self._send(HTTPStatus.BAD_REQUEST, {"error": "JSON object required"})
            return None
        return data

    # ---- endpoints ----------------------------------------------------------

    def _acquire(self, body: dict[str, Any]) -> None:
        camera = get_str(body, "camera")
        holder = get_str(body, "holder")
        ttl_ms = get_int(body, "ttl_ms", MIN_TTL_MS, MAX_TTL_MS)
        if camera is None or holder is None or ttl_ms is None:
            self._send(HTTPStatus.BAD_REQUEST, {"error": "invalid request"})
            return
        token, blocked_by = self.store.acquire(camera, holder, ttl_ms)
        if token is not None:
            self._send(HTTPStatus.OK, {"token": token})
        else:
            self._send(HTTPStatus.CONFLICT, {"holder": blocked_by})

    def _renew(self, body: dict[str, Any]) -> None:
        camera = get_str(body, "camera")
        holder = get_str(body, "holder")
        token = get_int(body, "token", MIN_TOKEN, None)
        ttl_ms = get_int(body, "ttl_ms", MIN_TTL_MS, MAX_TTL_MS)
        if camera is None or holder is None or token is None or ttl_ms is None:
            self._send(HTTPStatus.BAD_REQUEST, {"error": "invalid request"})
            return
        if self.store.renew(camera, holder, token, ttl_ms):
            self._send(HTTPStatus.OK, {})
        else:
            self._send(HTTPStatus.CONFLICT, {})

    def _release(self, body: dict[str, Any]) -> None:
        camera = get_str(body, "camera")
        holder = get_str(body, "holder")
        token = get_int(body, "token", MIN_TOKEN, None)
        if camera is None or holder is None or token is None:
            self._send(HTTPStatus.BAD_REQUEST, {"error": "invalid request"})
            return
        if self.store.release(camera, holder, token):
            self._send(HTTPStatus.OK, {})
        else:
            self._send(HTTPStatus.CONFLICT, {})

    def _write(self, body: dict[str, Any]) -> None:
        camera = get_str(body, "camera")
        token = get_int(body, "token", MIN_TOKEN, None)
        if camera is None or token is None:
            self._send(HTTPStatus.BAD_REQUEST, {"error": "invalid request"})
            return
        # seq is accepted but may be ignored: only token novelty matters.
        if self.store.may_write(camera, token):
            self._send(HTTPStatus.OK, {})
        else:
            self._send(HTTPStatus.CONFLICT, {})

    def _lease(self) -> None:
        params = parse_qs(urlparse(self.path).query, keep_blank_values=True)
        values = params.get("camera")
        camera = values[0] if values else None
        if camera is None or not (1 <= len(camera) <= MAX_NAME_CHARS):
            self._send(HTTPStatus.BAD_REQUEST, {"error": "invalid camera"})
            return
        held = self.store.held(camera)
        if held is None:
            self._send(HTTPStatus.NOT_FOUND, {"error": "not held"})
            return
        holder, token = held
        self._send(HTTPStatus.OK, {"holder": holder, "token": token})

    # ---- response writing -----------------------------------------------------

    def _send(
        self,
        status: HTTPStatus,
        payload: dict[str, Any],
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if extra_headers is not None:
            for name, value in extra_headers.items():
                self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)


class Server(ThreadingHTTPServer):
    """Threaded server: slow or silent clients block only their own thread."""

    daemon_threads = True
    request_queue_size = 256


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    data_dir = os.environ.get("DATA_DIR", ".")
    store = Store(data_dir)
    Handler.store = store
    httpd = Server(("127.0.0.1", port), Handler)
    try:
        httpd.serve_forever()
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
