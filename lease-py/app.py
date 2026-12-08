#!/usr/bin/env python3
"""Lease service: decides who holds each camera.

Listens on 127.0.0.1:$PORT and keeps every bit of state in $DATA_DIR as an
append-only write-ahead log, so that nothing the service has answered ``200``
to can be lost across an ungraceful ``kill -9`` and restart on the same folder.
"""
from __future__ import annotations

import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Optional

# --- configuration / constants -------------------------------------------------
HOST: str = "127.0.0.1"
PORT: int = int(os.environ.get("PORT", "8000"))
DATA_DIR: str = os.environ.get("DATA_DIR", "/tmp/lease-data")

MAX_FIELD: int = 200           # camera / holder: non-empty, at most this long
TTL_MIN: int = 1
TTL_MAX: int = 86_400_000      # 86400000
MAX_BODY: int = 64 * 1024      # 65536, 64 KiB

LOG_PATH: str = os.path.join(DATA_DIR, "lease.log")

# --- in-memory state -----------------------------------------------------------
# A single re-entrant lock guards every mutation. It makes the check-and-set of
# an acquire atomic, so among any number of simultaneous requests exactly one
# wins, and it keeps persisted log records in the same order as the state they
# describe.
_lock = threading.RLock()
_state: dict[str, "Lease"] = {}
_log_fd: int = 0


class Lease:
    """A single camera's current lease plus its high-water token mark.

    ``max_token`` is the highest token ever issued for the camera; it only ever
    rises for the life of the folder and is what ``/write`` is compared against.
    A released camera keeps its entry with ``holder``/``token``/``expires_at``
    cleared but ``max_token`` retained.
    """

    __slots__ = ("holder", "token", "expires_at", "max_token")

    def __init__(self, holder: Optional[str], token: int,
                 expires_at: Optional[int], max_token: int) -> None:
        self.holder = holder
        self.token = token
        self.expires_at = expires_at
        self.max_token = max_token

    def to_record(self) -> dict[str, Any]:
        return {
            "holder": self.holder,
            "token": self.token,
            "expires_at": self.expires_at,
            "max_token": self.max_token,
        }

    @classmethod
    def from_record(cls, rec: dict[str, Any]) -> "Lease":
        return cls(
            rec.get("holder"),
            int(rec["token"]),
            rec.get("expires_at"),
            int(rec["max_token"]),
        )


# --- persistence ---------------------------------------------------------------
def _append(camera: str, lease: Lease) -> None:
    """Durably record the new state of ``camera`` before it is acknowledged."""
    rec = {"camera": camera, **lease.to_record()}
    line = (json.dumps(rec, separators=(",", ":")) + "\n").encode("utf-8")
    view = memoryview(line)
    while view:
        written = os.write(_log_fd, view)
        view = view[written:]
    os.fsync(_log_fd)


def _replay() -> dict[str, Lease]:
    """Rebuild in-memory state by applying the write-ahead log in order."""
    result: dict[str, Lease] = {}
    if not os.path.exists(LOG_PATH):
        return result
    with open(LOG_PATH, "rb") as handle:
        for raw in handle:
            raw = raw.strip()
            if not raw:
                continue
            rec = json.loads(raw)
            result[rec["camera"]] = Lease.from_record(rec)
    return result


# --- validation helpers --------------------------------------------------------
_INVALID: Any = object()


def _now_ms() -> int:
    return int(time.time() * 1000)


def _is_name(value: Any) -> bool:
    return isinstance(value, str) and 1 <= len(value) <= MAX_FIELD


def _is_ttl(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and TTL_MIN <= value <= TTL_MAX


def _is_token(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 1


def _is_live(lease: Optional[Lease], now: int) -> bool:
    return lease is not None and lease.expires_at is not None and lease.expires_at > now


# --- HTTP handler --------------------------------------------------------------
_ALLOWED_METHODS = {
    "/acquire": {"POST"},
    "/renew": {"POST"},
    "/release": {"POST"},
    "/lease": {"GET"},
    "/write": {"POST"},
}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "LeaseService/1.0"

    def log_message(self, *args: Any) -> None:  # silence default logging
        return

    # Route every method through one dispatcher so unknown methods on a known
    # path yield 405 and any unknown path yields 404.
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

    def do_OPTIONS(self) -> None:
        self._dispatch("OPTIONS")

    def do_HEAD(self) -> None:
        self._dispatch("HEAD")

    def _dispatch(self, method: str) -> None:
        try:
            self._handle(method)
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        except Exception:  # never let one request kill the worker thread
            try:
                self._send(500, {"error": "internal"})
            except Exception:
                self.close_connection = True

    def _handle(self, method: str) -> None:
        path = self.path.split("?", 1)[0]
        length = self._content_length()
        if length == -1:
            self.close_connection = True
            self._send(400, {"error": "bad content-length"})
            return
        if length > MAX_BODY:
            self.close_connection = True
            self._send(413, {"error": "body too large"})
            return
        body = self.rfile.read(length) if length else b""

        if path not in _ALLOWED_METHODS:
            self._send(404, {"error": "not found"})
            return
        if method not in _ALLOWED_METHODS[path]:
            self._send(405, {"error": "method not allowed"})
            return

        if path == "/acquire":
            self._acquire(body)
        elif path == "/renew":
            self._renew(body)
        elif path == "/release":
            self._release(body)
        elif path == "/lease":
            self._lease_get()
        elif path == "/write":
            self._write(body)

    def _content_length(self) -> int:
        raw = self.headers.get("Content-Length")
        if raw is None:
            return 0
        try:
            n = int(raw)
        except ValueError:
            return -1
        return n if n >= 0 else -1

    def _send(self, status: int, payload: Any) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    @staticmethod
    def _parse(body: bytes) -> Any:
        try:
            return json.loads(body)
        except (ValueError, TypeError):
            return _INVALID

    # --- routes --------------------------------------------------------------
    def _acquire(self, body: bytes) -> None:
        data = self._parse(body)
        if data is _INVALID:
            self._send(400, {"error": "invalid json"})
            return
        if not isinstance(data, dict):
            self._send(400, {"error": "invalid body"})
            return
        camera = data.get("camera")
        holder = data.get("holder")
        ttl = data.get("ttl_ms")
        if not _is_name(camera) or not _is_name(holder):
            self._send(400, {"error": "invalid field"})
            return
        if not _is_ttl(ttl):
            self._send(400, {"error": "invalid ttl_ms"})
            return
        now = _now_ms()
        with _lock:
            lease = _state.get(camera)
            if _is_live(lease, now):
                self._send(409, {"holder": lease.holder})
                return
            token = (lease.max_token if lease else 0) + 1
            _state[camera] = Lease(holder, token, now + ttl, token)
            _append(camera, _state[camera])
        self._send(200, {"token": token})

    def _renew(self, body: bytes) -> None:
        data = self._parse(body)
        if data is _INVALID:
            self._send(400, {"error": "invalid json"})
            return
        if not isinstance(data, dict):
            self._send(400, {"error": "invalid body"})
            return
        camera = data.get("camera")
        holder = data.get("holder")
        token = data.get("token")
        ttl = data.get("ttl_ms")
        if not _is_name(camera) or not _is_name(holder):
            self._send(400, {"error": "invalid field"})
            return
        if not _is_token(token) or not _is_ttl(ttl):
            self._send(400, {"error": "invalid field"})
            return
        now = _now_ms()
        with _lock:
            lease = _state.get(camera)
            if _is_live(lease, now) and lease.holder == holder and lease.token == token:
                lease.expires_at = now + ttl
                _append(camera, lease)
                self._send(200, {"token": lease.token, "holder": lease.holder})
            else:
                self._send(409, {"error": "no such lease"})

    def _release(self, body: bytes) -> None:
        data = self._parse(body)
        if data is _INVALID:
            self._send(400, {"error": "invalid json"})
            return
        if not isinstance(data, dict):
            self._send(400, {"error": "invalid body"})
            return
        camera = data.get("camera")
        holder = data.get("holder")
        token = data.get("token")
        if not _is_name(camera) or not _is_name(holder):
            self._send(400, {"error": "invalid field"})
            return
        if not _is_token(token):
            self._send(400, {"error": "invalid field"})
            return
        now = _now_ms()
        with _lock:
            lease = _state.get(camera)
            if _is_live(lease, now) and lease.holder == holder and lease.token == token:
                _state[camera] = Lease(None, 0, None, lease.max_token)
                _append(camera, _state[camera])
                self._send(200, {})
            else:
                self._send(409, {"error": "no such lease"})

    def _lease_get(self) -> None:
        camera = self._query_camera()
        if not _is_name(camera):
            self._send(404, {})
            return
        now = _now_ms()
        with _lock:
            lease = _state.get(camera)
            if _is_live(lease, now):
                self._send(200, {"holder": lease.holder, "token": lease.token})
            else:
                self._send(404, {})

    def _write(self, body: bytes) -> None:
        data = self._parse(body)
        if data is _INVALID:
            self._send(400, {"error": "invalid json"})
            return
        if not isinstance(data, dict):
            self._send(400, {"error": "invalid body"})
            return
        camera = data.get("camera")
        token = data.get("token")
        if not _is_name(camera):
            self._send(400, {"error": "invalid camera"})
            return
        if not _is_token(token):
            self._send(400, {"error": "invalid token"})
            return
        with _lock:
            lease = _state.get(camera)
            max_token = lease.max_token if lease else 0
            if max_token >= 1 and token == max_token:
                self._send(200, {})
            else:
                self._send(409, {})

    def _query_camera(self) -> Optional[str]:
        from urllib.parse import parse_qs, urlparse
        values = parse_qs(urlparse(self.path).query).get("camera", [])
        return values[0] if values else None


# --- server bootstrap ----------------------------------------------------------
class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128


def main() -> None:
    global _state, _log_fd
    os.makedirs(DATA_DIR, exist_ok=True)
    _state = _replay()
    _log_fd = os.open(LOG_PATH, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
    httpd = Server((HOST, PORT), Handler)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
