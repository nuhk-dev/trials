#!/usr/bin/env python3
"""Durable camera lease service.

Standard library only.  Every acknowledged mutation is appended to a JSON-lines
log and fsynced before the response is written, so a kill -9 can only discard
requests that were never answered with 200.
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Final, TypeGuard, cast
from urllib.parse import parse_qs, urlsplit

MAX_BODY_BYTES: Final[int] = 64 * 1024
MAX_STRING_CHARS: Final[int] = 200
MAX_TTL_MS: Final[int] = 86_400_000
LOG_FILENAME: Final[str] = "lease.log"

_ROUTES: Final[dict[str, str]] = {
    "/acquire": "POST",
    "/renew": "POST",
    "/release": "POST",
    "/lease": "GET",
    "/write": "POST",
}


def now_ms() -> int:
    """Wall-clock milliseconds since the Unix epoch (survives restarts)."""
    return time.time_ns() // 1_000_000


def is_int(value: Any) -> TypeGuard[int]:
    """True for a JSON integer, but not for booleans (bool is an int in Python)."""
    return isinstance(value, int) and not isinstance(value, bool)


def is_string(value: Any) -> TypeGuard[str]:
    return isinstance(value, str) and 0 < len(value) <= MAX_STRING_CHARS


def is_ttl(value: Any) -> TypeGuard[int]:
    return is_int(value) and 1 <= value <= MAX_TTL_MS


def is_token(value: Any) -> TypeGuard[int]:
    return is_int(value) and value >= 1


@dataclass(frozen=True, slots=True)
class Lease:
    holder: str
    token: int
    expires_at_ms: int


class Store:
    """In-memory state backed by an append-only, fsynced log."""

    def __init__(self, data_dir: str) -> None:
        self._lock: threading.Lock = threading.Lock()
        self._leases: dict[str, Lease] = {}
        self._last_token: dict[str, int] = {}
        self._failed: bool = False
        os.makedirs(data_dir, exist_ok=True)
        self._path: str = os.path.join(data_dir, LOG_FILENAME)
        self._load()
        self._fd: int = os.open(
            self._path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644
        )
        self._sync_dir(data_dir)

    @staticmethod
    def _sync_dir(data_dir: str) -> None:
        try:
            fd = os.open(data_dir, os.O_RDONLY)
        except OSError:
            return
        try:
            os.fsync(fd)
        except OSError:
            pass
        finally:
            os.close(fd)

    def _load(self) -> None:
        """Replay complete records; drop a torn or corrupt tail."""
        try:
            with open(self._path, "rb") as handle:
                data = handle.read()
        except FileNotFoundError:
            return

        good_end = 0
        pos = 0
        while True:
            newline = data.find(b"\n", pos)
            if newline < 0:
                break
            line = data[pos:newline]
            try:
                record = json.loads(line)
                if not isinstance(record, dict):
                    raise ValueError("record is not an object")
                self._apply_record(record)
            except (ValueError, TypeError, KeyError, RecursionError):
                # A torn write is never acknowledged, so nothing before it is
                # lost by truncating here.
                break
            pos = newline + 1
            good_end = pos

        if good_end != len(data):
            with open(self._path, "r+b") as handle:
                handle.truncate(good_end)
                handle.flush()
                os.fsync(handle.fileno())

    def _apply_record(self, record: dict[str, Any]) -> None:
        op = record.get("op")
        camera = record.get("camera")
        holder = record.get("holder")
        token = record.get("token")
        if (
            not is_string(camera)
            or not is_string(holder)
            or not is_int(token)
            or token < 1
        ):
            raise ValueError("invalid record")

        if op == "acquire":
            expires = record.get("expires_at_ms")
            if not is_int(expires):
                raise ValueError("invalid record")
            previous = self._last_token.get(camera, 0)
            if token <= previous:
                raise ValueError("token did not increase")
            self._last_token[camera] = token
            self._leases[camera] = Lease(
                holder=holder, token=token, expires_at_ms=expires
            )
        elif op == "renew":
            expires = record.get("expires_at_ms")
            if not is_int(expires):
                raise ValueError("invalid record")
            current = self._leases.get(camera)
            if (
                current is not None
                and current.token == token
                and current.holder == holder
            ):
                self._leases[camera] = Lease(
                    holder=holder, token=token, expires_at_ms=expires
                )
        elif op == "release":
            current = self._leases.get(camera)
            if (
                current is not None
                and current.token == token
                and current.holder == holder
            ):
                del self._leases[camera]
        else:
            raise ValueError("unknown record")

    def _append_record(self, record: dict[str, Any]) -> None:
        """Append one record and make it durable.  Caller holds the lock."""
        if self._failed:
            raise OSError("log is in an inconsistent state")
        payload = (
            json.dumps(record, ensure_ascii=True, separators=(",", ":")) + "\n"
        ).encode("ascii")
        start = os.lseek(self._fd, 0, os.SEEK_END)
        try:
            view = memoryview(payload)
            while view:
                written = os.write(self._fd, view)
                if written <= 0:
                    raise OSError("short write")
                view = view[written:]
            os.fsync(self._fd)
        except BaseException:
            # Best effort: remove a possibly torn record so later appends are
            # not stranded behind unparsable bytes.
            try:
                os.ftruncate(self._fd, start)
                os.fsync(self._fd)
            except OSError:
                # A torn record may now be stranded before future appends.
                # Refuse further mutations until a restart replays/truncates.
                self._failed = True
            raise

    def acquire(self, camera: str, holder: str, ttl_ms: int) -> int | str:
        """Return the new token, or the current holder on conflict."""
        with self._lock:
            now = now_ms()
            current = self._leases.get(camera)
            if current is not None and now < current.expires_at_ms:
                return current.holder
            token = self._last_token.get(camera, 0) + 1
            expires = now + ttl_ms
            lease = Lease(holder=holder, token=token, expires_at_ms=expires)
            # Advance the counter before the append: once a token may be in
            # the log it must never be handed out again, even if a later
            # in-memory update fails.
            self._last_token[camera] = token
            self._append_record(
                {
                    "op": "acquire",
                    "camera": camera,
                    "holder": holder,
                    "token": token,
                    "expires_at_ms": expires,
                }
            )
            self._leases[camera] = lease
            return token

    def renew(self, camera: str, holder: str, token: int, ttl_ms: int) -> bool:
        with self._lock:
            now = now_ms()
            current = self._leases.get(camera)
            if (
                current is None
                or current.holder != holder
                or current.token != token
                or now >= current.expires_at_ms
            ):
                return False
            expires = now + ttl_ms
            lease = Lease(holder=holder, token=token, expires_at_ms=expires)
            self._append_record(
                {
                    "op": "renew",
                    "camera": camera,
                    "holder": holder,
                    "token": token,
                    "expires_at_ms": expires,
                }
            )
            self._leases[camera] = lease
            return True

    def release(self, camera: str, holder: str, token: int) -> bool:
        with self._lock:
            now = now_ms()
            current = self._leases.get(camera)
            if (
                current is None
                or current.holder != holder
                or current.token != token
                or now >= current.expires_at_ms
            ):
                return False
            self._append_record(
                {
                    "op": "release",
                    "camera": camera,
                    "holder": holder,
                    "token": token,
                }
            )
            del self._leases[camera]
            return True

    def get(self, camera: str) -> tuple[str, int] | None:
        # Deliberately lock-free: Lease objects are immutable and the dict
        # entry is replaced atomically, and mutations publish state only after
        # their fsync.  A reader therefore sees either the old or the new
        # committed lease, never an uncommitted one.
        current = self._leases.get(camera)
        if current is not None and now_ms() < current.expires_at_ms:
            return (current.holder, current.token)
        return None

    def may_write(self, camera: str, token: int) -> bool:
        return self._last_token.get(camera) == token


class _BadRequest(Exception):
    """The request body could not be read as framed."""


class _BodyTooLarge(Exception):
    """The request body exceeds the 64 KiB limit."""


def _parse_object(body: bytes) -> dict[str, Any] | None:
    if not body:
        return None
    try:
        value = json.loads(body)
    except (ValueError, UnicodeDecodeError, RecursionError):
        return None
    if not isinstance(value, dict):
        return None
    return value


class Handler(BaseHTTPRequestHandler):
    protocol_version: str = "HTTP/1.1"
    server_version: str = "LeaseService/1.0"
    sys_version: str = ""
    timeout: int | None = 30
    disable_nagle_algorithm: bool = True

    @property
    def _store(self) -> Store:
        return cast(LeaseServer, self.server).store

    def log_message(self, format: str, *args: Any) -> None:
        return

    def __getattr__(self, name: str) -> Any:
        # Unknown HTTP methods have no do_* attribute; route them through the
        # normal dispatcher so a known path answers 405 instead of 501.
        if name.startswith("do_"):
            return self._handle
        raise AttributeError(name)

    def parse_request(self) -> bool:
        parsed = super().parse_request()
        # A one-word request line parses "successfully" with no command, which
        # would make the stock dispatcher raise; treat it as malformed.
        if parsed and self.command is None:
            self.send_error(400, "Bad request")
            return False
        return parsed

    # Every method funnels into _handle so a wrong method on a known path can
    # be answered with 405 rather than the default 501.
    def do_GET(self) -> None:
        self._handle()

    def do_POST(self) -> None:
        self._handle()

    def do_PUT(self) -> None:
        self._handle()

    def do_DELETE(self) -> None:
        self._handle()

    def do_PATCH(self) -> None:
        self._handle()

    def do_HEAD(self) -> None:
        self._handle()

    def do_OPTIONS(self) -> None:
        self._handle()

    def do_TRACE(self) -> None:
        self._handle()

    def do_CONNECT(self) -> None:
        self._handle()

    def _handle(self) -> None:
        try:
            self._dispatch()
        except TimeoutError:
            self.close_connection = True
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        except _BodyTooLarge:
            self._safe_respond(413, {"error": "body too large"})
        except _BadRequest:
            self._safe_respond(400, {"error": "bad request"})
        except Exception:
            self._safe_respond(500, {"error": "internal error"})

    def _safe_respond(self, status: int, payload: dict[str, Any]) -> None:
        try:
            self._respond(status, payload, close=True)
        except OSError:
            self.close_connection = True

    def _dispatch(self) -> None:
        body = self._read_body()
        try:
            parsed = urlsplit(self.path)
        except ValueError:
            self._respond(400, {"error": "bad request"})
            return
        path = parsed.path
        method = self.command

        allowed = _ROUTES.get(path)
        if allowed is None:
            self._respond(404, {"error": "not found"})
            return
        if method != allowed:
            self._respond(405, {"error": "method not allowed"})
            return

        if path == "/lease":
            self._handle_lease(parsed.query)
            return

        obj = _parse_object(body)
        if obj is None:
            self._respond(400, {"error": "invalid json"})
            return

        if path == "/acquire":
            self._handle_acquire(obj)
        elif path == "/renew":
            self._handle_renew(obj)
        elif path == "/release":
            self._handle_release(obj)
        elif path == "/write":
            self._handle_write(obj)

    def _handle_acquire(self, obj: dict[str, Any]) -> None:
        camera = obj.get("camera")
        holder = obj.get("holder")
        ttl_ms = obj.get("ttl_ms")
        if not is_string(camera) or not is_string(holder) or not is_ttl(ttl_ms):
            self._respond(400, {"error": "invalid request"})
            return
        outcome = self._store.acquire(camera, holder, ttl_ms)
        if isinstance(outcome, int):
            self._respond(200, {"token": outcome})
        else:
            self._respond(409, {"holder": outcome})

    def _handle_renew(self, obj: dict[str, Any]) -> None:
        camera = obj.get("camera")
        holder = obj.get("holder")
        token = obj.get("token")
        ttl_ms = obj.get("ttl_ms")
        if (
            not is_string(camera)
            or not is_string(holder)
            or not is_token(token)
            or not is_ttl(ttl_ms)
        ):
            self._respond(400, {"error": "invalid request"})
            return
        if self._store.renew(camera, holder, token, ttl_ms):
            self._respond(200, {})
        else:
            self._respond(409, {})

    def _handle_release(self, obj: dict[str, Any]) -> None:
        camera = obj.get("camera")
        holder = obj.get("holder")
        token = obj.get("token")
        if (
            not is_string(camera)
            or not is_string(holder)
            or not is_token(token)
        ):
            self._respond(400, {"error": "invalid request"})
            return
        if self._store.release(camera, holder, token):
            self._respond(200, {})
        else:
            self._respond(409, {})

    def _handle_write(self, obj: dict[str, Any]) -> None:
        camera = obj.get("camera")
        token = obj.get("token")
        # seq is intentionally ignored.
        if not is_string(camera) or not is_token(token):
            self._respond(400, {"error": "invalid request"})
            return
        if self._store.may_write(camera, token):
            self._respond(200, {})
        else:
            self._respond(409, {})

    def _handle_lease(self, query: str) -> None:
        params = parse_qs(query, keep_blank_values=True)
        values = params.get("camera")
        if not values:
            self._respond(400, {"error": "camera required"})
            return
        camera = values[0]
        if not is_string(camera):
            self._respond(400, {"error": "invalid camera"})
            return
        lease = self._store.get(camera)
        if lease is None:
            self._respond(404, {"error": "not held"})
            return
        holder, token = lease
        self._respond(200, {"holder": holder, "token": token})

    def _read_body(self) -> bytes:
        transfer_encoding = self.headers.get("Transfer-Encoding")
        if transfer_encoding is not None:
            if transfer_encoding.strip().lower() != "chunked":
                raise _BadRequest
            return self._read_chunked_body()

        content_length = self.headers.get("Content-Length")
        if content_length is None:
            return b""
        try:
            length = int(content_length, 10)
        except ValueError as exc:
            raise _BadRequest from exc
        if length < 0:
            raise _BadRequest
        if length > MAX_BODY_BYTES:
            raise _BodyTooLarge
        data = self.rfile.read(length)
        if len(data) != length:
            raise _BadRequest
        return data

    def _read_chunked_body(self) -> bytes:
        parts: list[bytes] = []
        total = 0
        while True:
            line = self.rfile.readline(65537)
            if not line:
                raise _BadRequest
            size_field = line.split(b";", 1)[0].strip()
            try:
                size = int(size_field, 16)
            except ValueError as exc:
                raise _BadRequest from exc
            if size < 0:
                raise _BadRequest
            if size == 0:
                while True:
                    trailer = self.rfile.readline(65537)
                    if trailer in (b"\r\n", b"\n", b""):
                        break
                break
            total += size
            if total > MAX_BODY_BYTES:
                raise _BodyTooLarge
            chunk = self.rfile.read(size)
            if len(chunk) != size:
                raise _BadRequest
            parts.append(chunk)
            if self.rfile.read(2) != b"\r\n":
                raise _BadRequest
        return b"".join(parts)

    def _respond(
        self, status: int, payload: dict[str, Any], *, close: bool = False
    ) -> None:
        body = json.dumps(
            payload, ensure_ascii=True, separators=(",", ":")
        ).encode("ascii")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if close:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)


class LeaseServer(ThreadingHTTPServer):
    daemon_threads: bool = True
    allow_reuse_address: bool = True
    block_on_close: bool = False
    request_queue_size: int = 512

    store: Store

    def __init__(self, server_address: tuple[str, int], store: Store) -> None:
        self.store = store
        super().__init__(server_address, Handler)


def main() -> None:
    port_text = os.environ.get("PORT")
    data_dir = os.environ.get("DATA_DIR")
    if port_text is None or data_dir is None:
        print("PORT and DATA_DIR must be set", file=sys.stderr)
        raise SystemExit(2)
    try:
        port = int(port_text, 10)
    except ValueError:
        print("PORT must be an integer", file=sys.stderr)
        raise SystemExit(2)
    if not 0 < port < 65536:
        print("PORT out of range", file=sys.stderr)
        raise SystemExit(2)

    store = Store(data_dir)
    server = LeaseServer(("127.0.0.1", port), store)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
