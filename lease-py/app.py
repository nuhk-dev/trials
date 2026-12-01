#!/usr/bin/env python3
"""A small, crash-safe camera lease service (Python 3.13, stdlib only)."""

from __future__ import annotations

import json
import os
import sys
import threading
import time
import urllib.parse
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Final

MAX_BODY: Final[int] = 64 * 1024
MAX_TEXT: Final[int] = 200
MAX_TTL_MS: Final[int] = 86_400_000
JOURNAL_NAME: Final[str] = "journal.jsonl"


def now_ms() -> int:
    """Wall-clock milliseconds; leases must expire while the process is down."""
    return time.time_ns() // 1_000_000


def is_text(value: object) -> bool:
    return isinstance(value, str) and 1 <= len(value) <= MAX_TEXT


def is_int_in(value: object, low: int, high: int | None = None) -> bool:
    # bool is an int subclass in Python, but is not a JSON whole number here.
    if isinstance(value, bool) or not isinstance(value, int):
        return False
    if value < low:
        return False
    if high is not None and value > high:
        return False
    return True


@dataclass
class CameraState:
    """In-memory view of one camera, rebuilt from the journal on startup."""

    last_token: int = 0
    holder: str | None = None
    lease_token: int | None = None
    expires_at: int = 0


class Store:
    """All lease state, with an append-only journal as the source of truth.

    A mutation is applied to memory under the condition lock, appended to the
    pending batch, and only answered after the writer thread has fsynced every
    record up to and including it.  State is applied before the fsync so that
    concurrent requests observe one serial order; a request that never became
    durable is never acknowledged.  Reads wait for changes applied before them
    to become durable before they answer.
    """

    def __init__(self, data_dir: str) -> None:
        os.makedirs(data_dir, exist_ok=True)
        self._path: str = os.path.join(data_dir, JOURNAL_NAME)
        self._cameras: dict[str, CameraState] = {}
        self._lock: threading.Lock = threading.Lock()
        self._cond: threading.Condition = threading.Condition(self._lock)
        self._pending: list[tuple[int, bytes]] = []
        self._next_seq: int = 0
        self._durable_seq: int = 0
        self._load()
        self._fd: int = os.open(
            self._path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644
        )
        self._writer: threading.Thread = threading.Thread(
            target=self._writer_loop, name="journal-writer", daemon=True
        )
        self._writer.start()

    # ----- recovery -----------------------------------------------------

    @staticmethod
    def _sync_dir(path: str) -> None:
        try:
            fd = os.open(path, os.O_RDONLY)
        except OSError:
            return
        try:
            os.fsync(fd)
        except OSError:
            pass
        finally:
            os.close(fd)

    def _apply(self, rec: object) -> bool:
        if not isinstance(rec, dict):
            return False
        op = rec.get("op")
        camera = rec.get("camera")
        if not isinstance(camera, str):
            return False
        if op == "acquire":
            holder = rec.get("holder")
            token = rec.get("token")
            exp = rec.get("exp")
            if (
                not isinstance(holder, str)
                or not is_int_in(token, 1)
                or not is_int_in(exp, 0)
            ):
                return False
            st = self._cameras.get(camera)
            if st is None:
                st = CameraState()
                self._cameras[camera] = st
            st.last_token = token
            st.holder = holder
            st.lease_token = token
            st.expires_at = exp
            return True
        if op == "renew":
            exp = rec.get("exp")
            if not is_int_in(exp, 0):
                return False
            st = self._cameras.get(camera)
            if st is None:
                return False
            st.expires_at = exp
            return True
        if op == "release":
            st = self._cameras.get(camera)
            if st is None:
                return False
            st.holder = None
            st.lease_token = None
            st.expires_at = 0
            return True
        return False

    def _load(self) -> None:
        try:
            handle = open(self._path, "rb")
        except FileNotFoundError:
            self._next_seq = 0
            self._durable_seq = 0
            return
        good_end = 0
        count = 0
        with handle:
            while True:
                line = handle.readline()
                if not line:
                    break
                # A kill -9 can leave a torn final line; ignore anything that
                # is not a complete, valid record.
                if not line.endswith(b"\n"):
                    break
                try:
                    rec = json.loads(line)
                except (ValueError, RecursionError):
                    break
                if not self._apply(rec):
                    break
                good_end = handle.tell()
                count += 1
        try:
            size = os.path.getsize(self._path)
        except OSError:
            size = 0
        if size > good_end:
            # Refuse to run with an unreachable torn tail: appending after it
            # would make later acknowledged records invisible on the next start.
            with open(self._path, "r+b") as handle:
                handle.truncate(good_end)
                handle.flush()
                os.fsync(handle.fileno())
        self._next_seq = count
        self._durable_seq = count

    # ----- durability ---------------------------------------------------

    def _write_all(self, data: bytes) -> None:
        view = memoryview(data)
        while view:
            written = os.write(self._fd, view)
            if written <= 0:
                raise OSError("short journal write")
            view = view[written:]

    def _writer_loop(self) -> None:
        while True:
            with self._cond:
                while not self._pending:
                    self._cond.wait()
                batch = self._pending
                self._pending = []
            blob = b"".join(line for _, line in batch)
            try:
                self._write_all(blob)
                os.fsync(self._fd)
            except BaseException:
                # Never acknowledge state that is not durable.
                os._exit(1)
            last_seq = batch[-1][0]
            with self._cond:
                self._durable_seq = last_seq
                self._cond.notify_all()

    def _commit_locked(self, rec: dict[str, Any]) -> None:
        """Append a record and wait until it is on stable storage.

        The caller holds ``self._cond`` (and has already applied ``rec`` to
        memory).  ``Condition.wait`` releases the lock, so other requests can
        make progress while the batch is being flushed.
        """
        line = (json.dumps(rec, separators=(",", ":"), ensure_ascii=True) + "\n").encode(
            "ascii"
        )
        self._next_seq += 1
        seq = self._next_seq
        self._pending.append((seq, line))
        self._cond.notify_all()
        while self._durable_seq < seq:
            self._cond.wait()

    def _wait_durable_locked(self) -> None:
        """Wait for changes applied before this call to reach stable storage."""
        target = self._next_seq
        while self._durable_seq < target:
            self._cond.wait()

    # ----- operations ---------------------------------------------------

    def acquire(
        self, camera: str, holder: str, ttl_ms: int
    ) -> tuple[int | None, str | None]:
        """Return ``(token, None)`` on success, ``(None, holder)`` if held."""
        with self._cond:
            st = self._cameras.get(camera)
            at = now_ms()
            if (
                st is not None
                and st.lease_token is not None
                and st.holder is not None
                and st.expires_at > at
            ):
                return None, st.holder
            token = (st.last_token if st is not None else 0) + 1
            exp = at + ttl_ms
            if st is None:
                st = CameraState()
                self._cameras[camera] = st
            st.last_token = token
            st.holder = holder
            st.lease_token = token
            st.expires_at = exp
            self._commit_locked(
                {
                    "op": "acquire",
                    "camera": camera,
                    "holder": holder,
                    "token": token,
                    "exp": exp,
                }
            )
            return token, None

    def renew(self, camera: str, holder: str, token: int, ttl_ms: int) -> bool:
        with self._cond:
            st = self._cameras.get(camera)
            at = now_ms()
            if (
                st is None
                or st.lease_token != token
                or st.holder != holder
                or st.expires_at <= at
            ):
                return False
            exp = at + ttl_ms
            st.expires_at = exp
            self._commit_locked(
                {
                    "op": "renew",
                    "camera": camera,
                    "holder": holder,
                    "token": token,
                    "exp": exp,
                }
            )
            return True

    def release(self, camera: str, holder: str, token: int) -> bool:
        with self._cond:
            st = self._cameras.get(camera)
            at = now_ms()
            if (
                st is None
                or st.lease_token != token
                or st.holder != holder
                or st.expires_at <= at
            ):
                return False
            st.holder = None
            st.lease_token = None
            st.expires_at = 0
            self._commit_locked(
                {
                    "op": "release",
                    "camera": camera,
                    "holder": holder,
                    "token": token,
                }
            )
            return True

    def get(self, camera: str) -> tuple[str, int] | None:
        with self._cond:
            self._wait_durable_locked()
            st = self._cameras.get(camera)
            if (
                st is None
                or st.holder is None
                or st.lease_token is None
                or st.expires_at <= now_ms()
            ):
                return None
            return st.holder, st.lease_token

    def is_newest_token(self, camera: str, token: int) -> bool:
        with self._cond:
            self._wait_durable_locked()
            st = self._cameras.get(camera)
            return st is not None and st.last_token == token


def parse_object(body: bytes) -> dict[str, Any] | None:
    try:
        value = json.loads(body)
    except (ValueError, RecursionError):
        return None
    if not isinstance(value, dict):
        return None
    return value


class Server(ThreadingHTTPServer):
    daemon_threads: bool = True
    allow_reuse_address: bool = True
    request_queue_size: int = 128

    def handle_error(self, request: Any, client_address: Any) -> None:
        # A client that disappears mid-request is normal; do not spam stderr.
        error = sys.exc_info()[1]
        if isinstance(error, (ConnectionError, TimeoutError)):
            return
        super().handle_error(request, client_address)


class Handler(BaseHTTPRequestHandler):
    protocol_version: str = "HTTP/1.1"
    server_version: str = "LeasePy/1.0"
    timeout: int = 30
    disable_nagle_algorithm: bool = True

    store: Store

    def log_message(self, format: str, *args: Any) -> None:
        # Keep stderr quiet; the harness owns logging.
        return

    # ----- HTTP plumbing ------------------------------------------------

    def do_GET(self) -> None:
        self._dispatch()

    def do_POST(self) -> None:
        self._dispatch()

    def do_PUT(self) -> None:
        self._dispatch()

    def do_DELETE(self) -> None:
        self._dispatch()

    def do_PATCH(self) -> None:
        self._dispatch()

    def do_OPTIONS(self) -> None:
        self._dispatch()

    def do_HEAD(self) -> None:
        self._dispatch()

    def do_TRACE(self) -> None:
        self._dispatch()

    def do_CONNECT(self) -> None:
        self._dispatch()

    def _send(self, status: int, payload: dict[str, Any], close: bool = False) -> None:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if close:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        if self.command != "HEAD":
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                self.close_connection = True

    def _read_chunked(self) -> tuple[bytes, int]:
        out = bytearray()
        while True:
            line = self.rfile.readline(4096)
            if not line:
                return b"", 400
            line = line.rstrip(b"\r\n")
            if b";" in line:
                line = line.split(b";", 1)[0]
            try:
                size = int(line, 16)
            except ValueError:
                return b"", 400
            if size < 0:
                return b"", 400
            if size == 0:
                while True:
                    trailer = self.rfile.readline(4096)
                    if trailer in (b"", b"\r\n", b"\n"):
                        break
                return bytes(out), 200
            if len(out) + size > MAX_BODY:
                return b"", 413
            chunk = self.rfile.read(size)
            if len(chunk) != size:
                return b"", 400
            out += chunk
            if self.rfile.read(2) not in (b"\r\n", b"\n"):
                return b"", 400

    def _read_body(self) -> tuple[bytes, int]:
        transfer_encoding = self.headers.get("Transfer-Encoding")
        if transfer_encoding is not None and "chunked" in transfer_encoding.lower():
            return self._read_chunked()
        content_length = self.headers.get("Content-Length")
        if content_length is None:
            return b"", 200
        try:
            length = int(content_length.strip())
        except (AttributeError, ValueError):
            return b"", 400
        if length < 0:
            return b"", 400
        if length > MAX_BODY:
            return b"", 413
        data = self.rfile.read(length)
        if len(data) != length:
            return b"", 400
        return data, 200

    def _dispatch(self) -> None:
        try:
            self._handle_request()
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            self.close_connection = True
        except Exception:
            try:
                self._send(500, {}, close=True)
            except Exception:
                self.close_connection = True

    def _handle_request(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        body, body_status = self._read_body()
        if body_status != 200:
            # The unread remainder would desynchronise a keep-alive stream.
            self._send(body_status, {}, close=True)
            return

        method = self.command
        if path == "/lease":
            if method != "GET":
                self._send(405, {})
                return
            self._lease(parsed.query)
            return

        if path in ("/acquire", "/renew", "/release", "/write"):
            if method != "POST":
                self._send(405, {})
                return
            obj = parse_object(body)
            if obj is None:
                self._send(400, {})
                return
            if path == "/acquire":
                self._acquire(obj)
            elif path == "/renew":
                self._renew(obj)
            elif path == "/release":
                self._release(obj)
            else:
                self._write(obj)
            return

        self._send(404, {})

    # ----- endpoints ----------------------------------------------------

    def _acquire(self, obj: dict[str, Any]) -> None:
        camera = obj.get("camera")
        holder = obj.get("holder")
        ttl_ms = obj.get("ttl_ms")
        if (
            not is_text(camera)
            or not is_text(holder)
            or not is_int_in(ttl_ms, 1, MAX_TTL_MS)
        ):
            self._send(400, {})
            return
        assert isinstance(camera, str) and isinstance(holder, str)
        assert isinstance(ttl_ms, int)
        token, current_holder = self.store.acquire(camera, holder, ttl_ms)
        if token is None:
            self._send(409, {"holder": current_holder})
        else:
            self._send(200, {"token": token})

    def _renew(self, obj: dict[str, Any]) -> None:
        camera = obj.get("camera")
        holder = obj.get("holder")
        token = obj.get("token")
        ttl_ms = obj.get("ttl_ms")
        if (
            not is_text(camera)
            or not is_text(holder)
            or not is_int_in(token, 1)
            or not is_int_in(ttl_ms, 1, MAX_TTL_MS)
        ):
            self._send(400, {})
            return
        assert isinstance(camera, str) and isinstance(holder, str)
        assert isinstance(token, int) and isinstance(ttl_ms, int)
        ok = self.store.renew(camera, holder, token, ttl_ms)
        self._send(200 if ok else 409, {})

    def _release(self, obj: dict[str, Any]) -> None:
        camera = obj.get("camera")
        holder = obj.get("holder")
        token = obj.get("token")
        if not is_text(camera) or not is_text(holder) or not is_int_in(token, 1):
            self._send(400, {})
            return
        assert isinstance(camera, str) and isinstance(holder, str)
        assert isinstance(token, int)
        ok = self.store.release(camera, holder, token)
        self._send(200 if ok else 409, {})

    def _write(self, obj: dict[str, Any]) -> None:
        camera = obj.get("camera")
        token = obj.get("token")
        if not is_text(camera) or not is_int_in(token, 1):
            self._send(400, {})
            return
        assert isinstance(camera, str) and isinstance(token, int)
        ok = self.store.is_newest_token(camera, token)
        self._send(200 if ok else 409, {})

    def _lease(self, query: str) -> None:
        params = urllib.parse.parse_qs(query, keep_blank_values=True)
        values = params.get("camera")
        if not values:
            self._send(400, {})
            return
        camera = values[0]
        if not is_text(camera):
            self._send(400, {})
            return
        view = self.store.get(camera)
        if view is None:
            self._send(404, {})
            return
        holder, token = view
        self._send(200, {"holder": holder, "token": token})


def main() -> None:
    port_raw = os.environ.get("PORT")
    data_dir = os.environ.get("DATA_DIR")
    if port_raw is None or data_dir is None:
        print("PORT and DATA_DIR must be set", file=sys.stderr)
        raise SystemExit(2)
    try:
        port = int(port_raw)
    except ValueError:
        print("PORT must be an integer", file=sys.stderr)
        raise SystemExit(2)

    Handler.store = Store(data_dir)
    server = Server(("127.0.0.1", port), Handler)
    # The journal file is already created; persist its directory entry without
    # delaying the listen loop (this is only needed for machine power loss).
    threading.Thread(
        target=Store._sync_dir, args=(data_dir,), name="dir-sync", daemon=True
    ).start()
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
