"""Lease service.

A small HTTP service that decides who currently holds each camera. Every
decision that is answered ``200`` is written durably to a journal in
``$DATA_DIR`` before the response is sent, so a ``kill -9`` + restart never
loses an acknowledged change and never re-derives a lease's expiry.

State model (per ``camera``):
    holder     -- the current holder, or ``None`` when free
    token      -- the current token (issued by the last acquire)
    newest     -- the newest token *ever* issued for this camera
                  (monotonic for the life of the folder)
    expires    -- absolute wall-clock milliseconds when the lease ends
                  (``0`` means free)

A lease is live while ``now < expires``. Expiry is an absolute time, so a
lease dies by the clock even while the process is down, and restarting never
lengthens or shortens one.
"""

from __future__ import annotations

import json
import os
import struct
import threading
import time
import zlib
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, BinaryIO, Optional, Tuple, cast
from urllib.parse import parse_qs, urlparse

# --- validation limits ------------------------------------------------------
MAX_STR = 200  # camera / holder: non-empty, at most this many characters
MIN_TTL = 1
MAX_TTL = 86_400_000  # 24h in ms
MIN_TOKEN = 1
MAX_BODY = 65_536  # 64 KiB; a body strictly over this is rejected with 413
DRAIN_CAP = 1 << 20  # discard at most ~1 MiB of an over-size body before closing

# --- routes -----------------------------------------------------------------
KNOWN_PATHS = {"/acquire", "/renew", "/release", "/write", "/lease"}

# --- journal layout ---------------------------------------------------------
LOG_NAME = "lease.log"
COMPACT_AFTER = 1 << 20  # snapshot-compact once the journal passes ~1 MiB


def _now_ms() -> int:
    """Current wall-clock time in whole milliseconds."""
    return int(time.time() * 1000)


@dataclass
class Cam:
    """In-memory state for a single camera."""

    holder: "str | None"
    token: int
    newest: int
    expires: int  # absolute ms; 0 means the camera is free


def _read_record(f: BinaryIO) -> Optional["dict[str, Any]"]:
    """Read one framed record, or ``None`` at EOF / on a torn or corrupt tail.

    The CRC32 trailer lets startup discard a partial write left by a
    ``kill -9`` mid-append rather than apply a half-written change.
    """
    header = f.read(2)
    if len(header) < 2:
        return None
    (n,) = struct.unpack(">H", header)
    if n == 0 or n > 0xFFFF:
        return None
    payload = f.read(n)
    if len(payload) != n:
        return None
    crc = f.read(4)
    if len(crc) != 4:
        return None
    if (zlib.crc32(payload) & 0xFFFFFFFF) != struct.unpack(">I", crc)[0]:
        return None
    return json.loads(payload.decode("utf-8"))


class JournalError(Exception):
    """Raised when a committed change cannot be made durable."""


class Store:
    """Camera state plus its durable append-only journal.

    All public operations take ``self.lock`` (an ``RLock``), which also guards
    every journal append. Because a single lock serialises the whole state and
    the log, of any number of simultaneous requests exactly one wins, and the
    log is always a consistent sequence of ops.
    """

    def __init__(self, data_dir: str) -> None:
        self.data_dir = data_dir
        self.lock = threading.RLock()
        self.cameras: "dict[str, Cam]" = {}
        self.log_path = os.path.join(data_dir, LOG_NAME)
        self._logf: Optional[Any] = None
        self._logsize = 0
        self._fsstop = threading.Event()
        self._fsthread: Optional[threading.Thread] = None

    # -- durability ----------------------------------------------------------
    def load(self) -> None:
        """Rebuild state by replaying the journal, then open it for appending.

        Records are length-prefixed with a CRC32 trailer, so a torn trailing
        write (from a ``kill -9`` mid-append) is detected and discarded rather
        than applied.
        """
        os.makedirs(self.data_dir, exist_ok=True)
        if os.path.exists(self.log_path):
            with open(self.log_path, "rb") as f:
                while True:
                    rec = _read_record(f)
                    if rec is None:
                        break
                    self.cameras[rec["c"]] = Cam(
                        rec["h"], rec["t"], rec["nt"], rec["e"]
                    )
        # Remove any orphan temp file left by a crash during compaction.
        tmp = self.log_path + ".tmp"
        if os.path.exists(tmp):
            os.remove(tmp)
        self._logf = open(self.log_path, "ab")
        self._logsize = os.path.getsize(self.log_path)

    def _frame(self, payload: bytes) -> bytes:
        """Wrap a payload in a 2-byte length and 4-byte CRC32 trailer."""
        n = len(payload)
        if n > 0xFFFF:
            raise ValueError("record payload too large")
        crc = zlib.crc32(payload) & 0xFFFFFFFF
        return struct.pack(">H", n) + payload + struct.pack(">I", crc)

    def _commit(self, rec: "dict[str, Any]") -> None:
        """Append one record and make it durable *before* returning.

        The flush pushes the bytes to the OS page cache, which is enough to
        survive a ``kill -9`` (the kernel keeps the cache). The background
        thread periodically ``fsync``s for power-loss safety.

        Compaction happens inside the same lock acquisition, so the snapshot
        written by ``_compact`` always reflects every record this thread has
        appended and never races a concurrent commit.
        """
        buf = self._frame(json.dumps(rec, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
        with self.lock:
            assert self._logf is not None
            self._logf.write(buf)
            self._logf.flush()
            self._logsize += len(buf)
            if self._logsize >= COMPACT_AFTER:
                self._compact()

    def _compact(self) -> None:
        """Replace the journal with a snapshot of current state.

        Must be called while holding ``self.lock``. A temp file is written and
        fsynced, atomically renamed over the journal, then the append handle is
        reopened. The rename is atomic, so the journal is never half-written.
        """
        records = [
            {"c": cam, "h": st.holder, "t": st.token, "nt": st.newest, "e": st.expires}
            for cam, st in self.cameras.items()
        ]
        tmp = self.log_path + ".tmp"
        with open(tmp, "wb") as tf:
            for rec in records:
                tf.write(self._frame(json.dumps(rec, separators=(",", ":"), ensure_ascii=False).encode("utf-8")))
            tf.flush()
            os.fsync(tf.fileno())
        os.replace(tmp, self.log_path)
        assert self._logf is not None
        self._logf.close()
        self._logf = open(self.log_path, "ab")
        self._logsize = 0

    def _fsloop(self) -> None:
        """Background thread that fsyncs the journal for power-loss safety."""
        while not self._fsstop.is_set():
            time.sleep(0.1)
            with self.lock:
                f = self._logf
                if f is None:
                    continue
                f.flush()
            try:
                os.fsync(f.fileno())
            except (ValueError, OSError):
                # Handle was replaced/closed during compaction; next loop
                # iteration fsyncs the current one. The data is redundant: the
                # compaction snapshot already captured it durably.
                pass

    def start(self) -> None:
        """Start the background fsync thread."""
        self._fsthread = threading.Thread(target=self._fsloop, daemon=True)
        self._fsthread.start()

    def stop(self) -> None:
        """Stop the background thread and close the journal handle."""
        self._fsstop.set()
        with self.lock:
            if self._logf is not None:
                self._logf.close()
                self._logf = None

    # -- operations ----------------------------------------------------------
    def acquire(self, camera: str, holder: str, ttl_ms: int) -> "Tuple[int, Any]":
        now = _now_ms()
        with self.lock:
            st = self.cameras.get(camera)
            if st is not None and st.expires and now < st.expires:
                return 409, {"holder": st.holder}
            token = (st.newest if st else 0) + 1
            expires = now + ttl_ms
            self.cameras[camera] = Cam(holder, token, token, expires)
            self._commit({"c": camera, "h": holder, "t": token, "nt": token, "e": expires})
        return 200, {"token": token}

    def renew(self, camera: str, holder: str, token: int, ttl_ms: int) -> "Tuple[int, Any]":
        now = _now_ms()
        with self.lock:
            st = self.cameras.get(camera)
            if (
                st is not None
                and st.holder == holder
                and st.token == token
                and st.expires
                and now < st.expires
            ):
                expires = now + ttl_ms
                self.cameras[camera] = Cam(holder, token, st.newest, expires)
                self._commit({"c": camera, "h": holder, "t": token, "nt": st.newest, "e": expires})
                return 200, {}
        return 409, {}

    def release(self, camera: str, holder: str, token: int) -> "Tuple[int, Any]":
        now = _now_ms()
        with self.lock:
            st = self.cameras.get(camera)
            if (
                st is not None
                and st.holder == holder
                and st.token == token
                and st.expires
                and now < st.expires
            ):
                self.cameras[camera] = Cam(None, 0, st.newest, 0)
                self._commit({"c": camera, "h": None, "t": 0, "nt": st.newest, "e": 0})
                return 200, {}
        return 409, {}

    def lease(self, camera: str) -> "Tuple[int, Any]":
        now = _now_ms()
        with self.lock:
            st = self.cameras.get(camera)
            if st is not None and st.expires and now < st.expires:
                return 200, {"holder": st.holder, "token": st.token}
        return 404, {}

    def write(self, camera: str, token: int) -> "Tuple[int, Any]":
        with self.lock:
            st = self.cameras.get(camera)
            if st is not None and token == st.newest:
                return 200, {}
        return 409, {}


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------
def _is_str(value: Any) -> bool:
    return isinstance(value, str) and 1 <= len(value) <= MAX_STR


def _is_ttl(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and MIN_TTL <= value <= MAX_TTL


def _is_token(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= MIN_TOKEN


# ---------------------------------------------------------------------------
# HTTP layer
# ---------------------------------------------------------------------------
class LeaseHandler(BaseHTTPRequestHandler):
    server_version = "Lease/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, *args: Any) -> None:  # keep the console quiet
        return

    # -- helpers -------------------------------------------------------------
    @property
    def store(self) -> Store:
        return cast(Store, self.server.store)  # type: ignore[attr-defined]

    def _send(self, status: int, obj: "dict[str, Any]") -> None:
        data = json.dumps(obj).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError, OSError):
            self.close_connection = True

    def _read_body(self) -> "Optional[bytes]":
        """Return the request body, or ``None`` after sending an error.

        ``None`` tells the caller to stop routing (an error was already sent).
        """
        raw = self.headers.get("Content-Length")
        if raw is None:
            return b""
        try:
            length = int(raw)
        except (TypeError, ValueError):
            self._send(400, {})
            return None
        if length < 0:
            self._send(400, {})
            return None
        if length > MAX_BODY:
            self._drain(length)
            self._send(413, {})
            self.close_connection = True
            return None
        body = self.rfile.read(length) if length else b""
        if len(body) != length:  # client went away mid-body
            self.close_connection = True
            return None
        return body

    def _drain(self, announced: int) -> None:
        """Discard up to DRAIN_CAP bytes of an over-size body so the client can
        read the 413 response before we close the connection."""
        remaining = min(announced, DRAIN_CAP)
        while remaining > 0:
            chunk = self.rfile.read(min(65536, remaining))
            if not chunk:
                break
            remaining -= len(chunk)

    def _parse_json(self, body: "bytes") -> "Optional[dict[str, Any]]":
        if not body:
            self._send(400, {})
            return None
        try:
            obj = json.loads(body)
        except ValueError:
            self._send(400, {})
            return None
        if not isinstance(obj, dict):
            self._send(400, {})
            return None
        return obj

    # -- routing -------------------------------------------------------------
    def _route(self) -> None:
        # One request per connection: simple and robust against any client.
        self.close_connection = True
        parsed = urlparse(self.path)
        path = parsed.path
        method = self.command

        body = self._read_body()
        if body is None:
            return

        if path not in KNOWN_PATHS:
            self._send(404, {})
            return
        if path == "/lease":
            if method == "GET":
                self._handle_lease(parsed)
            else:
                self._send(405, {})
            return
        if method != "POST":
            self._send(405, {})
            return

        obj = self._parse_json(body)
        if obj is None:
            return
        handler = {
            "/acquire": self._handle_acquire,
            "/renew": self._handle_renew,
            "/release": self._handle_release,
            "/write": self._handle_write,
        }[path]
        handler(obj)

    # Map every method onto the single router so wrong methods -> 405.
    do_GET = _route
    do_POST = _route
    do_PUT = _route
    do_DELETE = _route
    do_PATCH = _route
    do_HEAD = _route
    do_OPTIONS = _route

    # -- handlers ------------------------------------------------------------
    def _handle_acquire(self, obj: "dict[str, Any]") -> None:
        camera = obj.get("camera")
        holder = obj.get("holder")
        ttl_ms = obj.get("ttl_ms")
        if not _is_str(camera) or not _is_str(holder) or not _is_ttl(ttl_ms):
            self._send(400, {})
            return
        status, payload = self.store.acquire(camera, holder, ttl_ms)
        self._send(status, payload)

    def _handle_renew(self, obj: "dict[str, Any]") -> None:
        camera = obj.get("camera")
        holder = obj.get("holder")
        token = obj.get("token")
        ttl_ms = obj.get("ttl_ms")
        if not _is_str(camera) or not _is_str(holder) or not _is_token(token) or not _is_ttl(ttl_ms):
            self._send(400, {})
            return
        status, payload = self.store.renew(camera, holder, token, ttl_ms)
        self._send(status, payload)

    def _handle_release(self, obj: "dict[str, Any]") -> None:
        camera = obj.get("camera")
        holder = obj.get("holder")
        token = obj.get("token")
        if not _is_str(camera) or not _is_str(holder) or not _is_token(token):
            self._send(400, {})
            return
        status, payload = self.store.release(camera, holder, token)
        self._send(status, payload)

    def _handle_write(self, obj: "dict[str, Any]") -> None:
        camera = obj.get("camera")
        token = obj.get("token")
        # `seq` is optional and may be ignored; we validate only camera/token.
        if not _is_str(camera) or not _is_token(token):
            self._send(400, {})
            return
        status, payload = self.store.write(camera, token)
        self._send(status, payload)

    def _handle_lease(self, parsed) -> None:
        values = parse_qs(parsed.query, keep_blank_values=True).get("camera")
        if not values:
            self._send(400, {})
            return
        camera = values[0]
        if not _is_str(camera):
            self._send(400, {})
            return
        status, payload = self.store.lease(camera)
        self._send(status, payload)


class LeaseServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 256  # accept queue size: queue many connections instead of resetting them

    def __init__(self, addr: "Tuple[str, int]", store: Store) -> None:
        self.store = store
        super().__init__(addr, LeaseHandler)


def load_store(data_dir: str) -> Store:
    store = Store(data_dir)
    store.load()
    return store


def main() -> None:
    port = int(os.environ["PORT"])
    data_dir = os.environ["DATA_DIR"]

    store = load_store(data_dir)
    server = LeaseServer(("127.0.0.1", port), store)
    store.start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()
        store.stop()


if __name__ == "__main__":
    main()
