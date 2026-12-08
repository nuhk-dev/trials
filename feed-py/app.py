#!/usr/bin/env python3
"""A tiny change-feed HTTP service (Python 3.13, standard library only).

Keeps one append-only, gap-free sequence of numbered changes and lets
readers fetch everything after a given number.  All state lives in a single
SQLite file inside ``$DATA_DIR``; the process may be killed at any time, the
power may be cut, or the disk may fill up -- and on restart it must come back
and accept connections within ten seconds.

Design notes:
* Per-data_dir SQLite connections, all guarded by one lock.  Serialising access
  with our own lock (instead of many per-request connections) avoids SQLite's
  cross-connection "database is locked" file contention entirely, and a slow or
  waiting reader never blocks another client because the lock is held only for
  the few micro-seconds of an actual database read or write -- never while a
  request waits for a new change.
* ``synchronous=FULL`` + WAL fsyncs every committed transaction, so a change
  answered ``200`` survives a power cut.  ``temp_store=MEMORY`` keeps SQLite
  from writing scratch files anywhere other than ``$DATA_DIR``.
* Data lives on disk; each request reads only ``limit`` rows, so memory stays
  small no matter how long the feed grows.
"""
from __future__ import annotations

import json
import os
import sqlite3
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Optional, Tuple
from urllib.parse import parse_qs, urlparse

sys.dont_write_bytecode = True  # never write __pycache__ outside the data folder

# --- limits / constants ---------------------------------------------------
MAX_DATA_LEN = 32768          # longest accepted "data" string
MAX_IDKEY_LEN = 200           # longest accepted "id" / "key" string
MAX_LIMIT = 1000              # largest accepted "limit"
DEFAULT_LIMIT = 100           # "limit" when omitted
MIN_LIMIT = 1                 # smallest accepted "limit"
MAX_WAIT_MS = 30000           # largest accepted "wait_ms"
DB_NAME = "feed.db"
HOST = "127.0.0.1"

# --- runtime configuration (environment) ----------------------------------
_PORT = int(os.environ.get("PORT", "8000"))
_DATA_DIR = os.environ.get("DATA_DIR", ".")

# unique sentinel meaning "parse failed / field required and missing"
_ERR: Any = object()

# Connections keyed by absolute db path, one per data_dir.  The same lock
# protects the registry and serialises use of a connection, so the shared
# connection is never touched by two threads at once.
_conn_lock = threading.Lock()
_conns: dict[str, sqlite3.Connection] = {}

# Condition used to wake readers waiting for a new change.
_wait_cond = threading.Condition()


def _db_path(data_dir: str) -> str:
    """Absolute path to the database file inside ``data_dir``."""
    return os.path.join(data_dir, DB_NAME)


def _create_conn(db_path: str) -> sqlite3.Connection:
    """Open (and if needed create) the database at ``db_path``.

    ``synchronous=FULL`` + WAL fsyncs every committed transaction, so a change
    that was answered ``200`` survives a power cut.  ``temp_store=MEMORY``
    keeps SQLite from writing scratch files anywhere other than ``data_dir``.
    """
    conn = sqlite3.connect(db_path, timeout=30.0, check_same_thread=False)
    conn.isolation_level = None  # we manage transactions explicitly
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=FULL")
    conn.execute("PRAGMA busy_timeout=30000")
    conn.execute("PRAGMA cache_size=-2000")          # ~2 MiB page cache
    conn.execute("PRAGMA temp_store=MEMORY")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS feed ("
        " rowid INTEGER PRIMARY KEY,"        # this IS the change number
        " id TEXT NOT NULL,"
        " op TEXT NOT NULL,"
        " data TEXT)"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS idempot ("
        " key TEXT PRIMARY KEY,"
        " n INTEGER NOT NULL,"
        " h TEXT NOT NULL)"
    )
    return conn


def _conn_closed(conn: sqlite3.Connection) -> bool:
    """True when a cached connection has been closed (e.g. after a restart)."""
    try:
        conn.total_changes  # raises sqlite3.ProgrammingError if closed
        return False
    except sqlite3.ProgrammingError:
        return True


def _with_conn(data_dir: str, fn: Callable[[sqlite3.Connection], Any]) -> Any:
    """Run ``fn(conn)`` against the connection for ``data_dir`` under the lock."""
    path = _db_path(data_dir)
    with _conn_lock:
        conn = _conns.get(path)
        if conn is None or _conn_closed(conn):
            conn = _create_conn(path)
            _conns[path] = conn
        return fn(conn)


def _is_disk_full(err: sqlite3.Error) -> bool:
    """True when a SQLite error is caused by a full disk."""
    msg = str(err).lower()
    if any(token in msg for token in ("disk full", "no space", "out of memory")):
        return True
    return getattr(err, "errno", None) == errno.ENOSPC


def _notify(cond: threading.Condition) -> None:
    """Wake every reader waiting for new changes."""
    with cond:
        cond.notify_all()


def _idempotency_hash(op: str, id_value: str, data: Optional[str]) -> str:
    """Stable fingerprint of a request, used to compare retried requests."""
    obj: dict[str, Any] = {"op": op, "id": id_value}
    if op == "put":
        obj["data"] = data or ""
    raw = json.dumps(obj, separators=(",", ":"), sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _write(
    data_dir: str,
    cond: threading.Condition,
    op: str,
    id_value: str,
    data: Optional[str],
    key: Optional[str],
    h: str,
) -> Tuple[str, Optional[int]]:
    """Insert one change, honouring per-key idempotency.

    Returns ``(status, n)`` where status is one of
    ``created | replay | conflict | notfound | diskfull | error``.
    """

    def _do(conn: sqlite3.Connection) -> Tuple[str, Optional[int]]:
        try:
            conn.execute("BEGIN IMMEDIATE")
            if key is not None:
                row = conn.execute(
                    "SELECT n, h FROM idempot WHERE key = ?", (key,)
                ).fetchone()
                if row is not None:
                    if row[1] == h:
                        conn.execute("COMMIT")
                        return ("replay", int(row[0]))
                    conn.execute("COMMIT")
                    return ("conflict", None)
                if op == "remove":
                    hit = conn.execute(
                        "SELECT 1 FROM feed WHERE id = ? LIMIT 1", (id_value,)
                    ).fetchone()
                    if hit is None:
                        conn.execute("ROLLBACK")
                        return ("notfound", None)  # a 404 must not consume the key
            conn.execute(
                "INSERT INTO feed (id, op, data) VALUES (?, ?, ?)",
                (id_value, op, data),
            )
            n = int(conn.execute("SELECT last_insert_rowid()").fetchone()[0])
            if key is not None:
                conn.execute(
                    "INSERT INTO idempot (key, n, h) VALUES (?, ?, ?)",
                    (key, n, h),
                )
            conn.execute("COMMIT")
            return ("created", n)
        except sqlite3.Error as err:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            if _is_disk_full(err):
                return ("diskfull", None)
            return ("error", None)

    status, n = _with_conn(data_dir, _do)
    if status == "created":
        _notify(cond)
    return (status, n)


def _last(data_dir: str) -> int:
    def _read(conn: sqlite3.Connection) -> int:
        row = conn.execute("SELECT COALESCE(MAX(rowid), 0) FROM feed").fetchone()
        return int(row[0])
    return _with_conn(data_dir, _read)


def _feed_select(data_dir: str, n: int, limit: int) -> list[dict]:
    def _read(conn: sqlite3.Connection) -> list[dict]:
        out: list[dict] = []
        for rid, fid, op, data in conn.execute(
            "SELECT rowid, id, op, data FROM feed WHERE rowid > ? ORDER BY rowid LIMIT ?",
            (n, limit),
        ):
            entry: dict[str, Any] = {"n": int(rid), "id": fid, "op": op}
            if op == "put":
                entry["data"] = data
            out.append(entry)
        return out
    return _with_conn(data_dir, _read)


def since_query(n: int, limit: int, wait_ms: int, data_dir: str) -> Tuple[list[dict], int, int]:
    """Answer a ``/since`` request, optionally waiting for a new change."""
    deadline: Optional[float] = None
    if wait_ms > 0:
        deadline = time.monotonic() + wait_ms / 1000.0
    while True:
        last = _last(data_dir)
        if n > last:
            return [], last, 410
        if n < last:
            break
        if deadline is not None and time.monotonic() >= deadline:
            break
        with _WAIT_COND:
            if n < _last(data_dir):
                break
            if deadline is not None and time.monotonic() >= deadline:
                break
            remaining = (deadline - time.monotonic()) if deadline else None
            if remaining is None or remaining <= 0:
                break
            _WAIT_COND.wait(timeout=remaining)
    changes = _feed_select(data_dir, n, limit)
    last = _last(data_dir)
    return changes, last, 200


class Handler(BaseHTTPRequestHandler):
    """JSON request handler; one instance per connection."""

    protocol_version = "HTTP/1.1"
    server_version = "changefeed/1.0"
    timeout = 30

    ROUTES: dict[str, str] = {"/put": "POST", "/remove": "POST", "/since": "GET"}

    # silence the default stderr access log
    def log_message(self, *args: Any) -> None:
        return

    # -- method entry points all funnel into one dispatcher ---------------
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

    def _dispatch(self, method: str) -> None:
        path = urlparse(self.path).path
        if path != "/" and path.endswith("/"):
            path = path.rstrip("/")
        expected = self.ROUTES.get(path)
        if expected is None:
            self.close_connection = True
            self._send_json(404, {"error": "not found"})
            return
        if expected != method:
            self.close_connection = True
            self._send_json(405, {"error": "method not allowed", "allow": expected})
            return
        try:
            if path == "/put":
                self._put()
            elif path == "/remove":
                self._remove()
            else:
                self._since()
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        except Exception as exc:  # never let a connection die without a response
            self.close_connection = True
            try:
                self._send_json(500, {"error": "internal error", "detail": repr(exc)})
            except Exception:
                pass

    # -- low level helpers ------------------------------------------------
    def _send_json(self, code: int, obj: Any) -> None:
        body = json.dumps(obj).encode("utf-8")
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True

    def _read_body(self) -> bytes:
        length = self.headers.get("Content-Length")
        if length is None:
            raise ValueError("missing Content-Length")
        try:
            n = int(length)
        except ValueError:
            raise ValueError("bad Content-Length")
        if n < 0 or n > 4 * 1024 * 1024:
            raise ValueError("body too large")
        return self.rfile.read(n) if n else b""

    def _json_body(self) -> dict[str, Any]:
        raw = self._read_body()
        if not raw:
            raise ValueError("empty body")
        try:
            obj = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise ValueError("invalid json")
        if not isinstance(obj, dict):
            raise ValueError("body must be a json object")
        return obj

    def _bad(self, code: int) -> None:
        self._send_json(code, {"error": "bad request"})

    # -- endpoint handlers ------------------------------------------------
    def _put(self) -> None:
        try:
            body = self._json_body()
        except ValueError:
            self._bad(400)
            return
        id_value = body.get("id")
        data = body.get("data")
        key = body.get("key")
        if not isinstance(id_value, str) or not (0 < len(id_value) <= MAX_IDKEY_LEN):
            self._bad(400)
            return
        if not isinstance(data, str) or len(data) > MAX_DATA_LEN:
            self._send_json(413 if isinstance(data, str) else 400, {"error": "data too large"})
            return
        if key is not None and (not isinstance(key, str) or len(key) > MAX_IDKEY_LEN):
            self._bad(400)
            return
        use_key = isinstance(key, str) and 0 < len(key) <= MAX_IDKEY_LEN
        h = _idempotency_hash("put", id_value, data) if use_key else ""
        status, n = _write(
            self._data_dir(), self._cond(), "put", id_value, data,
            key if use_key else None, h,
        )
        self._respond_write(status, n)

    def _remove(self) -> None:
        try:
            body = self._json_body()
        except ValueError:
            self._bad(400)
            return
        id_value = body.get("id")
        key = body.get("key")
        if not isinstance(id_value, str) or not (0 < len(id_value) <= MAX_IDKEY_LEN):
            self._bad(400)
            return
        if key is not None and (not isinstance(key, str) or len(key) > MAX_IDKEY_LEN):
            self._bad(400)
            return
        use_key = isinstance(key, str) and 0 < len(key) <= MAX_IDKEY_LEN
        h = _idempotency_hash("remove", id_value, None) if use_key else ""
        status, n = _write(
            self._data_dir(), self._cond(), "remove", id_value, None,
            key if use_key else None, h,
        )
        self._respond_write(status, n)

    def _respond_write(self, status: str, n: Optional[int]) -> None:
        if status in ("created", "replay"):
            self._send_json(200, {"n": n})
        elif status == "conflict":
            self._send_json(409, {"error": "key conflict"})
        elif status == "notfound":
            self._send_json(404, {"error": "not found"})
        elif status == "diskfull":
            self._send_json(507, {"error": "storage full"})
        else:
            self._send_json(500, {"error": "internal error"})

    def _since(self) -> None:
        qs = parse_qs(urlparse(self.path).query, keep_blank_values=True)

        def _get(key: str):
            if key not in qs:
                return None
            try:
                return int(qs[key][0])
            except (ValueError, IndexError, TypeError):
                return _ERR

        n = _get("n")
        if n is _ERR:
            self._bad(400)
            return
        limit = _get("limit")
        if limit is _ERR:
            self._bad(400)
            return
        if limit is None:
            limit = DEFAULT_LIMIT
        if limit < MIN_LIMIT or limit > MAX_LIMIT:
            self._bad(400)
            return
        wait_ms = _get("wait_ms")
        if wait_ms is _ERR:
            self._bad(400)
            return
        if wait_ms is None:
            wait_ms = 0
        if wait_ms < 0 or wait_ms > MAX_WAIT_MS:
            self._bad(400)
            return
        if n < 0:
            self._bad(400)
            return
        changes, last, code = since_query(n, limit, wait_ms, self._data_dir())
        self._send_json(code, {"changes": changes, "last": last})

    def _data_dir(self) -> str:
        return getattr(self.server, "data_dir", _DATA_DIR)

    def _cond(self) -> threading.Condition:
        return getattr(self.server, "wait_cond", _WAIT_COND)


def make_server(port: int, data_dir: str) -> ThreadingHTTPServer:
    """Build a server bound to ``127.0.0.1:port`` for ``data_dir``."""
    server = ThreadingHTTPServer((HOST, port), Handler)
    server.data_dir = data_dir
    server.wait_cond = _WAIT_COND
    server.daemon_threads = True
    return server


def main() -> None:
    server = make_server(_PORT, _DATA_DIR)
    print(f"changefeed listening on {HOST}:{_PORT} data_dir={_DATA_DIR}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
