"""Change feed service.

One ordered list of changes (put/remove) persisted in SQLite (WAL,
synchronous=FULL) inside $DATA_DIR.  All state lives on disk so memory stays
constant no matter how long the feed grows; only the highest number and a
condition variable are kept in RAM.

Disk-full policy: at least two connections (a pinned reader and the writer)
are always open, so SQLite never treats a close as "last connection" and
never tears down the -wal/-shm files - recreating them on a full disk would
fail.  Automatic checkpoints are disabled; the writer checkpoints
explicitly, best-effort, only after commits that succeeded.
"""

from __future__ import annotations

import hashlib
import json
import os
import signal
import sqlite3
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Optional
from urllib.parse import parse_qs, urlparse

MAX_ID_LEN = 200
MAX_KEY_LEN = 200
MAX_DATA_LEN = 32768
MAX_BODY = 1 << 20  # anything this big cannot be a valid request body
MAX_LIMIT = 1000
DEFAULT_LIMIT = 100
MAX_WAIT_MS = 30000

OP_PUT = 0
OP_REMOVE = 1


class ConflictError(Exception):
    """Same key used with a different request body."""


class DiskFullError(Exception):
    """The filesystem refused the commit; nothing was written."""


def _request_hash(op: int, req_id: str, data: str) -> str:
    payload = f"{op}\x00{req_id}\x00{data}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


class Feed:
    """Durable, gap-free, single-writer change feed backed by SQLite."""

    def __init__(self, db_path: str) -> None:
        self._db_path = db_path
        self._write_lock = threading.Lock()
        self._cond = threading.Condition(threading.Lock())
        self._writer = self._open_writer()
        # A permanent second connection: while any connection is open SQLite
        # never runs the "last connection closed" WAL checkpoint that deletes
        # -wal/-shm (those files cannot be recreated on a full disk).
        self._pinned = self._connect()
        self._local = threading.local()
        self._commits = 0
        with self._write_lock:
            self._last: int = self._max_n(self._writer)

    # ---- connections -------------------------------------------------

    def _connect(self) -> sqlite3.Connection:
        # Connections are shared across threads (the writer is serialised by
        # self._write_lock, readers use one thread-local connection), so
        # sqlite's thread check is not needed.
        conn = sqlite3.connect(
            self._db_path,
            timeout=10.0,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.execute("PRAGMA busy_timeout=10000")
        conn.execute("PRAGMA cache_size=-400")
        # No implicit checkpoints: on a full disk a checkpoint (which extends
        # the main database) must never fail a commit or a read.  The writer
        # checkpoints explicitly after successful commits; failures are
        # ignored and retried later.
        conn.execute("PRAGMA wal_autocheckpoint=0")
        return conn

    def _open_writer(self) -> sqlite3.Connection:
        conn = self._connect()
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("PRAGMA journal_size_limit=0")
        # Replay any WAL left by a crash back into the main database
        # (frees the WAL space).  Best-effort: on a full disk this cannot
        # extend the database and just fails harmlessly.
        try:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except sqlite3.Error:
            pass
        conn.execute(
            "CREATE TABLE IF NOT EXISTS changes ("
            " n INTEGER PRIMARY KEY,"
            " op INTEGER NOT NULL,"
            " id TEXT NOT NULL,"
            " data TEXT)"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS keys ("
            " key TEXT PRIMARY KEY,"
            " n INTEGER NOT NULL,"
            " reqhash TEXT NOT NULL)"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS present (id TEXT PRIMARY KEY)"
        )
        return conn

    def _reader(self) -> sqlite3.Connection:
        conn: Optional[sqlite3.Connection] = getattr(self._local, "conn", None)
        if conn is None:
            conn = self._connect()
            self._local.conn = conn
        return conn

    @staticmethod
    def _max_n(conn: sqlite3.Connection) -> int:
        row = conn.execute("SELECT MAX(n) FROM changes").fetchone()
        return int(row[0]) if row is not None and row[0] is not None else 0

    @property
    def last(self) -> int:
        with self._cond:
            return self._last

    # ---- writes ------------------------------------------------------

    def _reset_writer(self) -> None:
        """Clean up after a failed write.  Prefer keeping the connection:
        on a full disk a reopen may not be able to recreate the -shm file,
        while a rolled-back WAL connection stays usable."""
        if self._writer is not None:
            try:
                if self._writer.in_transaction:
                    self._writer.execute("ROLLBACK")
                return
            except Exception:
                try:
                    self._writer.close()
                except Exception:
                    pass
        try:
            self._writer = self._open_writer()
        except Exception:
            self._writer = None  # type: ignore[assignment]

    def _maybe_checkpoint(self) -> None:
        """Best-effort: fold the WAL into the main database periodically so
        the WAL stays small.  Never fails a request; on a full disk this
        simply does nothing until space returns."""
        self._commits += 1
        if self._commits % 64 != 0:
            return
        try:
            self._writer.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except Exception:
            pass

    def _write(self, op: int, req_id: str, key: str, data: str) -> Optional[int]:
        """One serialised write transaction.  Returns n, or None for 404."""
        with self._write_lock:
            reqhash = _request_hash(op, req_id, data)
            try:
                if self._writer is None:
                    self._writer = self._open_writer()
                w = self._writer
                w.execute("BEGIN IMMEDIATE")
                row = w.execute(
                    "SELECT n, reqhash FROM keys WHERE key = ?", (key,)
                ).fetchone()
                if row is not None:
                    if row[1] != reqhash:
                        w.execute("ROLLBACK")
                        raise ConflictError()
                    n = int(row[0])
                    w.execute("COMMIT")
                    return n
                if op == OP_REMOVE:
                    exists = w.execute(
                        "SELECT 1 FROM present WHERE id = ?", (req_id,)
                    ).fetchone()
                    if exists is None:
                        # 404: does not use up the key.
                        w.execute("ROLLBACK")
                        return None
                n = self._max_n(w) + 1
                if op == OP_PUT:
                    w.execute(
                        "INSERT INTO changes (n, op, id, data) VALUES (?, ?, ?, ?)",
                        (n, OP_PUT, req_id, data),
                    )
                    w.execute(
                        "INSERT OR REPLACE INTO present (id) VALUES (?)", (req_id,)
                    )
                else:
                    w.execute(
                        "INSERT INTO changes (n, op, id, data) VALUES (?, ?, ?, NULL)",
                        (n, OP_REMOVE, req_id),
                    )
                    w.execute("DELETE FROM present WHERE id = ?", (req_id,))
                w.execute(
                    "INSERT INTO keys (key, n, reqhash) VALUES (?, ?, ?)",
                    (key, n, reqhash),
                )
                w.execute("COMMIT")
            except (DiskFullError, ConflictError):
                raise
            except (sqlite3.Error, OSError) as exc:
                self._reset_writer()
                raise DiskFullError() from exc
            self._maybe_checkpoint()
            with self._cond:
                self._last = n
                self._cond.notify_all()
            return n

    def put(self, req_id: str, data: str, key: str) -> int:
        n = self._write(OP_PUT, req_id, key, data)
        assert n is not None  # puts never 404
        return n

    def remove(self, req_id: str, key: str) -> Optional[int]:
        return self._write(OP_REMOVE, req_id, key, "")

    # ---- reads -------------------------------------------------------

    def since(
        self, n: int, limit: int, wait_ms: int
    ) -> tuple[list[dict[str, Any]], int]:
        deadline = time.monotonic() + wait_ms / 1000.0
        with self._cond:
            if self._last > n:
                pass  # data already there, skip waiting
            elif self._last == n:
                if wait_ms > 0:
                    while self._last <= n and wait_ms > 0:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            break
                        self._cond.wait(remaining)
            else:  # n beyond the end of the feed
                raise ValueError("n above last")
        try:
            return self._read_changes(n, limit)
        except sqlite3.Error:
            # The thread's connection may hold a stale view (e.g. its WAL
            # snapshot predates a writer's reopen); retry once on a brand
            # new connection before giving up.
            self._local.conn = None
            return self._read_changes(n, limit)

    def _read_changes(self, n: int, limit: int) -> tuple[list[dict[str, Any]], int]:
        conn = self._reader()
        rows = conn.execute(
            "SELECT n, op, id, data FROM changes WHERE n > ? ORDER BY n LIMIT ?",
            (n, limit),
        ).fetchall()
        changes: list[dict[str, Any]] = []
        for rn, rop, rid, rdata in rows:
            item: dict[str, Any] = {
                "n": int(rn),
                "id": rid,
                "op": "put" if rop == OP_PUT else "remove",
            }
            if rop == OP_PUT:
                item["data"] = rdata
            changes.append(item)
        return changes, self.last


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 120
    feed: Feed  # set on the class by main()

    # ---- helpers -----------------------------------------------------

    def _json(self, code: int, obj: dict[str, Any]) -> None:
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _drain_body(self) -> None:
        """Consume an unread request body so the keep-alive stream stays sane."""
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            return
        try:
            length = min(int(raw_len), MAX_BODY)
        except ValueError:
            self.close_connection = True
            return
        if length > 0:
            self.rfile.read(length)

    def _read_body(self) -> Optional[bytes]:
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            return b""
        try:
            length = int(raw_len)
        except ValueError:
            return None
        if length < 0 or length > MAX_BODY:
            return None
        return self.rfile.read(length)

    def _parse_json_body(self) -> Optional[dict[str, Any]]:
        body = self._read_body()
        if body is None:
            self._json(413, {"error": "body too large"})
            self.close_connection = True
            return None
        try:
            obj = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._json(400, {"error": "bad json"})
            return None
        if not isinstance(obj, dict):
            self._json(400, {"error": "body must be an object"})
            return None
        return obj

    def log_message(self, fmt: str, *args: Any) -> None:  # silence logging
        pass

    # ---- routes ------------------------------------------------------

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path != "/since":
            if parsed.path in ("/put", "/remove"):
                self._json(405, {"error": "wrong method"})
            else:
                self._json(404, {"error": "not found"})
            return
        params = parse_qs(parsed.query, keep_blank_values=True)

        def one(name: str) -> Optional[str]:
            vals = params.get(name)
            if vals is None or len(vals) != 1:
                return None
            return vals[0]

        raw_n = one("n")
        if raw_n is None or not raw_n.lstrip("-").isdigit() or raw_n.lstrip("-") == "":
            self._json(400, {"error": "n required, integer"})
            return
        n = int(raw_n)
        if n < 0:
            self._json(400, {"error": "n must be >= 0"})
            return
        limit = DEFAULT_LIMIT
        raw_limit = one("limit")
        if raw_limit is not None:
            if not raw_limit.isdigit() or not (1 <= int(raw_limit) <= MAX_LIMIT):
                self._json(400, {"error": "limit out of range"})
                return
            limit = int(raw_limit)
        wait_ms = 0
        raw_wait = one("wait_ms")
        if raw_wait is not None:
            if not raw_wait.isdigit() or int(raw_wait) > MAX_WAIT_MS:
                self._json(400, {"error": "wait_ms out of range"})
                return
            wait_ms = int(raw_wait)

        try:
            changes, last = self.feed.since(n, limit, wait_ms)
        except ValueError:
            self._json(410, {"error": "n above last"})
            return
        except Exception:
            traceback.print_exc()
            self._json(500, {"error": "read failed"})
            return
        self._json(200, {"changes": changes, "last": last})

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/put":
            self._handle_put()
        elif parsed.path == "/remove":
            self._handle_remove()
        elif parsed.path == "/since":
            self._drain_body()
            self._json(405, {"error": "wrong method"})
        else:
            self._drain_body()
            self._json(404, {"error": "not found"})

    def _check_str(
        self, body: dict[str, Any], field: str, max_len: int
    ) -> Optional[str]:
        val = body.get(field)
        if not isinstance(val, str) or not (1 <= len(val) <= max_len):
            self._json(400, {"error": f"{field} invalid"})
            return None
        return val

    def _handle_put(self) -> None:
        body = self._parse_json_body()
        if body is None:
            return
        if not {"id", "data", "key"} <= set(body) or set(body) - {"id", "data", "key"}:
            self._json(400, {"error": "fields must be id, data, key"})
            return
        req_id = self._check_str(body, "id", MAX_ID_LEN)
        key = self._check_str(body, "key", MAX_KEY_LEN)
        data_val = body.get("data")
        if req_id is None or key is None:
            return
        if not isinstance(data_val, str):
            self._json(400, {"error": "data must be a string"})
            return
        if len(data_val) > MAX_DATA_LEN:
            self._json(413, {"error": "data too long"})
            return
        try:
            n = self.feed.put(req_id, data_val, key)
        except ConflictError:
            self._json(409, {"error": "key reused with a different request"})
            return
        except DiskFullError:
            self._json(507, {"error": "disk full"})
            return
        self._json(200, {"n": n})

    def _handle_remove(self) -> None:
        body = self._parse_json_body()
        if body is None:
            return
        if not {"id", "key"} <= set(body) or set(body) - {"id", "key"}:
            self._json(400, {"error": "fields must be id, key"})
            return
        req_id = self._check_str(body, "id", MAX_ID_LEN)
        key = self._check_str(body, "key", MAX_KEY_LEN)
        if req_id is None or key is None:
            return
        try:
            n = self.feed.remove(req_id, key)
        except ConflictError:
            self._json(409, {"error": "key reused with a different request"})
            return
        except DiskFullError:
            self._json(507, {"error": "disk full"})
            return
        if n is None:
            self._json(404, {"error": "id does not exist"})
            return
        self._json(200, {"n": n})

    def do_PUT(self) -> None:  # noqa: N802
        self._other_method()

    def do_DELETE(self) -> None:  # noqa: N802
        self._other_method()

    def do_PATCH(self) -> None:  # noqa: N802
        self._other_method()

    def do_HEAD(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        code = 405 if parsed.path in ("/put", "/remove", "/since") else 404
        self.send_response(code)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _other_method(self) -> None:
        self._drain_body()
        parsed = urlparse(self.path)
        if parsed.path in ("/put", "/remove", "/since"):
            self._json(405, {"error": "wrong method"})
        else:
            self._json(404, {"error": "not found"})


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 512


def main() -> None:
    # If the folder lives on a size-limited filesystem, writes past the limit
    # raise SIGXFSZ; ignore it so they surface as EFBIG errors (-> 507)
    # instead of killing the process.
    try:
        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
    except (AttributeError, ValueError, OSError):
        pass
    port = int(os.environ.get("PORT", "8080"))
    data_dir = os.environ.get("DATA_DIR", ".")
    os.makedirs(data_dir, exist_ok=True)
    feed = Feed(os.path.join(data_dir, "feed.db"))
    Handler.feed = feed
    server = Server(("127.0.0.1", port), Handler)
    server.serve_forever()


if __name__ == "__main__":
    main()
