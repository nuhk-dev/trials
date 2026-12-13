"""Change feed: one ordered list of changes, replayable from a number.

Storage is a SQLite database inside $DATA_DIR (WAL mode, synchronous=FULL), so
a committed change is on the disk before the 200 is sent and numbers can never
gap across a crash.  All requests are served from the Python standard
library only.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import signal
import socket
import sqlite3
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Optional
from urllib.parse import parse_qs, urlparse

MAX_ID_LEN = 200
MAX_KEY_LEN = 200
MAX_DATA_LEN = 32768
MIN_FREE_BYTES = 1 << 19  # refuse writes below ~0.5 MB free on the volume
MAX_BODY_BYTES = 4 << 20  # body guard; a valid request never comes close
READER_CACHE_KB = 256  # per-connection SQLite page cache, keeps RSS small

KNOWN_PATHS = ("/put", "/remove", "/since")


def _fp(op: str, id_: str, data: Optional[str]) -> str:
    """Fingerprint of the request part of a keyed call."""
    payload = op + "\x00" + id_ + "\x00" + (data if data is not None else "")
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class Feed:
    """The feed: durable append log of changes plus a durable key map."""

    def __init__(self, data_dir: str) -> None:
        self.data_dir = data_dir
        os.makedirs(data_dir, exist_ok=True)
        self.lock = threading.Lock()  # serialises write transactions
        self.cond = threading.Condition(self.lock)  # long-poll wakeups
        self.dbpath = os.path.join(data_dir, "feed.db")
        self.writer = self._connect(check_same_thread=False)
        self._init_schema()

    # ---------- storage ----------

    def _connect(self, check_same_thread: bool = True) -> sqlite3.Connection:
        conn = sqlite3.connect(
            self.dbpath,
            isolation_level=None,  # explicit BEGIN/COMMIT
            timeout=10.0,
            check_same_thread=check_same_thread,
        )
        conn.execute("PRAGMA busy_timeout=10000")
        conn.execute("PRAGMA cache_size=-%d" % READER_CACHE_KB)
        conn.execute("PRAGMA temp_store=MEMORY")
        return conn

    def _init_schema(self) -> None:
        cur = self.writer
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA synchronous=FULL")  # commit == on the disk
        cur.execute("PRAGMA wal_autocheckpoint=1000")
        cur.execute("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v INTEGER NOT NULL)")
        cur.execute(
            "CREATE TABLE IF NOT EXISTS changes ("
            "n INTEGER PRIMARY KEY, id TEXT NOT NULL, op TEXT NOT NULL, data TEXT)"
        )
        cur.execute(
            "CREATE TABLE IF NOT EXISTS keys ("
            "key TEXT PRIMARY KEY, op TEXT NOT NULL, fp TEXT NOT NULL, n INTEGER NOT NULL)"
        )
        cur.execute("CREATE TABLE IF NOT EXISTS ids (id TEXT PRIMARY KEY)")
        cur.execute("INSERT OR IGNORE INTO meta (k, v) VALUES ('last', 0)")

    def last_n(self, conn: sqlite3.Connection) -> int:
        row = conn.execute("SELECT v FROM meta WHERE k='last'").fetchone()
        return int(row[0]) if row is not None else 0

    def read_query(self, n: int, limit: int) -> tuple[list[tuple[int, str, str, Optional[str]]], int]:
        """Snapshot read: changes above n (in order, <= limit) and the feed end."""
        conn = self._connect()
        try:
            last = self.last_n(conn)
            rows = conn.execute(
                "SELECT n, id, op, data FROM changes WHERE n > ? ORDER BY n LIMIT ?",
                (n, limit),
            ).fetchall()
            return [(int(r[0]), r[1], r[2], r[3]) for r in rows], last
        finally:
            conn.close()

    # ---------- writes ----------

    def _is_space_error(self, exc: BaseException) -> bool:
        code = getattr(exc, "sqlite_errorcode", None)
        if isinstance(code, int) and (code & 0xFF) in (8, 10, 13, 14):
            # SQLITE_READONLY, SQLITE_IOERR, SQLITE_FULL, SQLITE_CANTOPEN
            return True
        errno = getattr(exc, "errno", None)
        if errno == 28:  # ENOSPC
            return True
        msg = str(exc).lower()
        return "disk" in msg or "no space" in msg or "is full" in msg

    def apply(self, op: str, id_: str, data: Optional[str], key: str) -> tuple[int, dict[str, Any]]:
        """Durably append one change, honouring the idempotency key.

        Returns (http_status, body).  Statuses: 200, 404 (remove of unknown
        id, key not consumed), 409 (key reused with a different request),
        507 (disk full, nothing appended).
        """
        fp = _fp(op, id_, data)
        with self.lock:
            c = self.writer
            # Disk-full guard: answer 507 without touching the database, so
            # reads, long-polls and restarts keep working while it lasts.
            try:
                free = shutil.disk_usage(self.data_dir).free
            except OSError:
                free = 0
            if free < MIN_FREE_BYTES:
                return (507, {})
            try:
                c.execute("BEGIN IMMEDIATE")
                row = c.execute("SELECT op, fp, n FROM keys WHERE key = ?", (key,)).fetchone()
                if row is not None:
                    c.execute("COMMIT")
                    if row[0] == op and row[1] == fp:
                        return (200, {"n": int(row[2])})  # replay of a durable answer
                    return (409, {})
                if op == "remove":
                    exists = c.execute("SELECT 1 FROM ids WHERE id = ?", (id_,)).fetchone()
                    if exists is None:
                        c.execute("COMMIT")  # key stays free
                        return (404, {})
                n = self.last_n(c) + 1
                c.execute(
                    "INSERT INTO changes (n, id, op, data) VALUES (?, ?, ?, ?)",
                    (n, id_, op, data),
                )
                c.execute("INSERT INTO keys (key, op, fp, n) VALUES (?, ?, ?, ?)", (key, op, fp, n))
                if op == "put":
                    c.execute("INSERT INTO ids (id) VALUES (?) ON CONFLICT(id) DO NOTHING", (id_,))
                else:
                    c.execute("DELETE FROM ids WHERE id = ?", (id_,))
                c.execute(
                    "INSERT INTO meta (k, v) VALUES ('last', ?) "
                    "ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                    (n,),
                )
                c.execute("COMMIT")  # fsync'd (synchronous=FULL) before returning
            except (sqlite3.OperationalError, sqlite3.DatabaseError, OSError) as exc:
                try:
                    c.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                if self._is_space_error(exc):
                    return (507, {})
                raise
            self.cond.notify_all()
            return (200, {"n": n})


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "feedpy"
    feed: Feed  # set on the class before serving

    def log_message(self, fmt: str, *args: Any) -> None:
        pass  # keep stdout/stderr clean; nothing is written outside DATA_DIR

    # ---------- response helpers ----------

    def _send_json(self, code: int, body: dict[str, Any]) -> None:
        payload = json.dumps(body).encode("utf-8")
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _chunk(self, b: bytes) -> None:
        self.wfile.write(b"%X\r\n" % len(b))
        self.wfile.write(b)
        self.wfile.write(b"\r\n")

    def _stream_since(self, rows: list[tuple[int, str, str, Optional[str]]], last: int) -> None:
        """Stream the /since answer in chunks: memory stays O(one row)."""
        try:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            self._chunk(b'{"changes":[')
            for i, (n, id_, op, data) in enumerate(rows):
                obj: dict[str, Any] = {"n": n, "id": id_, "op": op}
                if op == "put":
                    obj["data"] = data
                piece = ("," if i else "") + json.dumps(obj, ensure_ascii=False)
                self._chunk(piece.encode("utf-8"))
            self._chunk(b'],"last":%d}' % last)
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            pass

    # ---------- routing ----------

    def do_GET(self) -> None:
        self._route()

    def do_POST(self) -> None:
        self._route()

    def do_HEAD(self) -> None:
        self._route()

    def do_PUT(self) -> None:
        self._route()

    def do_DELETE(self) -> None:
        self._route()

    def do_PATCH(self) -> None:
        self._route()

    def do_OPTIONS(self) -> None:
        self._route()

    def _route(self) -> None:
        path = urlparse(self.path).path
        if self.command == "GET" and path == "/since":
            self._since()
            return
        if self.command == "POST" and path in ("/put", "/remove"):
            self._write(path)
            return
        if path in KNOWN_PATHS:
            self._drain_body()  # don't leave an unread body on a keep-alive socket
            self._send_json(405, {})  # right path, wrong method
        else:
            self._send_json(404, {})  # unknown path

    def _drain_body(self) -> None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except (TypeError, ValueError):
            return
        if 0 < length <= MAX_BODY_BYTES:
            self.rfile.read(length)

    # ---------- endpoints ----------

    def _read_json_body(self) -> tuple[Optional[dict[str, Any]], Optional[tuple[int, dict[str, Any]]]]:
        """Return (body, None) or (None, (status, body)) for a malformed POST."""
        try:
            length = int(self.headers.get("Content-Length", ""))
        except (TypeError, ValueError):
            return None, (400, {})
        if length < 0:
            return None, (400, {})
        if length > MAX_BODY_BYTES:
            self.close_connection = True  # cannot drain safely; close the socket
            return None, (413, {})
        raw = self.rfile.read(length)
        try:
            obj = json.loads(raw)
        except (ValueError, UnicodeDecodeError):
            return None, (400, {})
        if not isinstance(obj, dict):
            return None, (400, {})
        return obj, None

    @staticmethod
    def _bad_str(obj: dict[str, Any], name: str, max_len: int) -> Optional[tuple[int, dict[str, Any]]]:
        v = obj.get(name)
        if not isinstance(v, str) or not (1 <= len(v) <= max_len):
            return (400, {})
        return None

    def _write(self, path: str) -> None:
        obj, err = self._read_json_body()
        if err is not None:
            self._send_json(err[0], err[1])
            return
        assert obj is not None
        allowed = {"id", "data", "key"} if path == "/put" else {"id", "key"}
        if set(obj) - allowed:  # unknown fields are malformed
            self._send_json(400, {})
            return
        id_err = self._bad_str(obj, "id", MAX_ID_LEN)
        key_err = self._bad_str(obj, "key", MAX_KEY_LEN)
        if id_err is not None or key_err is not None:
            self._send_json(400, {})
            return
        id_ = obj["id"]
        key = obj["key"]
        if path == "/put":
            data = obj.get("data")
            if not isinstance(data, str):
                self._send_json(400, {})
                return
            if len(data) > MAX_DATA_LEN:
                self._send_json(413, {})
                return
            op, payload = "put", data
        else:
            op, payload = "remove", None
        try:
            status, body = self.feed.apply(op, id_, payload, key)
        except Exception:
            self._send_json(500, {})
            return
        self._send_json(status, body)

    def _int_param(
        self, qs: dict[str, list[str]], name: str, default: Optional[int], lo: int, hi: int
    ) -> tuple[Optional[int], bool]:
        """Parse one optional integer query parameter; ok=False => malformed."""
        vals = qs.get(name)
        if vals is None:
            return default, True
        try:
            x = int(vals[0])
        except ValueError:
            return None, False
        if x < lo or x > hi:
            return None, False
        return x, True

    def _since(self) -> None:
        qs = parse_qs(urlparse(self.path).query, keep_blank_values=True)
        n, ok = self._int_param(qs, "n", None, 0, 1 << 62)
        limit, ok2 = self._int_param(qs, "limit", 100, 1, 1000)
        wait_ms, ok3 = self._int_param(qs, "wait_ms", 0, 0, 30000)
        if not (ok and ok2 and ok3) or n is None:
            self._send_json(400, {})  # n required; limit/wait_ms out of range
            return
        assert limit is not None and wait_ms is not None
        try:
            rows, last = self.feed.read_query(n, limit)
        except sqlite3.Error:
            self._send_json(500, {})
            return
        if n > last:
            self._send_json(410, {})  # asked past the end, at once
            return
        if not rows and wait_ms > 0:
            # Long-poll: sleep on the commit condition, re-check on wakeups.
            # The reader holds no resources while waiting.
            deadline = time.monotonic() + wait_ms / 1000.0
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    break
                with self.feed.cond:
                    try:
                        rows, last = self.feed.read_query(n, limit)
                    except sqlite3.Error:
                        break
                    if rows:
                        break
                    self.feed.cond.wait(min(remaining, 1.0))
        self._stream_since(rows, last)


class FeedServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 256  # accept backlog: 150 idle readers must fit


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    data_dir = os.environ.get("DATA_DIR", ".")
    feed = Feed(data_dir)
    Handler.feed = feed
    srv = FeedServer(("127.0.0.1", port), Handler)
    signal.signal(signal.SIGTERM, lambda *_: os._exit(0))
    signal.signal(signal.SIGINT, lambda *_: os._exit(0))
    signal.signal(signal.SIGPIPE, signal.SIG_IGN)
    srv.serve_forever()


if __name__ == "__main__":
    main()
