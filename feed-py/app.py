"""Change feed: one ordered list of changes, replayable from a number.

Storage is one SQLite database inside $DATA_DIR (stdlib sqlite3, rollback
journal -- journal_mode=DELETE, synchronous=FULL): a commit's journal fsync
completes before the 200 is sent, so an acknowledged change is on the disk,
and after a commit the data lives in the single db file.  There are no
-wal/-shm side files: the reader opens the plain db read-only and works on
a full (even read-only) disk; a hot journal from a mid-commit crash is
replayed by opening read-write, which writes existing pages in place and
deletes the journal -- all operations a full disk can do.  Startup creates
no file and opens no connection (it only unlinks a stale -shm from a legacy
run; a call a full disk cannot fail), so the port binds in milliseconds.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import signal
import sqlite3
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional
from urllib.parse import parse_qs, urlparse

MAX_ID_LEN = 200
MAX_KEY_LEN = 200
MAX_DATA_LEN = 32768
MIN_FREE_BYTES = 1 << 19  # refuse writes below ~0.5 MB free on the volume
MAX_BODY_BYTES = 4 << 20  # body guard; a valid request never comes close
CACHE_KB = 256  # per-connection SQLite page cache, keeps RSS small

KNOWN_PATHS = ("/put", "/remove", "/since")


def _fp(op: str, id_: str, data: Optional[str]) -> str:
    """Fingerprint of the request part of a keyed call."""
    payload = op + "\x00" + id_ + "\x00" + (data if data is not None else "")
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


# queued write: op, id, data, fingerprint, key, result slot (filled once)
_Req = tuple[str, str, Optional[str], str, str, "list[tuple[int, dict[str, Any]]]"]


class Feed:
    """Durable append log of changes plus a durable idempotency-key map.

    Reads run on one persistent read-only connection on the plain db file
    (journal_mode=DELETE: after a commit everything lives in the single
    db file; no -wal/-shm exists for a full disk to choke on; a hot journal
    left by a mid-commit crash is replayed by the read-write fallback
    below, which needs only in-place writes and a delete -- both fine on a
    full disk).  One writer connection, serialised by a process-wide lock,
    opens lazily the first time a write passes the free-space pre-check,
    and is dropped after any failure so the next write reopens on a healthy
    disk.  __init__ creates no file and opens no connection, so startup can
    never fail, not even on a full disk.
    """

    def __init__(self, data_dir: str) -> None:
        self.data_dir = os.path.abspath(data_dir)
        try:
            os.makedirs(self.data_dir, exist_ok=True)
        except OSError:
            pass  # the folder is specified to exist; keep serving regardless
        self.dbpath = os.path.join(self.data_dir, "feed.db")
        # A -shm from a legacy WAL-mode run is pure cache, and rebuilding a
        # killed one needs writes a full disk cannot give.  Unlink it (no
        # allocation, succeeds when full).  Never -wal: it can hold durable
        # acknowledged data from such a run; the writer checkpoints it away.
        try:
            os.unlink(self.dbpath + "-shm")
        except OSError:
            pass
        self.cond = threading.Condition(threading.Lock())  # writes + wakeups
        self.queue: list[_Req] = []  # group-commit queue, guarded by cond
        self.committing = False  # a leader is draining the queue, under cond
        self.writer: Optional[sqlite3.Connection] = None  # opens lazily, under cond
        self.read_lock = threading.Lock()  # guards the shared reader conn
        self.reader: Optional[sqlite3.Connection] = None  # opens lazily, under read_lock

    # ---------- connections ----------

    def _open(self, read_only: bool) -> sqlite3.Connection:
        uri = Path(self.dbpath).as_uri()
        if read_only:
            uri += "?mode=ro"
        conn = sqlite3.connect(
            uri, uri=True, isolation_level=None, timeout=10.0, check_same_thread=False
        )
        conn.execute("PRAGMA busy_timeout=10000")
        conn.execute("PRAGMA cache_size=-%d" % CACHE_KB)
        conn.execute("PRAGMA temp_store=MEMORY")
        if not read_only:
            conn.execute("PRAGMA journal_mode=DELETE")  # side files only mid-commit
            conn.execute("PRAGMA synchronous=FULL")  # commit == on the disk
        return conn

    def _get_writer(self) -> sqlite3.Connection:
        """Writer connection, opened on demand.  Caller holds the cond lock,
        which both serialises writers and follows the free-space pre-check,
        so journal files are only ever created while the disk has room."""
        if self.writer is None:
            self.writer = self._open(read_only=False)
        return self.writer

    def _drop_writer(self) -> None:
        if self.writer is not None:
            try:
                self.writer.close()
            except sqlite3.Error:
                pass
            self.writer = None

    def _get_reader(self) -> Optional[sqlite3.Connection]:
        """Shared reader, opened on demand; caller holds read_lock."""
        if self.reader is None:
            try:
                self.reader = self._open(read_only=True)
            except sqlite3.Error:
                # A hot journal from a mid-commit crash cannot be replayed
                # read-only.  Open read-write: replay writes existing pages
                # in place and deletes the journal, which a full disk can
                # do; the connection is only ever used for reads after.
                try:
                    self.reader = self._open(read_only=False)
                except sqlite3.Error:
                    return None  # db file missing (disk too full to create)
        return self.reader

    def _drop_reader(self) -> None:
        """Caller holds read_lock."""
        if self.reader is not None:
            try:
                self.reader.close()
            except sqlite3.Error:
                pass
            self.reader = None

    # ---------- reads ----------

    def last_n(self, conn: sqlite3.Connection) -> int:
        row = conn.execute("SELECT v FROM meta WHERE k='last'").fetchone()
        return int(row[0]) if row is not None else 0

    def read_query(
        self, n: int, limit: int
    ) -> tuple[list[tuple[int, str, str, Optional[str]]], int]:
        """Snapshot read: changes above n (in order, <= limit) and the feed end.

        One persistent read-only connection on the plain db file serves
        every reader: queries serialise on a lock (each is microseconds),
        and a reopen is attempted once if the conn goes stale (e.g. schema
        created after the reader opened a fresh, empty db)."""
        with self.read_lock:
            for attempt in (0, 1):
                conn = self._get_reader()
                if conn is None:
                    return [], 0  # nothing stored yet
                try:
                    last = self.last_n(conn)
                    rows = conn.execute(
                        "SELECT n, id, op, data FROM changes WHERE n > ? ORDER BY n LIMIT ?",
                        (n, limit),
                    ).fetchall()
                    return (
                        [
                            (
                                int(r[0]),
                                str(r[1]),
                                str(r[2]),
                                None if r[3] is None else str(r[3]),
                            )
                            for r in rows
                        ],
                        last,
                    )
                except sqlite3.Error:
                    self._drop_reader()  # e.g. no schema yet: reopen once, then give up
                    if attempt == 0:
                        continue
        return [], 0

    # ---------- writes ----------

    def _is_space_error(self, exc: BaseException) -> bool:
        code = getattr(exc, "sqlite_errorcode", None)
        if isinstance(code, int) and (code & 0xFF) in (8, 10, 13, 14):
            # SQLITE_READONLY, SQLITE_IOERR, SQLITE_CANTOPEN, SQLITE_FULL
            return True
        errno = getattr(exc, "errno", None)
        if errno in (13, 28):  # EACCES / ENOSPC
            return True
        msg = str(exc).lower()
        return "readonly" in msg or "disk" in msg or "no space" in msg or "is full" in msg

    def _ensure_schema(self, conn: sqlite3.Connection) -> None:
        conn.execute("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v INTEGER NOT NULL)")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS changes ("
            "n INTEGER PRIMARY KEY, id TEXT NOT NULL, op TEXT NOT NULL, data TEXT)"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS keys ("
            "key TEXT PRIMARY KEY, op TEXT NOT NULL, fp TEXT NOT NULL, n INTEGER NOT NULL)"
        )
        conn.execute("CREATE TABLE IF NOT EXISTS ids (id TEXT PRIMARY KEY)")
        conn.execute("INSERT OR IGNORE INTO meta (k, v) VALUES ('last', 0)")

    def apply(self, op: str, id_: str, data: Optional[str], key: str) -> tuple[int, dict[str, Any]]:
        """Durably append one change, honouring the idempotency key.

        Group commit: the first caller of a burst becomes the leader and
        commits every request queued at snapshot time in one transaction,
        sharing the cost of the commit fsyncs; n is fixed inside the
        transaction, so a batch is all-or-nothing and numbers never gap.
        Followers park on the condition until their result slot is filled.
        The commit runs without the cond lock held, so followers queue up
        during it and form the next batch.

        Returns (http_status, body).  Statuses: 200, 404 (remove of unknown
        id, key not consumed), 409 (key reused with a different request),
        507 (disk full, nothing appended).
        """
        fp = _fp(op, id_, data)
        out: list[tuple[int, dict[str, Any]]] = []
        with self.cond:
            self.queue.append((op, id_, data, fp, key, out))
            if self.committing:
                while not out:  # a leader is running: it commits ours next
                    self.cond.wait()
                return out[0]
            self.committing = True
        while True:
            with self.cond:
                if not self.queue:
                    self.committing = False
                    self.cond.notify_all()  # late arrivals: elect a new leader
                    break
                batch = self.queue
                self.queue = []
            try:
                self._commit_batch(batch)
            except Exception:  # never strand followers: answer, keep leading
                for req in batch:
                    if not req[5]:
                        req[5].append((500, {}))
            with self.cond:
                self.cond.notify_all()  # this batch's followers + long-pollers
        return out[0]

    def _commit_batch(self, batch: list[_Req]) -> None:
        """Commit queued requests in one durable transaction.  Every
        request's result slot is filled exactly once, after the commit's
        fsync has returned (or on a definite failure that added nothing)."""
        def mark(status: int, body: dict[str, Any]) -> None:
            for req in batch:
                if not req[5]:
                    req[5].append((status, body))

        # Disk-full guard: answer 507 without touching the database, so
        # reads, long-polls and restarts keep working while it lasts.
        try:
            free = shutil.disk_usage(self.data_dir).free
        except OSError:
            free = 0
        if free < MIN_FREE_BYTES:
            mark(507, {})
            return
        # The writer opens only behind the pre-check above; after any
        # failure it is dropped, so the next write reopens on a disk
        # that has room again, without a restart.
        try:
            conn = self._get_writer()
            conn.execute("BEGIN IMMEDIATE")
            self._ensure_schema(conn)
            n = self.last_n(conn)
            for op, id_, data, fp, key, out in batch:
                row = conn.execute("SELECT op, fp, n FROM keys WHERE key = ?", (key,)).fetchone()
                if row is not None:
                    if row[0] == op and row[1] == fp:
                        out.append((200, {"n": int(row[2])}))  # replay of a durable answer
                    else:
                        out.append((409, {}))
                    continue
                if op == "remove":
                    exists = conn.execute("SELECT 1 FROM ids WHERE id = ?", (id_,)).fetchone()
                    if exists is None:
                        out.append((404, {}))  # a 404 keeps the key free
                        continue
                n += 1
                conn.execute(
                    "INSERT INTO changes (n, id, op, data) VALUES (?, ?, ?, ?)",
                    (n, id_, op, data),
                )
                conn.execute(
                    "INSERT INTO keys (key, op, fp, n) VALUES (?, ?, ?, ?)", (key, op, fp, n)
                )
                if op == "put":
                    conn.execute(
                        "INSERT INTO ids (id) VALUES (?) ON CONFLICT(id) DO NOTHING", (id_,)
                    )
                else:
                    conn.execute("DELETE FROM ids WHERE id = ?", (id_,))
                out.append((200, {"n": n}))
            if n > self.last_n(conn):
                conn.execute(
                    "INSERT INTO meta (k, v) VALUES ('last', ?) "
                    "ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                    (n,),
                )
            conn.execute("COMMIT")  # fsync'd (synchronous=FULL) before returning
            for req in batch:
                assert req[5]  # every request in a committed batch is answered
        except (sqlite3.OperationalError, sqlite3.DatabaseError, OSError) as exc:
            if self.writer is not None:
                try:
                    self.writer.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
            self._drop_writer()  # reopen fresh once space is back
            # A failed batch added nothing (rolled back): every unanswered
            # request is answered 507 on a disk-full error, 500 otherwise.
            mark(507 if self._is_space_error(exc) else 500, {})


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
            if self.command != "HEAD":  # HEAD answers carry headers only
                self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _chunk(self, b: bytes) -> None:
        self.wfile.write(("%X\r\n" % len(b)).encode("ascii"))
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
            self._chunk(('],"last":%d}' % last).encode("ascii"))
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
            length = int(self.headers.get("Content-Length") or "0")
        except (TypeError, ValueError):
            return
        if 0 < length <= MAX_BODY_BYTES:
            self.rfile.read(length)

    # ---------- endpoints ----------

    def _read_json_body(self) -> tuple[Optional[dict[str, Any]], Optional[tuple[int, dict[str, Any]]]]:
        """Return (body, None) or (None, (status, body)) for a malformed POST."""
        try:
            length = int(self.headers.get("Content-Length") or "")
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
        rows, last = self.feed.read_query(n, limit)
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
                    rows, last = self.feed.read_query(n, limit)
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
    signal.signal(signal.SIGTERM, lambda *_: os._exit(0))
    signal.signal(signal.SIGINT, lambda *_: os._exit(0))
    if hasattr(signal, "SIGPIPE"):
        signal.signal(signal.SIGPIPE, signal.SIG_IGN)
    if hasattr(signal, "SIGXFSZ"):
        # RLIMIT_FSIZE exceeded (the disk-full stand-in in the tests): let
        # write() return EFBIG, which maps to 507, instead of dying.
        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
    feed = Feed(data_dir)  # opens no connection and writes nothing
    Handler.feed = feed
    srv = FeedServer(("127.0.0.1", port), Handler)
    srv.serve_forever()


if __name__ == "__main__":
    main()
