from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import errno
import hashlib
import json
import os
import queue
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Iterator
from urllib.parse import parse_qs, urlsplit

HOST = "127.0.0.1"
DB_FILENAME = "feed.sqlite3"

MAX_ID_CHARS = 200
MAX_KEY_CHARS = 200
MAX_DATA_CHARS = 32768
MAX_BODY_BYTES = 1_048_576
MAX_BATCH = 128
BATCH_WINDOW_SECONDS = 0.002
ROW_BATCH = 2
CHECKPOINT_INTERVAL_SECONDS = 1.0

READER_CACHE_KIB = 128
WRITER_CACHE_KIB = 4096
BUSY_TIMEOUT_MS = 30_000


class HTTPProblem(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


@dataclass
class Pending:
    op: str
    id_text: str
    id_bytes: bytes
    data: str | None
    key_bytes: bytes
    request_hash: bytes
    event: threading.Event = field(default_factory=threading.Event)
    status: int = 500
    n: int = 0


def request_fingerprint(op: str, id_bytes: bytes, data: str | None) -> bytes:
    """Hash exactly the semantic request, with length prefixes to avoid ambiguity."""
    digest = hashlib.sha256()
    digest.update(op.encode("ascii"))
    digest.update(b"\x00")
    digest.update(len(id_bytes).to_bytes(8, "big"))
    digest.update(id_bytes)
    if op == "put":
        assert data is not None
        data_bytes = data.encode("utf-8")
        digest.update(len(data_bytes).to_bytes(8, "big"))
        digest.update(data_bytes)
    return digest.digest()


def fsync_directory(path: str) -> None:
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


def is_disk_full(exc: BaseException) -> bool:
    code = getattr(exc, "sqlite_errorcode", None)
    if isinstance(code, int):
        base = code & 0xFF
        if base == getattr(sqlite3, "SQLITE_FULL", 13):
            return True
        if base == getattr(sqlite3, "SQLITE_IOERR", 10):
            return True
    if isinstance(exc, OSError) and getattr(exc, "errno", None) == errno.ENOSPC:
        return True
    text = str(exc).lower()
    return (
        "database or disk is full" in text
        or "disk is full" in text
        or "no space left" in text
        or "disk i/o error" in text
    )


class FeedStore:
    def __init__(self, db_path: str) -> None:
        self._db_path = db_path
        self._queue: queue.Queue[Pending] = queue.Queue()
        self._cond = threading.Condition()
        self._last_n = 0
        self._last_checkpoint = time.monotonic()
        self._conn = self._open_writer()
        self._ensure_schema()
        fsync_directory(os.path.dirname(self._db_path) or ".")
        self._last_n = self._read_last_n()
        self._thread = threading.Thread(
            target=self._writer_loop, name="feed-writer", daemon=True
        )
        self._thread.start()

    @property
    def db_path(self) -> str:
        return self._db_path

    def _open_writer(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            self._db_path,
            timeout=BUSY_TIMEOUT_MS / 1000.0,
            isolation_level=None,
            check_same_thread=False,
        )
        try:
            conn.execute("PRAGMA journal_mode=WAL")
        except sqlite3.Error:
            pass
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("PRAGMA fullfsync=ON")
        conn.execute("PRAGMA checkpoint_fullfsync=ON")
        conn.execute("PRAGMA temp_store=MEMORY")
        conn.execute(f"PRAGMA cache_size=-{WRITER_CACHE_KIB}")
        conn.execute("PRAGMA mmap_size=0")
        conn.execute(f"PRAGMA busy_timeout={BUSY_TIMEOUT_MS}")
        conn.execute("PRAGMA wal_autocheckpoint=0")
        conn.execute("PRAGMA journal_size_limit=16777216")
        return conn

    def _ensure_schema(self) -> None:
        names = {
            str(row[0])
            for row in self._conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        if {"changes", "current", "keys"} <= names:
            return

        self._conn.execute("BEGIN IMMEDIATE")
        try:
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS changes ("
                "n INTEGER PRIMARY KEY, "
                "op TEXT NOT NULL, "
                "id TEXT NOT NULL, "
                "data TEXT)"
            )
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS current ("
                "id BLOB PRIMARY KEY) WITHOUT ROWID"
            )
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS keys ("
                "k BLOB PRIMARY KEY, "
                "request_hash BLOB NOT NULL, "
                "n INTEGER NOT NULL) WITHOUT ROWID"
            )
            self._conn.execute("COMMIT")
        except BaseException:
            try:
                self._conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise

    def _read_last_n(self) -> int:
        row = self._conn.execute(
            "SELECT COALESCE(MAX(n), 0) FROM changes"
        ).fetchone()
        return 0 if row is None else int(row[0])

    def submit(
        self, op: str, id_text: str, data: str | None, key_text: str
    ) -> tuple[int, int]:
        id_bytes = id_text.encode("utf-8")
        key_bytes = key_text.encode("utf-8")
        pending = Pending(
            op=op,
            id_text=id_text,
            id_bytes=id_bytes,
            data=data,
            key_bytes=key_bytes,
            request_hash=request_fingerprint(op, id_bytes, data),
        )
        self._queue.put(pending)
        if not pending.event.wait(300.0):
            return 500, 0
        return pending.status, pending.n

    def wait_and_get_last(self, n: int, wait_ms: int) -> int:
        with self._cond:
            last = self._last_n
            if n > last or wait_ms <= 0 or last > n:
                return last
            deadline = time.monotonic() + (wait_ms / 1000.0)
            while self._last_n <= n:
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    break
                self._cond.wait(remaining)
            return self._last_n

    def _writer_loop(self) -> None:
        while True:
            first = self._queue.get()
            batch = [first]
            deadline = time.monotonic() + BATCH_WINDOW_SECONDS
            while len(batch) < MAX_BATCH:
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    break
                try:
                    item = self._queue.get(timeout=remaining)
                except queue.Empty:
                    break
                batch.append(item)
            try:
                self._process_batch(batch)
            except Exception:
                for pending in batch:
                    if not pending.event.is_set():
                        pending.status = 500
                        pending.n = 0
                        pending.event.set()
            self._maybe_checkpoint()

    def _process_batch(self, batch: list[Pending]) -> None:
        last = self._last_n
        wrote = False
        try:
            self._conn.execute("BEGIN IMMEDIATE")
            row = self._conn.execute(
                "SELECT COALESCE(MAX(n), 0) FROM changes"
            ).fetchone()
            last = 0 if row is None else int(row[0])

            for pending in batch:
                key_row = self._conn.execute(
                    "SELECT request_hash, n FROM keys WHERE k = ?",
                    (pending.key_bytes,),
                ).fetchone()
                if key_row is not None:
                    if bytes(key_row[0]) == pending.request_hash:
                        pending.status = 200
                        pending.n = int(key_row[1])
                    else:
                        pending.status = 409
                        pending.n = 0
                    continue

                if pending.op == "put":
                    last += 1
                    self._conn.execute(
                        "INSERT INTO changes(n, op, id, data) VALUES(?, ?, ?, ?)",
                        (last, "put", pending.id_text, pending.data),
                    )
                    self._conn.execute(
                        "INSERT INTO current(id) VALUES(?) "
                        "ON CONFLICT(id) DO NOTHING",
                        (pending.id_bytes,),
                    )
                    self._conn.execute(
                        "INSERT INTO keys(k, request_hash, n) VALUES(?, ?, ?)",
                        (pending.key_bytes, pending.request_hash, last),
                    )
                    pending.status = 200
                    pending.n = last
                    wrote = True
                else:
                    cursor = self._conn.execute(
                        "DELETE FROM current WHERE id = ?", (pending.id_bytes,)
                    )
                    if cursor.rowcount == 0:
                        pending.status = 404
                        pending.n = 0
                    else:
                        last += 1
                        self._conn.execute(
                            "INSERT INTO changes(n, op, id, data) "
                            "VALUES(?, ?, ?, NULL)",
                            (last, "remove", pending.id_text),
                        )
                        self._conn.execute(
                            "INSERT INTO keys(k, request_hash, n) VALUES(?, ?, ?)",
                            (pending.key_bytes, pending.request_hash, last),
                        )
                        pending.status = 200
                        pending.n = last
                        wrote = True

            if wrote:
                # Publishing under the condition makes the committed maximum
                # visible to readers atomically with the commit itself.
                with self._cond:
                    self._conn.execute("COMMIT")
                    self._last_n = last
                    self._cond.notify_all()
            else:
                self._conn.execute("ROLLBACK")
        except Exception as exc:
            self._rollback_quietly()
            self._resolve_after_failure(batch, is_disk_full(exc))
        finally:
            for pending in batch:
                pending.event.set()

    def _rollback_quietly(self) -> None:
        try:
            self._conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        try:
            in_transaction = self._conn.in_transaction
        except sqlite3.Error:
            in_transaction = True
        if in_transaction:
            try:
                self._conn.close()
            except sqlite3.Error:
                pass
            try:
                self._conn = self._open_writer()
            except sqlite3.Error:
                pass

    def _resolve_after_failure(self, batch: list[Pending], full: bool) -> None:
        failure_status = 507 if full else 500
        seen_last = self._last_n
        for pending in batch:
            try:
                key_row = self._conn.execute(
                    "SELECT request_hash, n FROM keys WHERE k = ?",
                    (pending.key_bytes,),
                ).fetchone()
                if key_row is not None:
                    key_n = int(key_row[1])
                    if key_n > seen_last:
                        seen_last = key_n
                    if bytes(key_row[0]) == pending.request_hash:
                        pending.status = 200
                        pending.n = key_n
                    else:
                        pending.status = 409
                        pending.n = 0
                    continue

                if pending.op == "remove":
                    exists = self._conn.execute(
                        "SELECT 1 FROM current WHERE id = ?",
                        (pending.id_bytes,),
                    ).fetchone()
                    if exists is None:
                        pending.status = 404
                        pending.n = 0
                        continue

                pending.status = failure_status
                pending.n = 0
            except Exception:
                pending.status = failure_status
                pending.n = 0
        if seen_last > self._last_n:
            # A commit can be durable even if SQLite reported an error while
            # finishing it; make that durable maximum visible to readers.
            with self._cond:
                if seen_last > self._last_n:
                    self._last_n = seen_last
                    self._cond.notify_all()

    def _maybe_checkpoint(self) -> None:
        now = time.monotonic()
        if now - self._last_checkpoint < CHECKPOINT_INTERVAL_SECONDS:
            return
        self._last_checkpoint = now
        try:
            self._conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
        except sqlite3.Error:
            pass


class ReaderConnections:
    def __init__(self, db_path: str) -> None:
        self._db_path = db_path
        self._local = threading.local()

    def get(self) -> sqlite3.Connection:
        conn: sqlite3.Connection | None = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(
                self._db_path,
                timeout=BUSY_TIMEOUT_MS / 1000.0,
                isolation_level=None,
            )
            conn.execute("PRAGMA query_only=ON")
            conn.execute("PRAGMA temp_store=MEMORY")
            conn.execute(f"PRAGMA cache_size=-{READER_CACHE_KIB}")
            conn.execute("PRAGMA mmap_size=0")
            conn.execute(f"PRAGMA busy_timeout={BUSY_TIMEOUT_MS}")
            self._local.conn = conn
        return conn


def iter_changes(
    conn: sqlite3.Connection, n: int, last: int, limit: int
) -> Iterator[tuple[int, str, str, str | None]]:
    cursor_n = n
    remaining = limit
    while remaining > 0:
        take = ROW_BATCH if remaining > ROW_BATCH else remaining
        rows = conn.execute(
            "SELECT n, op, id, data FROM changes "
            "WHERE n > ? AND n <= ? ORDER BY n LIMIT ?",
            (cursor_n, last, take),
        ).fetchall()
        if not rows:
            return
        for row in rows:
            data: str | None = None if row[3] is None else str(row[3])
            yield (int(row[0]), str(row[1]), str(row[2]), data)
        cursor_n = int(rows[-1][0])
        remaining -= len(rows)
        if len(rows) < take:
            return


def no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate json key")
        result[key] = value
    return result


def reject_constant(value: str) -> object:
    raise ValueError(f"invalid json constant: {value}")


def parse_json_object(body: bytes) -> dict[str, object]:
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HTTPProblem(400, "body is not utf-8") from exc
    try:
        value = json.loads(
            text,
            object_pairs_hook=no_duplicate_keys,
            parse_constant=reject_constant,
        )
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise HTTPProblem(400, "invalid json") from exc
    if not isinstance(value, dict):
        raise HTTPProblem(400, "json object required")
    return value


def require_string(value: object, name: str, max_chars: int) -> str:
    if not isinstance(value, str):
        raise HTTPProblem(400, f"{name} must be a string")
    if value == "":
        raise HTTPProblem(400, f"{name} must not be empty")
    if len(value) > max_chars:
        raise HTTPProblem(400, f"{name} is too long")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise HTTPProblem(400, f"{name} is not valid unicode") from exc
    return value


def require_data(value: object) -> str:
    if not isinstance(value, str):
        raise HTTPProblem(400, "data must be a string")
    if len(value) > MAX_DATA_CHARS:
        raise HTTPProblem(413, "data is too long")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise HTTPProblem(400, "data is not valid unicode") from exc
    return value


def parse_query_int(
    value: str, name: str, minimum: int, maximum: int | None
) -> int:
    if value == "" or not value.isascii() or not value.isdigit():
        raise HTTPProblem(400, f"{name} must be a whole number")
    digits = value.lstrip("0") or "0"
    if maximum is None:
        if len(digits) > 19:
            return 10**30
        return int(digits)
    if len(digits) > 12:
        raise HTTPProblem(400, f"{name} is out of range")
    number = int(digits)
    if number < minimum or number > maximum:
        raise HTTPProblem(400, f"{name} is out of range")
    return number


class FeedServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 1024

    def __init__(
        self,
        server_address: tuple[str, int],
        handler: type[BaseHTTPRequestHandler],
        store: FeedStore,
    ) -> None:
        self.store = store
        self.readers = ReaderConnections(store.db_path)
        super().__init__(server_address, handler)


class FeedHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "Feed/1.0"
    sys_version = ""
    timeout = 60.0
    disable_nagle_algorithm = True

    def __getattr__(self, name: str) -> Any:
        if name.startswith("do_"):
            return self._dispatch
        raise AttributeError(name)

    def log_message(self, format: str, *args: object) -> None:
        return

    @property
    def store(self) -> FeedStore:
        server = self.server
        if not isinstance(server, FeedServer):
            raise RuntimeError("wrong server type")
        return server.store

    @property
    def readers(self) -> ReaderConnections:
        server = self.server
        if not isinstance(server, FeedServer):
            raise RuntimeError("wrong server type")
        return server.readers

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

    def do_HEAD(self) -> None:
        self._dispatch()

    def do_OPTIONS(self) -> None:
        self._dispatch()

    def do_TRACE(self) -> None:
        self._dispatch()

    def do_CONNECT(self) -> None:
        self._dispatch()

    def _dispatch(self) -> None:
        self._sent = False
        try:
            try:
                parsed = urlsplit(self.path)
            except ValueError as exc:
                raise HTTPProblem(400, "bad request target") from exc
            path = parsed.path
            if path == "/since":
                if self.command != "GET":
                    self.close_connection = True
                    self._send_error(405, "method not allowed", "GET")
                    return
                self._handle_since(parsed.query)
                return
            if path == "/put" or path == "/remove":
                if self.command != "POST":
                    self.close_connection = True
                    self._send_error(405, "method not allowed", "POST")
                    return
                if parsed.query:
                    raise HTTPProblem(400, "query is not allowed")
                self._handle_change(path, self._read_json_body())
                return
            self.close_connection = True
            self._send_error(404, "not found")
        except HTTPProblem as exc:
            self.close_connection = True
            if not self._sent:
                try:
                    self._send_error(exc.status, exc.message)
                except (BrokenPipeError, ConnectionResetError, TimeoutError):
                    self.close_connection = True
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            self.close_connection = True
        except Exception:
            self.close_connection = True
            if not self._sent:
                try:
                    self._send_error(500, "internal error")
                except (BrokenPipeError, ConnectionResetError, TimeoutError):
                    pass

    def _read_json_body(self) -> dict[str, object]:
        if self.headers.get("Transfer-Encoding") is not None:
            self.close_connection = True
            raise HTTPProblem(400, "transfer encoding is not supported")
        lengths = self.headers.get_all("Content-Length")
        if lengths is None or len(lengths) != 1:
            raise HTTPProblem(400, "content-length is required")
        raw = lengths[0].strip()
        if raw == "" or not raw.isascii() or not raw.isdigit():
            raise HTTPProblem(400, "bad content-length")
        digits = raw.lstrip("0") or "0"
        if len(digits) > 10:
            self.close_connection = True
            raise HTTPProblem(413, "body is too large")
        length = int(digits)
        if length > MAX_BODY_BYTES:
            self.close_connection = True
            raise HTTPProblem(413, "body is too large")
        body = self.rfile.read(length)
        if len(body) != length:
            raise HTTPProblem(400, "short body")
        return parse_json_object(body)

    def _handle_change(self, path: str, obj: dict[str, object]) -> None:
        if path == "/put":
            if set(obj.keys()) != {"id", "data", "key"}:
                raise HTTPProblem(400, "expected id, data and key")
            id_text = require_string(obj["id"], "id", MAX_ID_CHARS)
            key_text = require_string(obj["key"], "key", MAX_KEY_CHARS)
            data: str | None = require_data(obj["data"])
            op = "put"
        else:
            if set(obj.keys()) != {"id", "key"}:
                raise HTTPProblem(400, "expected id and key")
            id_text = require_string(obj["id"], "id", MAX_ID_CHARS)
            key_text = require_string(obj["key"], "key", MAX_KEY_CHARS)
            data = None
            op = "remove"

        status, n = self.store.submit(op, id_text, data, key_text)
        if status == 200:
            self._send_json(200, {"n": n})
        elif status == 404:
            self._send_json(404, {"error": "not found"})
        elif status == 409:
            self._send_json(409, {"error": "conflict"})
        elif status == 507:
            self._send_json(507, {"error": "insufficient storage"})
        else:
            self._send_json(500, {"error": "internal error"})

    def _handle_since(self, query: str) -> None:
        try:
            params = parse_qs(
                query,
                keep_blank_values=True,
                strict_parsing=False,
                max_num_fields=16,
            )
        except ValueError as exc:
            raise HTTPProblem(400, "bad query") from exc

        allowed = {"n", "limit", "wait_ms"}
        for key, values in params.items():
            if key not in allowed or len(values) != 1:
                raise HTTPProblem(400, "bad query")
        if "n" not in params:
            raise HTTPProblem(400, "n is required")

        n = parse_query_int(params["n"][0], "n", 0, None)
        limit = 100
        if "limit" in params:
            limit = parse_query_int(params["limit"][0], "limit", 1, 1000)
        wait_ms = 0
        if "wait_ms" in params:
            wait_ms = parse_query_int(
                params["wait_ms"][0], "wait_ms", 0, 30000
            )

        last = self.store.wait_and_get_last(n, wait_ms)
        if n > last:
            # Check committed storage as well: a commit can be durable even
            # if SQLite reported an error while finishing it.
            db_last = self._read_committed_last()
            if db_last is None:
                self._send_json(500, {"error": "internal error"})
                return
            if n > db_last:
                self._send_json(410, {"error": "gone"})
                return
            last = db_last
        self._send_since(n, limit, last)

    def _read_committed_last(self) -> int | None:
        try:
            conn = self.readers.get()
            row = conn.execute(
                "SELECT COALESCE(MAX(n), 0) FROM changes"
            ).fetchone()
            return 0 if row is None else int(row[0])
        except Exception:
            return None

    def _send_since(self, n: int, limit: int, last: int) -> None:
        conn = self.readers.get()
        chunked = self.request_version == "HTTP/1.1"

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        if chunked:
            self.send_header("Transfer-Encoding", "chunked")
            if self.close_connection:
                self.send_header("Connection", "close")
        else:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        self._sent = True

        wfile = self.wfile

        def emit(data: bytes) -> None:
            if not data:
                return
            if chunked:
                wfile.write(format(len(data), "X").encode("ascii"))
                wfile.write(b"\r\n")
                wfile.write(data)
                wfile.write(b"\r\n")
            else:
                wfile.write(data)

        try:
            emit(b'{"changes":[')
            first = True
            for change_n, op, id_text, data in iter_changes(
                conn, n, last, limit
            ):
                item: dict[str, object] = {
                    "n": change_n,
                    "id": id_text,
                    "op": op,
                }
                if op == "put":
                    item["data"] = "" if data is None else data
                encoded = json.dumps(
                    item, separators=(",", ":"), ensure_ascii=False
                ).encode("utf-8")
                if not first:
                    emit(b",")
                emit(encoded)
                first = False
            emit(b'],"last":' + str(last).encode("ascii") + b"}")
            if chunked:
                wfile.write(b"0\r\n\r\n")
            wfile.flush()
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            self.close_connection = True

    def _send_error(
        self, status: int, message: str, allow: str | None = None
    ) -> None:
        self._send_json(status, {"error": message}, allow)

    def _send_json(
        self, status: int, obj: dict[str, object], allow: str | None = None
    ) -> None:
        body = json.dumps(
            obj, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if self.close_connection:
            self.send_header("Connection", "close")
        if allow is not None:
            self.send_header("Allow", allow)
        self.end_headers()
        self._sent = True
        if self.command != "HEAD":
            self.wfile.write(body)


def main() -> None:
    port_text = os.environ.get("PORT")
    data_dir = os.environ.get("DATA_DIR")
    if port_text is None or data_dir is None:
        print("PORT and DATA_DIR must be set", file=sys.stderr)
        raise SystemExit(2)
    try:
        port = int(port_text)
    except ValueError:
        print("PORT must be a whole number", file=sys.stderr)
        raise SystemExit(2)
    if port < 0 or port > 65535:
        print("PORT is out of range", file=sys.stderr)
        raise SystemExit(2)
    if not os.path.isdir(data_dir):
        print("DATA_DIR must be an existing folder", file=sys.stderr)
        raise SystemExit(2)

    db_path = os.path.join(data_dir, DB_FILENAME)
    store = FeedStore(db_path)
    server = FeedServer((HOST, port), FeedHandler, store)
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
