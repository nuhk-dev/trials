"""Change feed HTTP service.

Run with ``python app.py``; ``PORT`` and ``DATA_DIR`` must be set.
Everything durable lives in ``$DATA_DIR/feed.db`` (plus SQLite's WAL/SHM).
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import hashlib
import json
import os
import re
import signal
import sqlite3
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from queue import Empty, Queue
from types import FrameType
from typing import Any, Iterator, Optional
from urllib.parse import parse_qs, urlsplit

MAX_ID_LEN = 200
MAX_KEY_LEN = 200
MAX_DATA_LEN = 32768
MAX_BODY = 1 << 20
READ_POOL_SIZE = 8
CHUNK_ROWS = 32

DIGITS: re.Pattern[str] = re.compile(r"[0-9]+")
HEX_DIGITS: frozenset[int] = frozenset(b"0123456789abcdefABCDEF")

ChangeRow = tuple[int, str, str, Optional[str]]


class ApiError(Exception):
    """An error that maps directly onto an HTTP status and JSON body."""

    status: int
    message: str
    allow: Optional[str]

    def __init__(self, status: int, message: str, allow: Optional[str] = None) -> None:
        super().__init__(message)
        self.status = status
        self.message = message
        self.allow = allow


def _db_error(exc: sqlite3.Error) -> ApiError:
    code = getattr(exc, "sqlite_errorcode", None)
    if isinstance(code, int) and (code & 0xFF) == 13:
        return ApiError(507, "insufficient storage")
    text = str(exc).lower()
    if "disk is full" in text or "no space left" in text:
        return ApiError(507, "insufficient storage")
    return ApiError(500, "database error")


def _fetch_all(
    conn: sqlite3.Connection, sql: str, params: tuple[Any, ...] = ()
) -> list[tuple[Any, ...]]:
    cur = conn.execute(sql, params)
    try:
        return cur.fetchall()
    finally:
        cur.close()


def _fingerprint(op: str, id_: str, data: Optional[str]) -> bytes:
    h = hashlib.sha256()
    h.update(b"P" if op == "put" else b"R")
    id_bytes = id_.encode("utf-8")
    h.update(len(id_bytes).to_bytes(8, "big"))
    h.update(id_bytes)
    if data is not None:
        data_bytes = data.encode("utf-8")
        h.update(len(data_bytes).to_bytes(8, "big"))
        h.update(data_bytes)
    return h.digest()


def _check_encodable(value: str) -> None:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ApiError(400, "invalid unicode") from exc


def _require_string(
    obj: dict[str, Any], name: str, max_len: int, allow_empty: bool
) -> str:
    value = obj.get(name)
    if not isinstance(value, str):
        raise ApiError(400, f"{name} must be a string")
    if not allow_empty and len(value) == 0:
        raise ApiError(400, f"{name} must not be empty")
    if len(value) > max_len:
        raise ApiError(400, f"{name} too long")
    _check_encodable(value)
    return value


def _validate_put(obj: dict[str, Any]) -> tuple[str, str, str]:
    id_ = _require_string(obj, "id", MAX_ID_LEN, False)
    key = _require_string(obj, "key", MAX_KEY_LEN, False)
    data = obj.get("data")
    if not isinstance(data, str):
        raise ApiError(400, "data must be a string")
    if len(data) > MAX_DATA_LEN:
        raise ApiError(413, "data too long")
    _check_encodable(data)
    return id_, data, key


def _validate_remove(obj: dict[str, Any]) -> tuple[str, str]:
    id_ = _require_string(obj, "id", MAX_ID_LEN, False)
    key = _require_string(obj, "key", MAX_KEY_LEN, False)
    return id_, key


def _one_param(params: dict[str, list[str]], name: str) -> Optional[str]:
    values = params.get(name)
    if values is None:
        return None
    if len(values) != 1:
        raise ApiError(400, f"duplicate {name}")
    return values[0]


def _parse_n(raw: str) -> int:
    if DIGITS.fullmatch(raw) is None:
        raise ApiError(400, "invalid n")
    stripped = raw.lstrip("0")
    if stripped == "":
        return 0
    if len(stripped) > 20:
        raise ApiError(410, "gone")
    return int(stripped)


def _parse_bounded(raw: str, low: int, high: int, name: str) -> int:
    if DIGITS.fullmatch(raw) is None:
        raise ApiError(400, f"invalid {name}")
    stripped = raw.lstrip("0")
    if stripped == "":
        value = 0
    elif len(stripped) > 9:
        raise ApiError(400, f"{name} out of range")
    else:
        value = int(stripped)
    if value < low or value > high:
        raise ApiError(400, f"{name} out of range")
    return value


class Feed:
    """The durable ordered change list and its idempotency key table."""

    def __init__(self, data_dir: str) -> None:
        self._dir: str = data_dir
        self._db_path: str = os.path.join(data_dir, "feed.db")
        self._write_lock: threading.Lock = threading.Lock()
        self._cond: threading.Condition = threading.Condition()
        self._last_n: int = 0
        self._writer: sqlite3.Connection = self._open_conn()
        self._init_schema()
        max_rows = _fetch_all(self._writer, "SELECT COALESCE(MAX(n), 0) FROM changes")
        self._last_n = int(max_rows[0][0]) if max_rows else 0
        self._readers: Queue[sqlite3.Connection] = Queue()
        for _ in range(READ_POOL_SIZE):
            self._readers.put(self._open_conn())
        self._fsync_dir()

    def _open_conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            self._db_path,
            timeout=30.0,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.execute("PRAGMA busy_timeout = 30000").fetchall()
        conn.execute("PRAGMA journal_mode = WAL").fetchall()
        conn.execute("PRAGMA synchronous = FULL").fetchall()
        conn.execute("PRAGMA cache_size = -2000").fetchall()
        conn.execute("PRAGMA temp_store = MEMORY").fetchall()
        conn.execute("PRAGMA mmap_size = 0").fetchall()
        conn.execute("PRAGMA wal_autocheckpoint = 1000").fetchall()
        conn.execute("PRAGMA journal_size_limit = 67108864").fetchall()
        return conn

    def _init_schema(self) -> None:
        self._writer.execute(
            """
            CREATE TABLE IF NOT EXISTS changes (
                n INTEGER PRIMARY KEY,
                id TEXT NOT NULL,
                op TEXT NOT NULL CHECK (op IN ('put', 'remove')),
                data TEXT,
                CHECK (
                    (op = 'put' AND data IS NOT NULL)
                    OR (op = 'remove' AND data IS NULL)
                )
            )
            """
        )
        self._writer.execute(
            "CREATE INDEX IF NOT EXISTS changes_id_n ON changes(id, n)"
        )
        self._writer.execute(
            """
            CREATE TABLE IF NOT EXISTS "keys" (
                "key" TEXT PRIMARY KEY,
                fp BLOB NOT NULL,
                n INTEGER NOT NULL
            ) WITHOUT ROWID
            """
        )

    def _fsync_dir(self) -> None:
        try:
            fd = os.open(self._dir, os.O_RDONLY)
        except OSError:
            return
        try:
            try:
                os.fsync(fd)
            except OSError:
                pass
        finally:
            try:
                os.close(fd)
            except OSError:
                pass

    def _acquire_reader(self) -> sqlite3.Connection:
        try:
            return self._readers.get(timeout=30.0)
        except Empty as exc:
            raise ApiError(500, "server busy") from exc

    def _release_reader(
        self, conn: sqlite3.Connection, healthy: bool = True
    ) -> None:
        if healthy:
            self._readers.put(conn)
            return
        try:
            conn.close()
        except sqlite3.Error:
            pass
        try:
            self._readers.put(self._open_conn())
        except sqlite3.Error as exc:
            print(f"failed to replace reader connection: {exc}", file=sys.stderr)

    def query_max_n(self) -> int:
        conn = self._acquire_reader()
        try:
            rows = _fetch_all(conn, "SELECT COALESCE(MAX(n), 0) FROM changes")
        except sqlite3.Error as exc:
            self._release_reader(conn, healthy=False)
            raise _db_error(exc) from exc
        self._release_reader(conn)
        if not rows:
            return 0
        return int(rows[0][0])

    def wait_for_change(self, n: int, wait_ms: int) -> None:
        if wait_ms <= 0:
            return
        deadline = time.monotonic() + (wait_ms / 1000.0)
        with self._cond:
            while self._last_n <= n:
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    return
                self._cond.wait(remaining)

    def _publish(self, n: int) -> None:
        with self._cond:
            if n > self._last_n:
                self._last_n = n
            self._cond.notify_all()

    def _safe_rollback(self) -> None:
        try:
            if self._writer.in_transaction:
                self._writer.execute("ROLLBACK")
        except sqlite3.Error:
            pass

    def put(self, id_: str, data: str, key: str) -> int:
        fp = _fingerprint("put", id_, data)
        with self._write_lock:
            try:
                self._writer.execute("BEGIN IMMEDIATE")
            except sqlite3.Error as exc:
                raise _db_error(exc) from exc
            try:
                key_rows = _fetch_all(
                    self._writer,
                    'SELECT fp, n FROM "keys" WHERE "key" = ?',
                    (key,),
                )
                if key_rows:
                    if key_rows[0][0] == fp:
                        n = int(key_rows[0][1])
                        self._safe_rollback()
                        return n
                    raise ApiError(409, "key conflict")
                max_rows = _fetch_all(
                    self._writer, "SELECT COALESCE(MAX(n), 0) FROM changes"
                )
                n = (int(max_rows[0][0]) if max_rows else 0) + 1
                self._writer.execute(
                    "INSERT INTO changes(n, id, op, data) VALUES(?, ?, 'put', ?)",
                    (n, id_, data),
                )
                self._writer.execute(
                    'INSERT INTO "keys"("key", fp, n) VALUES(?, ?, ?)',
                    (key, fp, n),
                )
                self._writer.execute("COMMIT")
            except ApiError:
                self._safe_rollback()
                raise
            except sqlite3.Error as exc:
                self._safe_rollback()
                raise _db_error(exc) from exc
            except BaseException:
                self._safe_rollback()
                raise
            self._publish(n)
            return n

    def remove(self, id_: str, key: str) -> int:
        fp = _fingerprint("remove", id_, None)
        with self._write_lock:
            try:
                self._writer.execute("BEGIN IMMEDIATE")
            except sqlite3.Error as exc:
                raise _db_error(exc) from exc
            try:
                key_rows = _fetch_all(
                    self._writer,
                    'SELECT fp, n FROM "keys" WHERE "key" = ?',
                    (key,),
                )
                if key_rows:
                    if key_rows[0][0] == fp:
                        n = int(key_rows[0][1])
                        self._safe_rollback()
                        return n
                    raise ApiError(409, "key conflict")
                current_rows = _fetch_all(
                    self._writer,
                    "SELECT op FROM changes WHERE id = ? ORDER BY n DESC LIMIT 1",
                    (id_,),
                )
                if not current_rows or current_rows[0][0] != "put":
                    raise ApiError(404, "not found")
                max_rows = _fetch_all(
                    self._writer, "SELECT COALESCE(MAX(n), 0) FROM changes"
                )
                n = (int(max_rows[0][0]) if max_rows else 0) + 1
                self._writer.execute(
                    "INSERT INTO changes(n, id, op, data) VALUES(?, ?, 'remove', NULL)",
                    (n, id_),
                )
                self._writer.execute(
                    'INSERT INTO "keys"("key", fp, n) VALUES(?, ?, ?)',
                    (key, fp, n),
                )
                self._writer.execute("COMMIT")
            except ApiError:
                self._safe_rollback()
                raise
            except sqlite3.Error as exc:
                self._safe_rollback()
                raise _db_error(exc) from exc
            except BaseException:
                self._safe_rollback()
                raise
            self._publish(n)
            return n

    def iter_change_chunks(
        self, after: int, limit: int, last: int
    ) -> Iterator[list[ChangeRow]]:
        remaining = limit
        cursor_n = after
        while remaining > 0:
            take = CHUNK_ROWS if CHUNK_ROWS < remaining else remaining
            conn = self._acquire_reader()
            try:
                raw_rows = _fetch_all(
                    conn,
                    "SELECT n, id, op, data FROM changes "
                    "WHERE n > ? AND n <= ? ORDER BY n LIMIT ?",
                    (cursor_n, last, take),
                )
            except sqlite3.Error as exc:
                self._release_reader(conn, healthy=False)
                raise _db_error(exc) from exc
            self._release_reader(conn)
            if not raw_rows:
                return
            chunk: list[ChangeRow] = []
            for row in raw_rows:
                if row[3] is None:
                    data_value: Optional[str] = None
                else:
                    data_value = str(row[3])
                chunk.append((int(row[0]), str(row[1]), str(row[2]), data_value))
            yield chunk
            remaining -= len(chunk)
            cursor_n = chunk[-1][0]
            if len(chunk) < take:
                return


class FeedHTTPServer(ThreadingHTTPServer):
    daemon_threads: bool = True
    allow_reuse_address: bool = True
    request_queue_size: int = 1024


def make_handler(feed: Feed) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version: str = "HTTP/1.1"
        server_version: str = "feed/1.0"
        sys_version: str = ""
        timeout: float = 65.0
        feed: Feed
        _headers_started: bool

        def log_message(self, fmt: str, *args: object) -> None:
            return None

        def __getattr__(self, name: str) -> Any:
            if name.startswith("do_"):
                method = name[3:]

                def _handler() -> None:
                    self._dispatch(method)

                return _handler
            raise AttributeError(name)

        def do_GET(self) -> None:
            self._dispatch("GET")

        def do_POST(self) -> None:
            self._dispatch("POST")

        def _dispatch(self, method: str) -> None:
            self._headers_started = False
            self.close_connection = True
            try:
                self._route(method)
            except ApiError as exc:
                if self._headers_started:
                    self.close_connection = True
                    return
                try:
                    self._send_json(exc.status, {"error": exc.message}, exc.allow)
                except Exception:
                    self.close_connection = True
            except (BrokenPipeError, ConnectionResetError, TimeoutError):
                self.close_connection = True
            except Exception as exc:
                if not self._headers_started:
                    try:
                        self._send_json(500, {"error": "internal error"})
                    except Exception:
                        self.close_connection = True
                else:
                    self.close_connection = True
                print(f"unhandled error: {exc!r}", file=sys.stderr)

        def _route(self, method: str) -> None:
            try:
                parsed = urlsplit(self.path)
            except ValueError as exc:
                raise ApiError(400, "invalid path") from exc
            path = parsed.path
            if path == "/put":
                if method != "POST":
                    raise ApiError(405, "method not allowed", "POST")
                obj = self._parse_json_body()
                id_, data, key = _validate_put(obj)
                n = self.feed.put(id_, data, key)
                self._send_json(200, {"n": n})
            elif path == "/remove":
                if method != "POST":
                    raise ApiError(405, "method not allowed", "POST")
                obj = self._parse_json_body()
                id_, key = _validate_remove(obj)
                n = self.feed.remove(id_, key)
                self._send_json(200, {"n": n})
            elif path == "/since":
                if method != "GET":
                    raise ApiError(405, "method not allowed", "GET")
                self._handle_since(parsed.query)
            else:
                raise ApiError(404, "not found")

        def _handle_since(self, query: str) -> None:
            try:
                params = parse_qs(query, keep_blank_values=True)
            except ValueError as exc:
                raise ApiError(400, "invalid query") from exc
            n_raw = _one_param(params, "n")
            if n_raw is None:
                raise ApiError(400, "n is required")
            n = _parse_n(n_raw)
            limit_raw = _one_param(params, "limit")
            if limit_raw is None:
                limit = 100
            else:
                limit = _parse_bounded(limit_raw, 1, 1000, "limit")
            wait_raw = _one_param(params, "wait_ms")
            if wait_raw is None:
                wait_ms = 0
            else:
                wait_ms = _parse_bounded(wait_raw, 0, 30000, "wait_ms")
            last = self.feed.query_max_n()
            if n > last:
                raise ApiError(410, "gone")
            if last == n and wait_ms > 0:
                self.feed.wait_for_change(n, wait_ms)
                last = self.feed.query_max_n()
            self._send_since(n, limit, last)

        def _send_since(self, n: int, limit: int, last: int) -> None:
            chunks = self.feed.iter_change_chunks(n, limit, last)
            try:
                first_chunk = next(chunks)
            except StopIteration:
                first_chunk = None
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Connection", "close")
            self.end_headers()
            self._headers_started = True
            out = self.wfile
            out.write(b'{"changes":[')
            first_row = True

            def emit(chunk: list[ChangeRow]) -> None:
                nonlocal first_row
                for row in chunk:
                    if not first_row:
                        out.write(b",")
                    first_row = False
                    self._write_change(row)

            if first_chunk is not None:
                emit(first_chunk)
            for chunk in chunks:
                emit(chunk)
            out.write(b'],"last":')
            out.write(str(last).encode("ascii"))
            out.write(b"}\n")
            out.flush()

        def _write_change(self, row: ChangeRow) -> None:
            n, id_, op, data = row
            if op == "put":
                obj: dict[str, Any] = {
                    "n": n,
                    "id": id_,
                    "op": "put",
                    "data": data,
                }
            else:
                obj = {"n": n, "id": id_, "op": "remove"}
            self.wfile.write(
                json.dumps(
                    obj, ensure_ascii=False, separators=(",", ":")
                ).encode("utf-8")
            )

        def _send_json(
            self, status: int, obj: Any, allow: Optional[str] = None
        ) -> None:
            body = json.dumps(
                obj, ensure_ascii=False, separators=(",", ":")
            ).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            if allow is not None:
                self.send_header("Allow", allow)
            self.send_header("Connection", "close")
            self.end_headers()
            self._headers_started = True
            if self.command != "HEAD":
                self.wfile.write(body)
            self.wfile.flush()

        def _parse_json_body(self) -> dict[str, Any]:
            raw = self._read_body()
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ApiError(400, "body must be utf-8") from exc
            try:
                obj = json.loads(text)
            except (ValueError, RecursionError) as exc:
                raise ApiError(400, "invalid json") from exc
            if not isinstance(obj, dict):
                raise ApiError(400, "body must be an object")
            return obj

        def _read_body(self) -> bytes:
            te_values = self.headers.get_all("Transfer-Encoding")
            cl_values = self.headers.get_all("Content-Length")
            if te_values is not None:
                if cl_values is not None:
                    raise ApiError(400, "both content-length and transfer-encoding")
                if len(te_values) != 1:
                    raise ApiError(400, "invalid transfer-encoding")
                if te_values[0].strip().lower() != "chunked":
                    raise ApiError(400, "unsupported transfer-encoding")
                return self._read_chunked()
            if cl_values is None:
                return b""
            if len(cl_values) != 1:
                raise ApiError(400, "invalid content-length")
            raw = cl_values[0].strip()
            if DIGITS.fullmatch(raw) is None:
                raise ApiError(400, "invalid content-length")
            stripped = raw.lstrip("0")
            if stripped == "":
                length = 0
            elif len(stripped) > 9:
                length = MAX_BODY + 1
            else:
                length = int(stripped)
            if length > MAX_BODY:
                raise ApiError(413, "body too large")
            data = self.rfile.read(length)
            if len(data) != length:
                raise ApiError(400, "short body")
            return data

        def _read_chunked(self) -> bytes:
            out = bytearray()
            while True:
                line = self.rfile.readline(1024)
                if not line:
                    raise ApiError(400, "bad chunked body")
                size_part = line.split(b";", 1)[0].strip()
                if not size_part or any(c not in HEX_DIGITS for c in size_part):
                    raise ApiError(400, "bad chunk size")
                size = int(size_part, 16)
                if size == 0:
                    break
                if len(out) + size > MAX_BODY:
                    raise ApiError(413, "body too large")
                chunk = self.rfile.read(size)
                if len(chunk) != size:
                    raise ApiError(400, "short chunk")
                out.extend(chunk)
                ending = self.rfile.read(2)
                if ending != b"\r\n":
                    raise ApiError(400, "bad chunk ending")
            trailer_lines = 0
            while True:
                trailer = self.rfile.readline(8192)
                if not trailer:
                    raise ApiError(400, "bad trailers")
                trailer_lines += 1
                if trailer_lines > 64:
                    raise ApiError(400, "too many trailers")
                if trailer in (b"\r\n", b"\n"):
                    break
            return bytes(out)

    Handler.feed = feed
    return Handler


def _raise_fd_limit() -> None:
    try:
        import resource
    except ImportError:
        return
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if hard == resource.RLIM_INFINITY:
            target = 4096
        else:
            target = int(hard)
        if target > 8192:
            target = 8192
        if soft < target:
            resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
    except (OSError, ValueError):
        return


def main() -> None:
    port_raw = os.environ.get("PORT")
    data_dir_raw = os.environ.get("DATA_DIR")
    if not port_raw or not data_dir_raw:
        print("PORT and DATA_DIR must be set", file=sys.stderr)
        raise SystemExit(2)
    try:
        port = int(port_raw)
    except ValueError:
        print("PORT must be an integer", file=sys.stderr)
        raise SystemExit(2)
    if port < 1 or port > 65535:
        print("PORT out of range", file=sys.stderr)
        raise SystemExit(2)
    data_dir = os.path.abspath(data_dir_raw)
    if not os.path.isdir(data_dir):
        print(f"DATA_DIR is not a directory: {data_dir}", file=sys.stderr)
        raise SystemExit(2)
    _raise_fd_limit()
    feed = Feed(data_dir)
    handler_cls = make_handler(feed)
    server = FeedHTTPServer(("127.0.0.1", port), handler_cls)

    def _terminate(signum: int, frame: Optional[FrameType]) -> None:
        os._exit(0)

    signal.signal(signal.SIGTERM, _terminate)
    signal.signal(signal.SIGINT, _terminate)
    print(f"feed listening on 127.0.0.1:{port}", file=sys.stderr, flush=True)
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        os._exit(0)


if __name__ == "__main__":
    main()
