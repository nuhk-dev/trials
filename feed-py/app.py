from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import hashlib
import json
import os
import queue
import socketserver
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Final, Literal, cast
from urllib.parse import parse_qs, urlsplit

MAX_ID_CHARS: Final[int] = 200
MAX_KEY_CHARS: Final[int] = 200
MAX_DATA_CHARS: Final[int] = 32768
MAX_BODY_BYTES: Final[int] = 524_288
MAX_LIMIT: Final[int] = 1000
DEFAULT_LIMIT: Final[int] = 100
MAX_WAIT_MS: Final[int] = 30000
READ_POOL_SIZE: Final[int] = 16
READ_CHUNK_ROWS: Final[int] = 16
STREAM_FLUSH_BYTES: Final[int] = 65536
WRITE_BATCH_MAX: Final[int] = 256
WRITE_QUEUE_MAX: Final[int] = 256
SQLITE_FULL: Final[int] = 13
HUGE_NUMBER: Final[int] = 10**18

ChangeRow = tuple[int, str, str, str | None]


@dataclass(slots=True)
class WriteReply:
    status: int
    n: int | None = None


@dataclass(slots=True)
class PendingWrite:
    op: Literal["put", "remove"]
    id: str
    data: str | None
    key: str
    req_hash: bytes
    event: threading.Event = field(default_factory=threading.Event)
    result: WriteReply | None = None


def _request_hash(op: Literal["put", "remove"], id_: str, data: str | None) -> bytes:
    digest = hashlib.sha256()
    digest.update(op.encode("ascii"))
    id_bytes = id_.encode("utf-8")
    digest.update(len(id_bytes).to_bytes(8, "big"))
    digest.update(id_bytes)
    if op == "put":
        assert data is not None
        data_bytes = data.encode("utf-8")
        digest.update(len(data_bytes).to_bytes(8, "big"))
        digest.update(data_bytes)
    return digest.digest()


def _is_disk_full(exc: BaseException) -> bool:
    if getattr(exc, "sqlite_errorcode", None) == SQLITE_FULL:
        return True
    if getattr(exc, "sqlite_errorname", None) == "SQLITE_FULL":
        return True
    message = str(exc).lower()
    return (
        "database or disk is full" in message
        or "disk is full" in message
        or "no space left" in message
    )


def _parse_digits(value: str) -> int | None:
    if not value:
        return None
    for ch in value:
        if ch < "0" or ch > "9":
            return None
    stripped = value.lstrip("0")
    if not stripped:
        return 0
    if len(stripped) > 18:
        return HUGE_NUMBER
    return int(stripped)


def _change_json(row: ChangeRow) -> bytes:
    n, id_, op, data = row
    if op == "remove":
        obj: dict[str, object] = {"n": n, "id": id_, "op": "remove"}
    else:
        obj = {"n": n, "id": id_, "op": "put", "data": data if data is not None else ""}
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _query_one(
    conn: sqlite3.Connection,
    sql: str,
    params: tuple[Any, ...] = (),
) -> tuple[Any, ...] | None:
    cur = conn.execute(sql, params)
    try:
        rows = cur.fetchall()
    finally:
        cur.close()
    return rows[0] if rows else None


def _exec_all(conn: sqlite3.Connection, sql: str) -> None:
    cur = conn.execute(sql)
    try:
        cur.fetchall()
    finally:
        cur.close()


class FeedStore:
    def __init__(self, data_dir: str) -> None:
        self._data_dir: str = os.path.abspath(data_dir)
        self._db_path: str = os.path.join(self._data_dir, "feed.db")
        self._cond: threading.Condition = threading.Condition()
        self._last_n: int = 0
        self._write_queue: queue.Queue[PendingWrite] = queue.Queue(maxsize=WRITE_QUEUE_MAX)
        self._read_pool: queue.LifoQueue[sqlite3.Connection] = queue.LifoQueue()
        self._write_conn: sqlite3.Connection | None = None
        self._writer_thread: threading.Thread | None = None
        self._journal_dir_synced: bool = False
        os.environ["SQLITE_TMPDIR"] = self._data_dir
        os.environ["TMPDIR"] = self._data_dir
        self._open_writer()
        self._open_read_pool()
        self._writer_thread = threading.Thread(
            target=self._writer_loop,
            name="feed-writer",
            daemon=True,
        )
        self._writer_thread.start()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            self._db_path,
            timeout=30.0,
            isolation_level=None,
            check_same_thread=False,
        )
        try:
            _exec_all(conn, "PRAGMA busy_timeout=30000")
            _exec_all(conn, "PRAGMA synchronous=FULL")
            _exec_all(conn, "PRAGMA fullfsync=ON")
            _exec_all(conn, "PRAGMA temp_store=MEMORY")
            _exec_all(conn, "PRAGMA cache_size=-1024")
            _exec_all(conn, "PRAGMA mmap_size=0")
            _exec_all(conn, "PRAGMA foreign_keys=OFF")
            _exec_all(conn, "PRAGMA auto_vacuum=NONE")
            _exec_all(conn, "PRAGMA secure_delete=OFF")
            _exec_all(conn, "PRAGMA read_uncommitted=OFF")
        except Exception:
            try:
                conn.close()
            except Exception:
                pass
            raise
        return conn

    def _fsync_dir(self) -> None:
        fd = -1
        try:
            fd = os.open(self._data_dir, os.O_RDONLY)
            os.fsync(fd)
        except OSError:
            pass
        finally:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass

    def _open_writer(self) -> None:
        conn = self._connect()
        try:
            mode_row = _query_one(conn, "PRAGMA journal_mode")
            mode = str(mode_row[0]).lower() if mode_row is not None else ""
            if mode != "truncate":
                _query_one(conn, "PRAGMA journal_mode=TRUNCATE")
            _exec_all(conn, "PRAGMA locking_mode=NORMAL")
            cur = conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
            try:
                existing = {str(row[0]) for row in cur.fetchall()}
            finally:
                cur.close()
            needed = {"changes", "current", "idem"}
            if not needed.issubset(existing):
                conn.execute("BEGIN IMMEDIATE")
                try:
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS changes (
                            n INTEGER PRIMARY KEY CHECK (n > 0),
                            id TEXT NOT NULL,
                            op TEXT NOT NULL CHECK (op IN ('put', 'remove')),
                            data TEXT
                        )
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS current (
                            id TEXT PRIMARY KEY
                        ) WITHOUT ROWID
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS idem (
                            key TEXT PRIMARY KEY,
                            req BLOB NOT NULL,
                            n INTEGER NOT NULL
                        ) WITHOUT ROWID
                        """
                    )
                    conn.execute("COMMIT")
                except Exception:
                    try:
                        if conn.in_transaction:
                            conn.execute("ROLLBACK")
                    except Exception:
                        pass
                    raise
                self._fsync_dir()
            row = _query_one(conn, "SELECT COALESCE(MAX(n), 0) FROM changes")
            self._last_n = int(row[0]) if row is not None else 0
            self._write_conn = conn
        except Exception:
            try:
                conn.close()
            except Exception:
                pass
            raise

    def _open_read_pool(self) -> None:
        for _ in range(READ_POOL_SIZE):
            conn = self._connect()
            _exec_all(conn, "PRAGMA query_only=ON")
            self._read_pool.put(conn)

    def _writer_loop(self) -> None:
        while True:
            first = self._write_queue.get()
            batch = [first]
            time.sleep(0.001)
            while len(batch) < WRITE_BATCH_MAX:
                try:
                    batch.append(self._write_queue.get_nowait())
                except queue.Empty:
                    break
            try:
                self._process_batch(batch)
            except Exception:
                for pending in batch:
                    if pending.result is None:
                        pending.result = WriteReply(500)
                    pending.event.set()

    def _finish_batch(self, batch: list[PendingWrite]) -> None:
        for pending in batch:
            if pending.result is None:
                pending.result = WriteReply(500)
            pending.event.set()

    def _reopen_writer(self) -> BaseException | None:
        conn = self._write_conn
        self._write_conn = None
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
        try:
            new_conn = self._connect()
            mode_row = _query_one(new_conn, "PRAGMA journal_mode")
            mode = str(mode_row[0]).lower() if mode_row is not None else ""
            if mode != "truncate":
                _query_one(new_conn, "PRAGMA journal_mode=TRUNCATE")
            row = _query_one(new_conn, "SELECT COALESCE(MAX(n), 0) FROM changes")
            last_n = int(row[0]) if row is not None else 0
            self._write_conn = new_conn
            self._journal_dir_synced = False
            with self._cond:
                self._last_n = last_n
                self._cond.notify_all()
            return None
        except Exception as exc:
            self._write_conn = None
            return exc

    def _process_batch(self, batch: list[PendingWrite]) -> None:
        conn = self._write_conn
        reopen_error: BaseException | None = None
        if conn is None:
            reopen_error = self._reopen_writer()
            conn = self._write_conn
        if conn is None:
            status = 507 if reopen_error is not None and _is_disk_full(reopen_error) else 500
            for pending in batch:
                pending.result = WriteReply(status)
            self._finish_batch(batch)
            return

        unresolved: list[PendingWrite] = []
        try:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            for pending in batch:
                row = _query_one(
                    conn,
                    "SELECT req, n FROM idem WHERE key = ?",
                    (pending.key,),
                )
                if row is None:
                    unresolved.append(pending)
                    continue
                if bytes(row[0]) == pending.req_hash:
                    pending.result = WriteReply(200, int(row[1]))
                else:
                    pending.result = WriteReply(409)
        except Exception as exc:
            try:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
            except Exception:
                self._reopen_writer()
            status = 507 if _is_disk_full(exc) else 500
            for pending in batch:
                if pending.result is None:
                    pending.result = WriteReply(status)
            self._finish_batch(batch)
            return

        if not unresolved:
            self._finish_batch(batch)
            return

        wrote = False
        next_n = 0
        local: dict[str, tuple[bytes, int]] = {}
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = _query_one(conn, "SELECT COALESCE(MAX(n), 0) FROM changes")
            next_n = (int(row[0]) if row is not None else 0) + 1
            for pending in unresolved:
                hit = local.get(pending.key)
                if hit is not None:
                    req_hash, n = hit
                    if req_hash == pending.req_hash:
                        pending.result = WriteReply(200, n)
                    else:
                        pending.result = WriteReply(409)
                    continue

                if pending.op == "put":
                    n = next_n
                    next_n += 1
                    conn.execute(
                        "INSERT INTO changes(n, id, op, data) VALUES(?, ?, ?, ?)",
                        (n, pending.id, "put", pending.data),
                    )
                    conn.execute(
                        "INSERT OR IGNORE INTO current(id) VALUES(?)",
                        (pending.id,),
                    )
                    conn.execute(
                        "INSERT INTO idem(key, req, n) VALUES(?, ?, ?)",
                        (pending.key, pending.req_hash, n),
                    )
                    local[pending.key] = (pending.req_hash, n)
                    pending.result = WriteReply(200, n)
                    wrote = True
                else:
                    exists = _query_one(
                        conn,
                        "SELECT 1 FROM current WHERE id = ?",
                        (pending.id,),
                    )
                    if exists is None:
                        pending.result = WriteReply(404)
                        continue
                    conn.execute("DELETE FROM current WHERE id = ?", (pending.id,))
                    n = next_n
                    next_n += 1
                    conn.execute(
                        "INSERT INTO changes(n, id, op, data) VALUES(?, ?, ?, NULL)",
                        (n, pending.id, "remove"),
                    )
                    conn.execute(
                        "INSERT INTO idem(key, req, n) VALUES(?, ?, ?)",
                        (pending.key, pending.req_hash, n),
                    )
                    local[pending.key] = (pending.req_hash, n)
                    pending.result = WriteReply(200, n)
                    wrote = True

            if wrote:
                conn.execute("COMMIT")
            else:
                conn.execute("ROLLBACK")
        except Exception as exc:
            try:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
            except Exception:
                self._reopen_writer()
            status = 507 if _is_disk_full(exc) else 500
            for pending in unresolved:
                pending.result = WriteReply(status)
            self._finish_batch(batch)
            return

        if wrote:
            if not self._journal_dir_synced:
                self._fsync_dir()
                self._journal_dir_synced = True
            with self._cond:
                self._last_n = next_n - 1
                self._cond.notify_all()
        self._finish_batch(batch)

    def submit(
        self,
        op: Literal["put", "remove"],
        id_: str,
        data: str | None,
        key: str,
    ) -> WriteReply:
        if self._writer_thread is None or not self._writer_thread.is_alive():
            return WriteReply(500)
        pending = PendingWrite(
            op=op,
            id=id_,
            data=data,
            key=key,
            req_hash=_request_hash(op, id_, data),
        )
        try:
            self._write_queue.put(pending, timeout=120.0)
        except queue.Full:
            return WriteReply(500)
        if not pending.event.wait(timeout=120.0):
            return WriteReply(500)
        return pending.result if pending.result is not None else WriteReply(500)

    def wait_until_after(self, n: int, wait_ms: int) -> int | None:
        deadline = time.monotonic() + (wait_ms / 1000.0)
        with self._cond:
            if n > self._last_n:
                return None
            while self._last_n <= n:
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    break
                self._cond.wait(remaining)
            return self._last_n

    def _fetch_raw(
        self,
        sql: str,
        params: tuple[Any, ...],
    ) -> tuple[bool, list[tuple[Any, ...]]]:
        conn = self._read_pool.get()
        try:
            cur = conn.execute(sql, params)
            try:
                rows = cur.fetchall()
            finally:
                cur.close()
        except Exception:
            try:
                conn.close()
            except Exception:
                pass
            try:
                replacement = self._connect()
            except Exception:
                self._read_pool.put(conn)
                return False, []
            try:
                _exec_all(replacement, "PRAGMA query_only=ON")
            except Exception:
                try:
                    replacement.close()
                except Exception:
                    pass
                self._read_pool.put(conn)
                return False, []
            self._read_pool.put(replacement)
            return False, []
        self._read_pool.put(conn)
        return True, rows

    def fetch_changes(self, after_n: int, up_to_n: int, limit: int) -> list[ChangeRow]:
        if limit <= 0 or up_to_n <= after_n:
            return []
        sql = (
            "SELECT n, id, op, data FROM changes "
            "WHERE n > ? AND n <= ? ORDER BY n LIMIT ?"
        )
        params = (after_n, up_to_n, limit)
        raw: list[tuple[Any, ...]] = []
        for _ in range(3):
            ok, rows = self._fetch_raw(sql, params)
            if ok:
                raw = rows
                break
        out: list[ChangeRow] = []
        for item in raw:
            data = item[3]
            out.append(
                (
                    int(item[0]),
                    str(item[1]),
                    str(item[2]),
                    str(data) if data is not None else None,
                )
            )
        return out


class FeedHTTPServer(ThreadingHTTPServer):
    daemon_threads: bool = True
    allow_reuse_address: bool = True
    request_queue_size: int = 256
    store: FeedStore

    def __init__(self, server_address: tuple[str, int], store: FeedStore) -> None:
        self.store = store
        super().__init__(server_address, FeedHandler)

    def server_bind(self) -> None:
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = host
        self.server_port = port


class FeedHandler(BaseHTTPRequestHandler):
    protocol_version: str = "HTTP/1.1"
    server_version: str = "Feed/1.0"
    sys_version: str = ""
    timeout: float | None = 65.0
    _responded: bool = False

    @property
    def _store(self) -> FeedStore:
        server = self.server
        if not isinstance(server, FeedHTTPServer):
            raise RuntimeError("invalid server")
        return server.store

    def handle_one_request(self) -> None:
        self._responded = False
        super().handle_one_request()

    def log_message(self, format: str, *args: Any) -> None:
        pass

    def send_error(
        self,
        code: int,
        message: str | None = None,
        explain: str | None = None,
    ) -> None:
        if code == 501 and hasattr(self, "command") and hasattr(self, "path"):
            try:
                self._dispatch(self.command)
                return
            except Exception:
                pass
        super().send_error(code, message, explain)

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

    def do_TRACE(self) -> None:
        self._dispatch("TRACE")

    def do_CONNECT(self) -> None:
        self._dispatch("CONNECT")

    def _dispatch(self, method: str) -> None:
        try:
            try:
                parts = urlsplit(self.path)
            except ValueError:
                self._send_json(400, {"error": "bad request"}, close=True)
                return
            path = parts.path
            if path not in ("/put", "/remove", "/since"):
                self._send_json(404, {"error": "not found"}, close=True)
                return
            if method == "GET":
                if path == "/since":
                    self._handle_since(parts.query)
                else:
                    self._send_json(405, {"error": "method not allowed"}, close=True)
                return
            if method == "POST":
                if path == "/put":
                    self._handle_put()
                elif path == "/remove":
                    self._handle_remove()
                else:
                    self._send_json(405, {"error": "method not allowed"}, close=True)
                return
            self._send_json(405, {"error": "method not allowed"}, close=True)
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        except Exception:
            if not self._responded:
                try:
                    self._send_json(500, {"error": "internal"}, close=True)
                except Exception:
                    self.close_connection = True
            else:
                self.close_connection = True

    def _send_json(self, status: int, obj: object, *, close: bool = False) -> None:
        body = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self._responded = True
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if close:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
            self.wfile.flush()

    def _send_stream_start(self) -> None:
        self._responded = True
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True

    def _read_json_body(self) -> dict[str, Any] | None:
        if self.headers.get("Transfer-Encoding") is not None:
            self._send_json(400, {"error": "bad request"}, close=True)
            return None
        lengths = self.headers.get_all("Content-Length")
        if lengths is None or len(lengths) != 1:
            self._send_json(400, {"error": "bad request"}, close=True)
            return None
        raw = lengths[0].strip()
        if not raw or any(ch < "0" or ch > "9" for ch in raw):
            self._send_json(400, {"error": "bad request"}, close=True)
            return None
        stripped = raw.lstrip("0")
        if not stripped:
            length = 0
        else:
            if len(stripped) > 18 or int(stripped) > MAX_BODY_BYTES:
                self._send_json(413, {"error": "payload too large"}, close=True)
                return None
            length = int(stripped)
        try:
            body = self.rfile.read(length)
        except OSError:
            self._send_json(400, {"error": "bad request"}, close=True)
            return None
        if len(body) != length:
            self._send_json(400, {"error": "bad request"}, close=True)
            return None
        try:
            text = body.decode("utf-8")
            obj = json.loads(text)
        except (UnicodeDecodeError, ValueError, RecursionError):
            self._send_json(400, {"error": "bad request"}, close=True)
            return None
        if not isinstance(obj, dict):
            self._send_json(400, {"error": "bad request"}, close=True)
            return None
        return cast(dict[str, Any], obj)

    @staticmethod
    def _valid_text(value: str) -> bool:
        try:
            value.encode("utf-8")
            return True
        except UnicodeEncodeError:
            return False

    def _handle_put(self) -> None:
        body = self._read_json_body()
        if body is None:
            return
        id_ = body.get("id")
        data = body.get("data")
        key = body.get("key")
        if type(id_) is not str or type(data) is not str or type(key) is not str:
            self._send_json(400, {"error": "bad request"}, close=True)
            return
        if not (1 <= len(id_) <= MAX_ID_CHARS) or not (1 <= len(key) <= MAX_KEY_CHARS):
            self._send_json(400, {"error": "bad request"}, close=True)
            return
        if len(data) > MAX_DATA_CHARS:
            self._send_json(413, {"error": "payload too large"}, close=True)
            return
        if not self._valid_text(id_) or not self._valid_text(data) or not self._valid_text(key):
            self._send_json(400, {"error": "bad request"}, close=True)
            return
        reply = self._store.submit("put", id_, data, key)
        self._send_write_reply(reply)

    def _handle_remove(self) -> None:
        body = self._read_json_body()
        if body is None:
            return
        id_ = body.get("id")
        key = body.get("key")
        if type(id_) is not str or type(key) is not str:
            self._send_json(400, {"error": "bad request"}, close=True)
            return
        if not (1 <= len(id_) <= MAX_ID_CHARS) or not (1 <= len(key) <= MAX_KEY_CHARS):
            self._send_json(400, {"error": "bad request"}, close=True)
            return
        if not self._valid_text(id_) or not self._valid_text(key):
            self._send_json(400, {"error": "bad request"}, close=True)
            return
        reply = self._store.submit("remove", id_, None, key)
        self._send_write_reply(reply)

    def _send_write_reply(self, reply: WriteReply) -> None:
        if reply.status == 200 and reply.n is not None:
            self._send_json(200, {"n": reply.n})
        elif reply.status == 404:
            self._send_json(404, {"error": "not found"}, close=True)
        elif reply.status == 409:
            self._send_json(409, {"error": "key conflict"}, close=True)
        elif reply.status == 507:
            self._send_json(507, {"error": "insufficient storage"}, close=True)
        else:
            self._send_json(500, {"error": "internal"}, close=True)

    def _handle_since(self, query: str) -> None:
        try:
            params = parse_qs(query, keep_blank_values=True)
        except ValueError:
            self._send_json(400, {"error": "bad request"}, close=True)
            return

        n_values = params.get("n")
        if n_values is None or len(n_values) != 1:
            self._send_json(400, {"error": "bad request"}, close=True)
            return
        n = _parse_digits(n_values[0])
        if n is None:
            self._send_json(400, {"error": "bad request"}, close=True)
            return

        limit = DEFAULT_LIMIT
        limit_values = params.get("limit")
        if limit_values is not None:
            if len(limit_values) != 1:
                self._send_json(400, {"error": "bad request"}, close=True)
                return
            parsed_limit = _parse_digits(limit_values[0])
            if parsed_limit is None or parsed_limit < 1 or parsed_limit > MAX_LIMIT:
                self._send_json(400, {"error": "bad request"}, close=True)
                return
            limit = parsed_limit

        wait_ms = 0
        wait_values = params.get("wait_ms")
        if wait_values is not None:
            if len(wait_values) != 1:
                self._send_json(400, {"error": "bad request"}, close=True)
                return
            parsed_wait = _parse_digits(wait_values[0])
            if parsed_wait is None or parsed_wait < 0 or parsed_wait > MAX_WAIT_MS:
                self._send_json(400, {"error": "bad request"}, close=True)
                return
            wait_ms = parsed_wait

        snapshot = self._store.wait_until_after(n, wait_ms)
        if snapshot is None:
            self._send_json(410, {"error": "n is above last"}, close=True)
            return
        if snapshot <= n:
            self._send_json(200, {"changes": [], "last": snapshot}, close=True)
            return

        first = self._store.fetch_changes(n, snapshot, 1)
        if not first:
            self._send_json(200, {"changes": [], "last": snapshot}, close=True)
            return

        self._send_stream_start()
        buf = bytearray()

        def flush_buf() -> None:
            if buf:
                self.wfile.write(buf)
                self.wfile.flush()
                buf.clear()

        try:
            buf.extend(b'{"changes":[')
            row = first[0]
            buf.extend(_change_json(row))
            count = 1
            last_seen = row[0]
            if len(buf) >= STREAM_FLUSH_BYTES:
                flush_buf()
            while count < limit:
                rows = self._store.fetch_changes(
                    last_seen,
                    snapshot,
                    min(READ_CHUNK_ROWS, limit - count),
                )
                if not rows:
                    break
                for row in rows:
                    buf.extend(b",")
                    buf.extend(_change_json(row))
                    count += 1
                    last_seen = row[0]
                    if len(buf) >= STREAM_FLUSH_BYTES:
                        flush_buf()
                    if count >= limit:
                        break
            buf.extend(b'],"last":')
            buf.extend(str(snapshot).encode("ascii"))
            buf.extend(b"}")
            flush_buf()
        finally:
            self.close_connection = True


def main() -> None:
    data_dir = os.environ.get("DATA_DIR")
    port_text = os.environ.get("PORT")
    if data_dir is None or port_text is None:
        raise SystemExit("DATA_DIR and PORT must be set")
    if not os.path.isdir(data_dir):
        raise SystemExit("DATA_DIR must be an existing directory")
    if not port_text or any(ch < "0" or ch > "9" for ch in port_text):
        raise SystemExit("PORT must be a non-negative integer")
    port = int(port_text)
    if port > 65535:
        raise SystemExit("PORT is out of range")
    store = FeedStore(data_dir)
    server = FeedHTTPServer(("127.0.0.1", port), store)
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
