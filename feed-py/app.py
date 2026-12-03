"""Change feed: one ordered list of changes over HTTP, stored durably in SQLite."""

from __future__ import annotations

import asyncio
import json
import os
import queue
import re
import sqlite3
import sys
import threading
import traceback
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from itertools import islice
from typing import Any, TypeGuard
from urllib.parse import parse_qsl, urlsplit

MAX_NAME = 200
MAX_DATA = 32768
MAX_BODY = 1 << 20
STREAM_LIMIT = 256 * 1024
RESPONSE_CHAR_CAP = 1 << 20
CACHE_MAX_ITEMS = 2048
CACHE_MAX_CHARS = 4 << 20
BATCH_MAX = 256
IDLE_TIMEOUT = 120.0
BODY_TIMEOUT = 60.0
WRITE_TIMEOUT = 60.0
READ_THREADS = 4

PUT = 0
REMOVE = 1

UINT_RE = re.compile(r"[0-9]{1,40}")
CL_RE = re.compile(r"[0-9]{1,15}")
HEX_RE = re.compile(r"[0-9A-Fa-f]{1,8}")

REASONS: dict[int, str] = {
    100: "Continue",
    200: "OK",
    400: "Bad Request",
    404: "Not Found",
    405: "Method Not Allowed",
    409: "Conflict",
    410: "Gone",
    413: "Payload Too Large",
    431: "Request Header Fields Too Large",
    500: "Internal Server Error",
    501: "Not Implemented",
    507: "Insufficient Storage",
}

Result = tuple[int, dict[str, Any]]
# A committed change ready to publish: (n, encoded JSON object).
NewChange = tuple[int, str]

FULL_RESULT: Result = (507, {"error": "insufficient storage"})
ERROR_RESULT: Result = (500, {"error": "internal error"})


def log(msg: str) -> None:
    try:
        sys.stderr.write(msg + "\n")
        sys.stderr.flush()
    except Exception:
        pass


def encode_change(n: int, kind: int, id_s: str, data_s: str | None) -> str:
    if kind == PUT:
        obj: dict[str, Any] = {"n": n, "id": id_s, "op": "put", "data": data_s if data_s is not None else ""}
    else:
        obj = {"n": n, "id": id_s, "op": "remove"}
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))


def json_bytes(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def utf8_ok(s: str) -> bool:
    try:
        s.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def valid_name(v: object) -> TypeGuard[str]:
    return isinstance(v, str) and 1 <= len(v) <= MAX_NAME and utf8_ok(v)


def open_db(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=30.0, isolation_level=None, check_same_thread=False)
    try:
        conn.execute("PRAGMA busy_timeout=30000")
        conn.execute("PRAGMA journal_mode=TRUNCATE").fetchall()
        conn.execute("PRAGMA synchronous=EXTRA")
        conn.execute("PRAGMA temp_store=MEMORY")
        conn.execute("PRAGMA cache_size=-2048")
    except BaseException:
        conn.close()
        raise
    return conn


def max_n(conn: sqlite3.Connection) -> int:
    rows = conn.execute("SELECT MAX(n) FROM changes").fetchall()
    if not rows or rows[0][0] is None:
        return 0
    return int(rows[0][0])


def row_to_frag(row: tuple[Any, ...]) -> str:
    n = int(row[0])
    kind = int(row[1])
    id_s = bytes(row[2]).decode("utf-8")
    data_s: str | None = None
    if kind == PUT:
        data_s = bytes(row[3] or b"").decode("utf-8")
    return encode_change(n, kind, id_s, data_s)


@dataclass(slots=True)
class WriteOp:
    kind: int
    id_s: str
    id_b: bytes
    key_b: bytes
    data_s: str | None
    data_b: bytes | None
    fut: asyncio.Future[tuple[int, bytes]]


class Store:
    """Owned by the single writer thread (after construction)."""

    def __init__(self, path: str) -> None:
        self.path = path
        conn = open_db(path)
        self.conn: sqlite3.Connection | None = conn
        self._create_schema(conn)
        self.last: int = max_n(conn)
        self.needs_sync = False

    @staticmethod
    def _create_schema(conn: sqlite3.Connection) -> None:
        names = {
            str(r[0])
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        if "changes" not in names:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS changes("
                "n INTEGER PRIMARY KEY, op INTEGER NOT NULL, id BLOB NOT NULL, "
                "data BLOB, key BLOB NOT NULL UNIQUE)"
            )
        if "live" not in names:
            conn.execute("CREATE TABLE IF NOT EXISTS live(id BLOB PRIMARY KEY) WITHOUT ROWID")

    def _get_conn(self) -> sqlite3.Connection:
        if self.conn is None:
            self.conn = open_db(self.path)
            self.needs_sync = True
        return self.conn

    def _recover(self) -> int | None:
        conn = self.conn
        self.conn = None
        if conn is not None:
            try:
                conn.rollback()
            except Exception:
                pass
            try:
                conn.close()
            except Exception:
                pass
        try:
            self.conn = open_db(self.path)
            return max_n(self.conn)
        except Exception as exc:
            log(f"reopen failed: {exc!r}")
            if self.conn is not None:
                try:
                    self.conn.close()
                except Exception:
                    pass
            self.conn = None
            return None

    def _sync(self, conn: sqlite3.Connection, acc: list[NewChange]) -> None:
        """After an unclear failure, make self.last match the disk and publish anything missed."""
        m = max_n(conn)
        if m > self.last:
            rows = conn.execute(
                "SELECT n, op, id, data FROM changes WHERE n > ? AND n <= ? ORDER BY n",
                (self.last, m),
            ).fetchall()
            for row in rows:
                acc.append((int(row[0]), row_to_frag(row)))
        self.last = m
        self.needs_sync = False

    def _apply(
        self, conn: sqlite3.Connection, ops: list[WriteOp], base: int
    ) -> tuple[list[Result], list[NewChange], int]:
        cur = base
        results: list[Result] = []
        changes: list[NewChange] = []
        for op in ops:
            rows = conn.execute(
                "SELECT n, op, id, data FROM changes WHERE key = ?", (op.key_b,)
            ).fetchall()
            if rows:
                row = rows[0]
                same = int(row[1]) == op.kind and bytes(row[2]) == op.id_b
                if same and op.kind == PUT:
                    same = bytes(row[3] or b"") == (op.data_b or b"")
                if same:
                    results.append((200, {"n": int(row[0])}))
                else:
                    results.append((409, {"error": "key already used for a different request"}))
                continue
            if op.kind == PUT:
                cur += 1
                conn.execute(
                    "INSERT INTO changes(n, op, id, data, key) VALUES (?, ?, ?, ?, ?)",
                    (cur, PUT, op.id_b, op.data_b or b"", op.key_b),
                )
                conn.execute("INSERT OR IGNORE INTO live(id) VALUES (?)", (op.id_b,))
            else:
                c = conn.execute("DELETE FROM live WHERE id = ?", (op.id_b,))
                if c.rowcount <= 0:
                    results.append((404, {"error": "no such id"}))
                    continue
                cur += 1
                conn.execute(
                    "INSERT INTO changes(n, op, id, data, key) VALUES (?, ?, ?, NULL, ?)",
                    (cur, REMOVE, op.id_b, op.key_b),
                )
            results.append((200, {"n": cur}))
            changes.append((cur, encode_change(cur, op.kind, op.id_s, op.data_s)))
        return results, changes, cur

    def _attempt(self, ops: list[WriteOp], acc: list[NewChange]) -> list[Result] | None:
        planned: tuple[list[Result], list[NewChange], int] | None = None
        try:
            conn = self._get_conn()
            if self.needs_sync:
                self._sync(conn, acc)
            base = self.last
            conn.execute("BEGIN IMMEDIATE")
            planned = self._apply(conn, ops, base)
            conn.execute("COMMIT")
            self.last = planned[2]
            acc.extend(planned[1])
            return planned[0]
        except Exception as exc:
            log(f"write failed: {exc!r}")
            m = self._recover()
            if planned is not None and m is not None and m == planned[2]:
                # The commit reached the disk despite the error.
                self.last = m
                self.needs_sync = False
                acc.extend(planned[1])
                return planned[0]
            self.needs_sync = True
            return None

    def run_batch(self, ops: list[WriteOp]) -> tuple[list[Result], list[NewChange]]:
        acc: list[NewChange] = []
        res = self._attempt(ops, acc)
        if res is not None:
            return res, acc
        results: list[Result] = []
        if len(ops) == 1:
            return [FULL_RESULT], acc
        # Retry one by one so that answers that need no new space still succeed.
        for op in ops:
            r = self._attempt([op], acc)
            if r is None:
                results.append(FULL_RESULT)
            else:
                results.extend(r)
        return results, acc


class Reader:
    """Reads older parts of the feed on pool threads, one connection per thread."""

    def __init__(self, path: str) -> None:
        self.path = path
        self.tl = threading.local()

    def _conn(self) -> sqlite3.Connection:
        conn: sqlite3.Connection | None = getattr(self.tl, "conn", None)
        if conn is None:
            conn = open_db(self.path)
            conn.execute("PRAGMA query_only=1")
            self.tl.conn = conn
        return conn

    def _drop(self) -> None:
        conn: sqlite3.Connection | None = getattr(self.tl, "conn", None)
        self.tl.conn = None
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    def rows(self, after: int, upto: int, limit: int) -> list[str]:
        try:
            conn = self._conn()
            cur = conn.execute(
                "SELECT n, op, id, data FROM changes WHERE n > ? AND n <= ? ORDER BY n LIMIT ?",
                (after, upto, limit),
            )
            out: list[str] = []
            size = 0
            try:
                while True:
                    chunk = cur.fetchmany(32)
                    if not chunk:
                        break
                    for row in chunk:
                        frag = row_to_frag(row)
                        out.append(frag)
                        size += len(frag)
                        if size >= RESPONSE_CHAR_CAP:
                            return out
                return out
            finally:
                cur.close()
        except sqlite3.Error:
            self._drop()
            raise


class RecentCache:
    """The newest changes, already encoded, so waiting readers rarely touch the disk."""

    def __init__(self, next_n: int) -> None:
        self.items: deque[NewChange] = deque()
        self.first = next_n
        self.chars = 0

    def reset(self, next_n: int) -> None:
        self.items.clear()
        self.first = next_n
        self.chars = 0

    def add(self, ch: NewChange) -> None:
        if not self.items:
            self.first = ch[0]
        self.items.append(ch)
        self.chars += len(ch[1])
        while len(self.items) > 1 and (
            len(self.items) > CACHE_MAX_ITEMS or self.chars > CACHE_MAX_CHARS
        ):
            old = self.items.popleft()
            self.chars -= len(old[1])
            self.first = self.items[0][0]

    def covers(self, after: int) -> bool:
        return after + 1 >= self.first

    def get(self, after: int, upto: int, limit: int) -> list[str]:
        start = after + 1 - self.first
        if start < 0:
            start = 0
        out: list[str] = []
        size = 0
        for n, frag in islice(self.items, start, None):
            if n > upto or len(out) >= limit:
                break
            out.append(frag)
            size += len(frag)
            if size >= RESPONSE_CHAR_CAP:
                break
        return out


class HttpError(Exception):
    def __init__(self, status: int, msg: str) -> None:
        super().__init__(msg)
        self.status = status
        self.msg = msg


class App:
    def __init__(self, data_dir: str) -> None:
        path = os.path.join(data_dir, "feed.db")
        self.store = Store(path)
        self.reader = Reader(path)
        self.last: int = self.store.last
        self.cache = RecentCache(self.last + 1)
        self.waiters: set[asyncio.Future[None]] = set()
        self.queue: queue.Queue[WriteOp] = queue.Queue()
        self.pool = ThreadPoolExecutor(max_workers=READ_THREADS, thread_name_prefix="reader")
        self.loop: asyncio.AbstractEventLoop | None = None

    # ---- writer thread ----

    def _writer_main(self) -> None:
        loop = self.loop
        assert loop is not None
        while True:
            first = self.queue.get()
            batch: list[WriteOp] = [first]
            while len(batch) < BATCH_MAX:
                try:
                    batch.append(self.queue.get_nowait())
                except queue.Empty:
                    break
            try:
                results, changes = self.store.run_batch(batch)
            except Exception:
                log(traceback.format_exc())
                self.store.needs_sync = True
                results, changes = [ERROR_RESULT] * len(batch), []
            if len(results) != len(batch):
                results = (results + [ERROR_RESULT] * len(batch))[: len(batch)]
            try:
                loop.call_soon_threadsafe(self._publish, batch, results, changes)
            except RuntimeError:
                return

    # ---- event loop side ----

    def _publish(self, batch: list[WriteOp], results: list[Result], changes: list[NewChange]) -> None:
        grew = False
        for ch in changes:
            n = ch[0]
            if n <= self.last:
                continue
            if n != self.last + 1:
                self.cache.reset(n)
            self.cache.add(ch)
            self.last = n
            grew = True
        if grew:
            waiters = self.waiters
            self.waiters = set()
            for w in waiters:
                if not w.done():
                    w.set_result(None)
        for op, (status, body) in zip(batch, results):
            if not op.fut.done():
                op.fut.set_result((status, json_bytes(body)))

    async def _wait(self, after: int, timeout: float) -> None:
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[None] = loop.create_future()
        self.waiters.add(fut)
        try:
            if self.last > after:
                return
            await asyncio.wait_for(fut, timeout)
        except TimeoutError:
            pass
        finally:
            self.waiters.discard(fut)

    async def _write(self, body: bytes, kind: int) -> tuple[int, bytes]:
        try:
            obj = json.loads(body.decode("utf-8"))
        except Exception:
            return 400, json_bytes({"error": "body must be a JSON object"})
        if not isinstance(obj, dict):
            return 400, json_bytes({"error": "body must be a JSON object"})
        id_v = obj.get("id")
        key_v = obj.get("key")
        if not valid_name(id_v):
            return 400, json_bytes({"error": "id must be a string of 1 to 200 characters"})
        if not valid_name(key_v):
            return 400, json_bytes({"error": "key must be a string of 1 to 200 characters"})
        data_s: str | None = None
        data_b: bytes | None = None
        if kind == PUT:
            data_v = obj.get("data")
            if not isinstance(data_v, str) or not utf8_ok(data_v):
                return 400, json_bytes({"error": "data must be a string"})
            if len(data_v) > MAX_DATA:
                return 413, json_bytes({"error": "data too long"})
            data_s = data_v
            data_b = data_v.encode("utf-8")
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[tuple[int, bytes]] = loop.create_future()
        op = WriteOp(
            kind=kind,
            id_s=id_v,
            id_b=id_v.encode("utf-8"),
            key_b=key_v.encode("utf-8"),
            data_s=data_s,
            data_b=data_b,
            fut=fut,
        )
        self.queue.put(op)
        return await fut

    async def _since(self, query: str) -> tuple[int, bytes]:
        try:
            pairs = parse_qsl(query, keep_blank_values=True, errors="strict")
        except ValueError:
            return 400, json_bytes({"error": "bad query"})
        params: dict[str, str] = {}
        for k, v in pairs:
            params.setdefault(k, v)

        def num(name: str, default: int | None) -> int | None:
            raw = params.get(name)
            if raw is None:
                return default
            if not UINT_RE.fullmatch(raw):
                raise HttpError(400, f"{name} must be a non-negative integer")
            return int(raw)

        try:
            n = num("n", None)
            limit = num("limit", 100)
            wait_ms = num("wait_ms", 0)
        except HttpError as e:
            return e.status, json_bytes({"error": e.msg})
        if n is None:
            return 400, json_bytes({"error": "n is required"})
        assert limit is not None and wait_ms is not None
        if not 1 <= limit <= 1000:
            return 400, json_bytes({"error": "limit must be 1 to 1000"})
        if not 0 <= wait_ms <= 30000:
            return 400, json_bytes({"error": "wait_ms must be 0 to 30000"})
        if n > self.last:
            return 410, json_bytes({"error": "n is above the last change", "last": self.last})
        if n == self.last and wait_ms > 0:
            await self._wait(n, wait_ms / 1000.0)
        upto = self.last
        frags: list[str]
        if n >= upto:
            frags = []
        elif self.cache.covers(n):
            frags = self.cache.get(n, upto, limit)
        else:
            loop = asyncio.get_running_loop()
            try:
                frags = await loop.run_in_executor(self.pool, self.reader.rows, n, upto, limit)
            except Exception as exc:
                log(f"read failed: {exc!r}")
                return 500, json_bytes({"error": "read failed"})
        text = '{"changes":[' + ",".join(frags) + '],"last":' + str(upto) + "}"
        return 200, text.encode("utf-8")

    async def _route(self, method: str, target: str, body: bytes) -> tuple[int, bytes]:
        try:
            parts = urlsplit(target)
        except ValueError:
            return 400, json_bytes({"error": "bad target"})
        path = parts.path
        if path == "/put":
            if method != "POST":
                return 405, json_bytes({"error": "method not allowed"})
            return await self._write(body, PUT)
        if path == "/remove":
            if method != "POST":
                return 405, json_bytes({"error": "method not allowed"})
            return await self._write(body, REMOVE)
        if path == "/since":
            if method != "GET":
                return 405, json_bytes({"error": "method not allowed"})
            return await self._since(parts.query)
        return 404, json_bytes({"error": "not found"})

    # ---- HTTP ----

    @staticmethod
    def _parse_head(head: bytes) -> tuple[str, str, dict[str, str], bool]:
        text = head.decode("latin-1")
        lines = text.split("\r\n")
        request_line = lines[0]
        parts = request_line.split(" ")
        if len(parts) != 3:
            raise HttpError(400, "bad request line")
        method, target, version = parts
        if version not in ("HTTP/1.1", "HTTP/1.0") or not method or not target:
            raise HttpError(400, "bad request line")
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if not line:
                continue
            name, sep, value = line.partition(":")
            if not sep or not name or name != name.strip():
                raise HttpError(400, "bad header")
            lname = name.lower()
            v = value.strip()
            if lname in headers:
                if lname == "content-length":
                    if headers[lname] != v:
                        raise HttpError(400, "conflicting content-length")
                    continue
                headers[lname] = headers[lname] + ", " + v
            else:
                headers[lname] = v
        tokens = {t.strip().lower() for t in headers.get("connection", "").split(",")}
        if version == "HTTP/1.1":
            keep = "close" not in tokens
        else:
            keep = "keep-alive" in tokens
        return method, target, headers, keep

    @staticmethod
    async def _read_body(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter, headers: dict[str, str]
    ) -> bytes:
        expect = headers.get("expect", "").strip().lower() == "100-continue"
        te = headers.get("transfer-encoding")
        if te is not None:
            if te.strip().lower() != "chunked":
                raise HttpError(501, "unsupported transfer-encoding")
            if expect:
                writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
            parts: list[bytes] = []
            total = 0
            while True:
                line = await reader.readuntil(b"\r\n")
                size_s = line[:-2].split(b";", 1)[0].strip().decode("latin-1")
                if not HEX_RE.fullmatch(size_s):
                    raise HttpError(400, "bad chunk")
                size = int(size_s, 16)
                if size == 0:
                    while True:
                        t = await reader.readuntil(b"\r\n")
                        if t == b"\r\n":
                            break
                    break
                total += size
                if total > MAX_BODY:
                    raise HttpError(413, "body too large")
                parts.append(await reader.readexactly(size))
                if await reader.readexactly(2) != b"\r\n":
                    raise HttpError(400, "bad chunk")
            return b"".join(parts)
        cl = headers.get("content-length")
        if cl is None:
            return b""
        if not CL_RE.fullmatch(cl):
            raise HttpError(400, "bad content-length")
        length = int(cl)
        if length > MAX_BODY:
            raise HttpError(413, "body too large")
        if length == 0:
            return b""
        if expect:
            writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
        return await reader.readexactly(length)

    @staticmethod
    async def _send(writer: asyncio.StreamWriter, status: int, payload: bytes, close: bool) -> None:
        head = (
            f"HTTP/1.1 {status} {REASONS.get(status, 'Unknown')}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {len(payload)}\r\n"
        )
        if close:
            head += "Connection: close\r\n"
        head += "\r\n"
        writer.write(head.encode("ascii"))
        if payload:
            writer.write(payload)
        await asyncio.wait_for(writer.drain(), WRITE_TIMEOUT)

    async def _serve_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                try:
                    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), IDLE_TIMEOUT)
                except asyncio.LimitOverrunError:
                    await self._send(writer, 431, json_bytes({"error": "headers too large"}), True)
                    return
                except (asyncio.IncompleteReadError, TimeoutError):
                    return
                head = head.lstrip(b"\r\n")
                try:
                    if not head:
                        raise HttpError(400, "empty request")
                    method, target, headers, keep = self._parse_head(head)
                    body = await asyncio.wait_for(
                        self._read_body(reader, writer, headers), BODY_TIMEOUT
                    )
                except HttpError as e:
                    await self._send(writer, e.status, json_bytes({"error": e.msg}), True)
                    return
                except asyncio.LimitOverrunError:
                    await self._send(writer, 400, json_bytes({"error": "bad chunk"}), True)
                    return
                try:
                    status, payload = await self._route(method, target, body)
                except Exception:
                    log(traceback.format_exc())
                    status, payload = 500, json_bytes({"error": "internal error"})
                await self._send(writer, status, payload, not keep)
                if not keep:
                    return
        except (ConnectionError, asyncio.IncompleteReadError, TimeoutError, OSError):
            pass
        except asyncio.CancelledError:
            raise
        except Exception:
            log(traceback.format_exc())
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def run(self, port: int) -> None:
        self.loop = asyncio.get_running_loop()
        t = threading.Thread(target=self._writer_main, name="writer", daemon=True)
        t.start()
        server = await asyncio.start_server(
            self._serve_client,
            host="127.0.0.1",
            port=port,
            limit=STREAM_LIMIT,
            backlog=1024,
        )
        log(f"listening on 127.0.0.1:{port}, last={self.last}")
        async with server:
            await server.serve_forever()


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    data_dir = os.environ.get("DATA_DIR", ".")
    app = App(data_dir)
    try:
        asyncio.run(app.run(port))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
