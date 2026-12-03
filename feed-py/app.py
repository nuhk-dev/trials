"""Change feed: one ordered, durable list of changes served over HTTP.

Storage is SQLite in WAL mode with synchronous=FULL. A single writer thread
group-commits puts/removes; readers use per-thread connections in a small pool.
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import asyncio
import json
import os
import queue
import re
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable
from urllib.parse import parse_qs

OP_PUT = 1
OP_REMOVE = 2

MAX_STR = 200
MAX_DATA = 32768
MAX_BODY = 1 << 20  # bytes of HTTP body accepted
MAX_LINE = 16384  # bytes per request/header line
MAX_HEADERS = 100
REQUEST_TIMEOUT = 60.0  # seconds to receive a whole request (incl. keep-alive idle)
WRITE_TIMEOUT = 60.0  # seconds to hand a response to a slow client
# Bytes of encoded changes per /since answer (at least one change). Large
# enough that `limit` full-size changes of plain text always fit, so a reader
# asking for 1000 changes gets 1000 when they exist.
RESPONSE_CAP = 48_000_000
MAX_BATCH = 512
READ_THREADS = 8
READ_SLOTS = 3  # concurrent /since reads building answers (bounds memory)

INT_RE = re.compile(r"[0-9]{1,1000}")
CL_RE = re.compile(r"[0-9]{1,15}")

REASONS: dict[int, str] = {
    100: "Continue",
    200: "OK",
    400: "Bad Request",
    404: "Not Found",
    405: "Method Not Allowed",
    409: "Conflict",
    410: "Gone",
    413: "Payload Too Large",
    500: "Internal Server Error",
    507: "Insufficient Storage",
}

# (op, id, data, key) with strings stored as UTF-8 (surrogatepass) bytes.
Op = tuple[int, bytes, bytes | None, bytes]
# (status, n)
Result = tuple[int, int]
# An HTTP answer body: one buffer, or chunks written in order (not joined).
Body = bytes | list[bytes]


def enc(s: str) -> bytes:
    return s.encode("utf-8", "surrogatepass")


def dec(b: Any) -> str:
    return bytes(b).decode("utf-8", "surrogatepass")


def error_body(msg: str) -> bytes:
    return json.dumps({"error": msg}).encode("ascii")


def open_db(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(
        path, timeout=10.0, isolation_level=None, check_same_thread=False
    )
    conn.execute("PRAGMA busy_timeout=10000")
    conn.execute("PRAGMA synchronous=FULL")
    conn.execute("PRAGMA fullfsync=ON")
    conn.execute("PRAGMA checkpoint_fullfsync=ON")
    conn.execute("PRAGMA temp_store=MEMORY")
    conn.execute("PRAGMA cache_size=-4000")
    return conn


def fsync_dir(path: str) -> None:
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


class Store:
    """Owns the database file; serves reads from per-thread connections."""

    def __init__(self, data_dir: str) -> None:
        self.path = os.path.join(data_dir, "feed.db")
        # Kept open for the whole process so that no other connection is ever
        # the last one to close (which would checkpoint and delete the WAL/shm).
        self._keeper = open_db(self.path)
        self._keeper.execute("PRAGMA journal_mode=WAL").fetchone()
        self._keeper.execute(
            "CREATE TABLE IF NOT EXISTS changes ("
            "n INTEGER PRIMARY KEY, op INTEGER NOT NULL, id BLOB NOT NULL, data BLOB)"
        )
        self._keeper.execute(
            "CREATE TABLE IF NOT EXISTS keys (k BLOB PRIMARY KEY, n INTEGER NOT NULL) WITHOUT ROWID"
        )
        self._keeper.execute(
            "CREATE TABLE IF NOT EXISTS ids (id BLOB PRIMARY KEY) WITHOUT ROWID"
        )
        fsync_dir(data_dir)
        self._local = threading.local()

    def current_last(self) -> int:
        row = self._keeper.execute("SELECT COALESCE(MAX(n), 0) FROM changes").fetchone()
        return int(row[0])

    def _reader(self) -> sqlite3.Connection:
        conn: sqlite3.Connection | None = getattr(self._local, "conn", None)
        if conn is None:
            conn = open_db(self.path)
            self._local.conn = conn
        return conn

    def _drop_reader(self) -> None:
        conn: sqlite3.Connection | None = getattr(self._local, "conn", None)
        self._local.conn = None
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    def read_since(self, n: int, limit: int) -> tuple[int, list[bytes] | None]:
        """Returns (last, encoded changes) or (last, None) when n > last."""
        try:
            return self._read_since(n, limit)
        except Exception:
            self._drop_reader()
            raise

    def _read_since(self, n: int, limit: int) -> tuple[int, list[bytes] | None]:
        conn = self._reader()
        conn.execute("BEGIN")
        try:
            row = conn.execute("SELECT COALESCE(MAX(n), 0) FROM changes").fetchone()
            last = int(row[0])
            if n > last:
                return last, None
            parts: list[bytes] = []
            total = 0
            cur = conn.execute(
                "SELECT n, op, id, data FROM changes WHERE n > ? ORDER BY n LIMIT ?",
                (n, limit),
            )
            try:
                for cn, op, ident, data in cur:
                    id_json = json.dumps(dec(ident))
                    sep = "," if parts else ""
                    if op == OP_PUT:
                        data_json = json.dumps(dec(data if data is not None else b""))
                        item = (
                            f'{sep}{{"n":{int(cn)},"id":{id_json},"op":"put","data":{data_json}}}'
                        )
                    else:
                        item = f'{sep}{{"n":{int(cn)},"id":{id_json},"op":"remove"}}'
                    b = item.encode("ascii")
                    parts.append(b)
                    total += len(b)
                    if total >= RESPONSE_CAP:
                        break
            finally:
                cur.close()
            return last, parts
        finally:
            try:
                conn.execute("COMMIT")
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except Exception:
                    pass


class Writer:
    """Single thread that applies writes in group-committed transactions."""

    def __init__(
        self,
        path: str,
        loop: asyncio.AbstractEventLoop,
        notify: Callable[[int], None],
    ) -> None:
        self._path = path
        self._loop = loop
        self._notify = notify
        self._q: queue.SimpleQueue[tuple[Op, asyncio.Future[Result]]] = queue.SimpleQueue()
        self._conn: sqlite3.Connection | None = None
        self._thread = threading.Thread(target=self._run, name="writer", daemon=True)

    def start(self) -> None:
        self._thread.start()

    def submit(self, op: Op) -> asyncio.Future[Result]:
        fut: asyncio.Future[Result] = self._loop.create_future()
        self._q.put((op, fut))
        return fut

    def _get_conn(self) -> sqlite3.Connection:
        if self._conn is None:
            self._conn = open_db(self._path)
        return self._conn

    def _reset(self) -> None:
        conn = self._conn
        self._conn = None
        if conn is not None:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            try:
                conn.close()
            except Exception:
                pass

    def _run(self) -> None:
        while True:
            item = self._q.get()
            batch = [item]
            while len(batch) < MAX_BATCH:
                try:
                    batch.append(self._q.get_nowait())
                except queue.Empty:
                    break
            ops = [b[0] for b in batch]
            futs = [b[1] for b in batch]
            results: list[Result]
            last = 0
            try:
                try:
                    results, last = self._txn(ops)
                except Exception:
                    # Retry one by one so that requests needing no write
                    # (duplicates, 404, 409) still get their real answer.
                    self._reset()
                    results = []
                    for op in ops:
                        try:
                            r, lst = self._txn([op])
                            results.extend(r)
                            last = max(last, lst)
                        except Exception:
                            self._reset()
                            results.append((507, 0))
            except BaseException:
                results = [(500, 0)] * len(ops)
            try:
                self._loop.call_soon_threadsafe(self._deliver, futs, results, last)
            except RuntimeError:
                return

    def _deliver(
        self, futs: list[asyncio.Future[Result]], results: list[Result], last: int
    ) -> None:
        if last > 0:
            self._notify(last)
        for fut, res in zip(futs, results):
            if not fut.done():
                fut.set_result(res)

    def _txn(self, ops: list[Op]) -> tuple[list[Result], int]:
        conn = self._get_conn()
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute("SELECT COALESCE(MAX(n), 0) FROM changes").fetchone()
            nxt = int(row[0]) + 1
            out: list[Result] = []
            for kind, ident, data, key in ops:
                krow = conn.execute("SELECT n FROM keys WHERE k = ?", (key,)).fetchone()
                if krow is not None:
                    n0 = int(krow[0])
                    ch = conn.execute(
                        "SELECT op, id, data FROM changes WHERE n = ?", (n0,)
                    ).fetchone()
                    same = (
                        ch is not None
                        and int(ch[0]) == kind
                        and bytes(ch[1]) == ident
                        and (
                            kind == OP_REMOVE
                            or (ch[2] is not None and bytes(ch[2]) == data)
                        )
                    )
                    out.append((200, n0) if same else (409, 0))
                    continue
                if kind == OP_REMOVE:
                    cur = conn.execute("DELETE FROM ids WHERE id = ?", (ident,))
                    if cur.rowcount < 1:
                        out.append((404, 0))
                        continue
                    conn.execute(
                        "INSERT INTO changes (n, op, id, data) VALUES (?, ?, ?, NULL)",
                        (nxt, OP_REMOVE, ident),
                    )
                else:
                    conn.execute("INSERT OR IGNORE INTO ids (id) VALUES (?)", (ident,))
                    conn.execute(
                        "INSERT INTO changes (n, op, id, data) VALUES (?, ?, ?, ?)",
                        (nxt, OP_PUT, ident, data if data is not None else b""),
                    )
                conn.execute("INSERT INTO keys (k, n) VALUES (?, ?)", (key, nxt))
                out.append((200, nxt))
                nxt += 1
            conn.execute("COMMIT")
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            raise
        return out, nxt - 1


class HttpError(Exception):
    def __init__(self, status: int, msg: str = "bad request") -> None:
        super().__init__(msg)
        self.status = status
        self.msg = msg


class Request:
    def __init__(self, method: str, target: str, body: bytes, close: bool) -> None:
        self.method = method
        self.target = target
        self.body = body
        self.close = close


async def read_line(reader: asyncio.StreamReader) -> bytes:
    try:
        return await reader.readuntil(b"\n")
    except asyncio.LimitOverrunError:
        raise HttpError(400, "line too long")


async def read_chunked(reader: asyncio.StreamReader) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        line = (await read_line(reader)).strip()
        size_s = line.split(b";", 1)[0].strip()
        try:
            size = int(size_s.decode("ascii"), 16)
        except (ValueError, UnicodeDecodeError):
            raise HttpError(400, "bad chunk")
        if size < 0:
            raise HttpError(400, "bad chunk")
        if size == 0:
            # trailers
            for _ in range(MAX_HEADERS + 1):
                t = await read_line(reader)
                if not t.strip():
                    return b"".join(chunks)
            raise HttpError(400, "too many trailers")
        total += size
        if total > MAX_BODY:
            raise HttpError(413, "body too large")
        chunks.append(await reader.readexactly(size))
        crlf = await read_line(reader)
        if crlf.strip():
            raise HttpError(400, "bad chunk")


async def read_request(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter
) -> Request | None:
    line = b""
    blank = 0
    while not line.strip():
        try:
            line = await reader.readuntil(b"\n")
        except asyncio.IncompleteReadError as e:
            if not e.partial.strip():
                return None
            raise HttpError(400, "truncated request")
        except asyncio.LimitOverrunError:
            raise HttpError(400, "line too long")
        blank += 1
        if blank > 10:
            raise HttpError(400, "bad request line")
    parts = line.decode("latin-1").strip().split()
    if len(parts) != 3:
        raise HttpError(400, "bad request line")
    method, target, version = parts
    if version not in ("HTTP/1.1", "HTTP/1.0"):
        raise HttpError(400, "bad version")
    headers: dict[str, str] = {}
    count = 0
    while True:
        h = await read_line(reader)
        hs = h.decode("latin-1").strip()
        if not hs:
            break
        count += 1
        if count > MAX_HEADERS:
            raise HttpError(400, "too many headers")
        name, sep, value = hs.partition(":")
        if not sep or not name.strip():
            raise HttpError(400, "bad header")
        name = name.strip().lower()
        value = value.strip()
        if name in headers:
            headers[name] = headers[name] + ", " + value
        else:
            headers[name] = value
    conn_hdr = headers.get("connection", "").lower()
    if version == "HTTP/1.0":
        close = "keep-alive" not in conn_hdr
    else:
        close = "close" in conn_hdr
    expect = headers.get("expect", "").lower().strip()
    te = headers.get("transfer-encoding")
    body: bytes
    if te is not None:
        codings = [c.strip().lower() for c in te.split(",") if c.strip()]
        if codings != ["chunked"]:
            raise HttpError(400, "unsupported transfer-encoding")
        if expect == "100-continue" and version == "HTTP/1.1":
            writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
        body = await read_chunked(reader)
    else:
        cl = headers.get("content-length")
        if cl is None:
            body = b""
        else:
            cl = cl.strip()
            if not CL_RE.fullmatch(cl):
                raise HttpError(400, "bad content-length")
            size = int(cl)
            if size > MAX_BODY:
                raise HttpError(413, "body too large")
            if size > 0 and expect == "100-continue" and version == "HTTP/1.1":
                writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
            body = await reader.readexactly(size) if size > 0 else b""
    return Request(method, target, body, close)


def valid_str(v: object) -> bool:
    return isinstance(v, str) and 0 < len(v) <= MAX_STR


def parse_json_object(body: bytes) -> dict[str, Any]:
    try:
        obj = json.loads(body)
    except Exception:
        raise HttpError(400, "invalid json")
    if not isinstance(obj, dict):
        raise HttpError(400, "expected a json object")
    return obj


def int_param(
    qs: dict[str, list[str]], name: str, default: int | None, lo: int, hi: int | None
) -> int:
    vals = qs.get(name)
    if vals is None:
        if default is None:
            raise HttpError(400, f"{name} is required")
        return default
    if len(vals) != 1 or not INT_RE.fullmatch(vals[0]):
        raise HttpError(400, f"bad {name}")
    v = int(vals[0])
    if v < lo or (hi is not None and v > hi):
        raise HttpError(400, f"{name} out of range")
    return v


class App:
    def __init__(self, port: int, data_dir: str) -> None:
        self.port = port
        self.data_dir = data_dir
        self.last_seen = 0
        self.waiters: set[asyncio.Future[None]] = set()
        self.store: Store | None = None
        self.writer: Writer | None = None
        self.pool = ThreadPoolExecutor(max_workers=READ_THREADS, thread_name_prefix="reader")
        self.read_slots = asyncio.Semaphore(READ_SLOTS)

    def notify(self, last: int) -> None:
        if last > self.last_seen:
            self.last_seen = last
        waiters = self.waiters
        self.waiters = set()
        for f in waiters:
            if not f.done():
                f.set_result(None)

    async def serve(self) -> None:
        loop = asyncio.get_running_loop()
        self.store = Store(self.data_dir)
        self.last_seen = self.store.current_last()
        self.writer = Writer(self.store.path, loop, self.notify)
        self.writer.start()
        server = await asyncio.start_server(
            self.client, "127.0.0.1", self.port, limit=MAX_LINE, backlog=1024
        )
        async with server:
            await server.serve_forever()

    async def send(
        self, w: asyncio.StreamWriter, status: int, body: Body, close: bool
    ) -> None:
        length = len(body) if isinstance(body, bytes) else sum(len(c) for c in body)
        head = (
            f"HTTP/1.1 {status} {REASONS.get(status, 'Unknown')}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {length}\r\n"
        )
        if status == 405:
            head += "Allow: GET, POST\r\n"
        if close:
            head += "Connection: close\r\n"
        head += "\r\n"
        if isinstance(body, bytes):
            w.write(head.encode("latin-1") + body)
        else:
            w.write(head.encode("latin-1"))
            for chunk in body:
                w.write(chunk)
        await asyncio.wait_for(w.drain(), WRITE_TIMEOUT)

    async def client(self, reader: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            while True:
                try:
                    req = await asyncio.wait_for(read_request(reader, w), REQUEST_TIMEOUT)
                except HttpError as e:
                    await self.send(w, e.status, error_body(e.msg), True)
                    break
                except Exception:
                    break
                if req is None:
                    break
                body: Body
                try:
                    status, body = await self.dispatch(req)
                except HttpError as e:
                    status, body = e.status, error_body(e.msg)
                except Exception:
                    status, body = 500, error_body("internal error")
                await self.send(w, status, body, req.close)
                if req.close:
                    break
        except Exception:
            pass
        finally:
            try:
                w.close()
            except Exception:
                pass

    async def dispatch(self, req: Request) -> tuple[int, Body]:
        path, _, query = req.target.partition("?")
        if path == "/put":
            if req.method != "POST":
                return 405, error_body("method not allowed")
            return await self.do_put(req.body)
        if path == "/remove":
            if req.method != "POST":
                return 405, error_body("method not allowed")
            return await self.do_remove(req.body)
        if path == "/since":
            if req.method != "GET":
                return 405, error_body("method not allowed")
            return await self.do_since(query)
        return 404, error_body("not found")

    async def write(self, op: Op) -> tuple[int, bytes]:
        assert self.writer is not None
        status, n = await self.writer.submit(op)
        if status == 200:
            return 200, b'{"n":' + str(n).encode("ascii") + b"}"
        if status == 404:
            return 404, error_body("id does not exist")
        if status == 409:
            return 409, error_body("key reused with a different request")
        if status == 507:
            return 507, error_body("disk full")
        return 500, error_body("internal error")

    async def do_put(self, body: bytes) -> tuple[int, bytes]:
        obj = parse_json_object(body)
        ident = obj.get("id")
        key = obj.get("key")
        data = obj.get("data")
        if isinstance(data, str) and len(data) > MAX_DATA:
            raise HttpError(413, "data too long")
        if not valid_str(ident) or not valid_str(key) or not isinstance(data, str):
            raise HttpError(400, "id, key and data must be valid strings")
        assert isinstance(ident, str) and isinstance(key, str)
        return await self.write((OP_PUT, enc(ident), enc(data), enc(key)))

    async def do_remove(self, body: bytes) -> tuple[int, bytes]:
        obj = parse_json_object(body)
        ident = obj.get("id")
        key = obj.get("key")
        if not valid_str(ident) or not valid_str(key):
            raise HttpError(400, "id and key must be valid strings")
        assert isinstance(ident, str) and isinstance(key, str)
        return await self.write((OP_REMOVE, enc(ident), None, enc(key)))

    async def do_since(self, query: str) -> tuple[int, Body]:
        try:
            qs = parse_qs(query, keep_blank_values=True, max_num_fields=50)
        except ValueError:
            raise HttpError(400, "bad query")
        # No upper bound: any n above the last number is 410, however large.
        n = int_param(qs, "n", None, 0, None)
        limit = int_param(qs, "limit", 100, 1, 1000)
        wait_ms = int_param(qs, "wait_ms", 0, 0, 30000)
        assert self.store is not None
        store = self.store
        loop = asyncio.get_running_loop()
        deadline = loop.time() + wait_ms / 1000.0
        while True:
            async with self.read_slots:
                last, parts = await loop.run_in_executor(
                    self.pool, store.read_since, n, limit
                )
            if parts is None:
                return 410, (
                    b'{"error":"n is above the last change","last":'
                    + str(last).encode("ascii")
                    + b"}"
                )
            if parts or wait_ms == 0:
                break
            remaining = deadline - loop.time()
            if remaining <= 0:
                break
            if self.last_seen > n:
                continue
            fut: asyncio.Future[None] = loop.create_future()
            self.waiters.add(fut)
            try:
                await asyncio.wait({fut}, timeout=remaining)
            finally:
                self.waiters.discard(fut)
                if not fut.done():
                    fut.cancel()
        tail = b'],"last":' + str(last).encode("ascii") + b"}"
        if not parts:
            return 200, b'{"changes":[' + tail
        chunks: list[bytes] = [b'{"changes":[']
        chunks.extend(parts)
        chunks.append(tail)
        return 200, chunks


def raise_fd_limit() -> None:
    try:
        import resource

        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        target = hard if hard != resource.RLIM_INFINITY else 65536
        target = min(target, 65536)
        if soft == resource.RLIM_INFINITY or soft >= target:
            return
        resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
    except Exception:
        pass


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    data_dir = os.environ.get("DATA_DIR", ".")
    raise_fd_limit()
    app = App(port, data_dir)
    try:
        asyncio.run(app.serve())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
