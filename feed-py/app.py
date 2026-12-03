"""Change feed: an ordered, durable list of changes served over HTTP.

Standard library only. Storage is SQLite in WAL mode with synchronous=FULL;
one writer thread group-commits requests, reader threads serve /since.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import queue
import sqlite3
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import unquote_plus

sys.dont_write_bytecode = True

MAX_ID = 200
MAX_DATA = 32768
MAX_BODY = 1024 * 1024
MAX_HEAD = 64 * 1024
RESPONSE_CAP = 512 * 1024
MAX_BATCH = 256
IDLE_TIMEOUT = 300.0
BODY_TIMEOUT = 30.0
WRITE_TIMEOUT = 60.0
READER_THREADS = 4
# Free space kept back so SQLite itself never meets a full disk mid-commit
# (WAL frames, wal-index growth, checkpoint bookkeeping).
RESERVE_BASE = 2 * 1024 * 1024
# Worst-case WAL bytes for one change besides its text: b-tree, index and
# overflow pages are written as whole 4 KB frames.
CHANGE_OVERHEAD = 64 * 1024

OP_PUT = 0
OP_REMOVE = 1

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

Result = tuple[int, dict[str, Any]]


class HttpError(Exception):
    def __init__(self, status: int, close: bool = False) -> None:
        super().__init__(status)
        self.status = status
        self.close = close


@dataclass
class WriteReq:
    op: int
    id: str
    key: str
    data: str | None
    fp: bytes
    cost: int
    loop: asyncio.AbstractEventLoop
    fut: asyncio.Future[Result] = field(repr=False)


def _set_result(fut: asyncio.Future[Result], res: Result) -> None:
    if not fut.done():
        fut.set_result(res)


def fingerprint(op: int, id_: str, data: str | None) -> bytes:
    raw = json.dumps([op, id_, data], ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("ascii")).digest()


def open_db(path: str, readonly: bool = False) -> sqlite3.Connection:
    conn = sqlite3.connect(path, isolation_level=None, check_same_thread=False, timeout=30.0)
    conn.execute("PRAGMA busy_timeout=30000")
    if not readonly:
        conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=FULL")
    conn.execute("PRAGMA fullfsync=ON")
    conn.execute("PRAGMA checkpoint_fullfsync=ON")
    conn.execute("PRAGMA cache_size=-4000")
    conn.execute("PRAGMA temp_store=MEMORY")
    if readonly:
        conn.execute("PRAGMA query_only=ON")
    else:
        conn.execute("PRAGMA journal_size_limit=67108864")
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


def free_bytes(path: str) -> int | None:
    try:
        st = os.statvfs(path)
    except (OSError, AttributeError):
        return None
    return int(st.f_bavail) * int(st.f_frsize)


def change_cost(id_: str, key: str, data: str | None) -> int:
    size = len(id_.encode("utf-8")) + len(key.encode("utf-8"))
    if data is not None:
        size += len(data.encode("utf-8"))
    return CHANGE_OVERHEAD + 2 * size


class Store:
    def __init__(self, data_dir: str) -> None:
        self.data_dir = data_dir
        self.path = os.path.join(data_dir, "feed.db")
        self._tl = threading.local()
        self.q: queue.Queue[WriteReq] = queue.Queue()
        self.on_commit: Callable[[int], None] | None = None  # runs on the loop
        self.loop: asyncio.AbstractEventLoop | None = None
        self.wconn: sqlite3.Connection | None = None
        # Held open for the whole run so the WAL and its index are never
        # checkpointed away and re-created (which needs space) mid-run.
        self.anchor: sqlite3.Connection | None = None

    # ---- startup -------------------------------------------------------
    def init(self) -> int:
        conn = open_db(self.path)
        try:
            has = conn.execute(
                "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='changes'"
            ).fetchone()[0]
            if not has:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS changes ("
                    " n INTEGER PRIMARY KEY,"
                    " id TEXT NOT NULL,"
                    " op INTEGER NOT NULL,"
                    " data TEXT,"
                    " key TEXT NOT NULL,"
                    " fp BLOB NOT NULL)"
                )
                conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS changes_key ON changes(key)")
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS live (id TEXT PRIMARY KEY) WITHOUT ROWID"
                )
                conn.execute("COMMIT")
                fsync_dir(self.data_dir)
            last = int(conn.execute("SELECT COALESCE(MAX(n), 0) FROM changes").fetchall()[0][0])
        except BaseException:
            conn.close()
            raise
        # Keep this connection as the writer's: closing the only connection
        # would checkpoint and delete the WAL, which must then be re-created.
        self.wconn = conn
        try:
            anchor = open_db(self.path, readonly=True)
            anchor.execute("SELECT n FROM changes ORDER BY n DESC LIMIT 1").fetchall()
            self.anchor = anchor
        except sqlite3.Error:
            self.anchor = None
        return last

    def start_writer(self) -> None:
        t = threading.Thread(target=self._writer_loop, name="writer", daemon=True)
        t.start()

    # ---- writer --------------------------------------------------------
    def _writer_loop(self) -> None:
        while True:
            first = self.q.get()
            batch = [first]
            while len(batch) < MAX_BATCH:
                try:
                    batch.append(self.q.get_nowait())
                except queue.Empty:
                    break
            try:
                self._process(batch)
            except BaseException:  # never let the writer die
                for req in batch:
                    req.loop.call_soon_threadsafe(_set_result, req.fut, (500, {"error": "internal"}))

    def _process(self, batch: list[WriteReq]) -> None:
        try:
            results, new_last = self._apply(batch)
        except Exception as exc:
            self._recover()
            if len(batch) > 1:
                for req in batch:
                    self._process([req])
                return
            if isinstance(exc, (sqlite3.Error, OSError)):
                res: Result = (507, {"error": "insufficient storage"})
            else:
                res = (500, {"error": "internal"})
            req = batch[0]
            req.loop.call_soon_threadsafe(_set_result, req.fut, res)
            return
        if new_last is not None and self.loop is not None and self.on_commit is not None:
            # Scheduled before the answers, so readers know the new last first.
            self.loop.call_soon_threadsafe(self.on_commit, new_last)
        for req, r in zip(batch, results):
            req.loop.call_soon_threadsafe(_set_result, req.fut, r)

    def _recover(self) -> None:
        conn = self.wconn
        if conn is None:
            return
        try:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
        except Exception:
            try:
                conn.close()
            except Exception:
                pass
            self.wconn = None

    def _apply(self, batch: list[WriteReq]) -> tuple[list[Result], int | None]:
        if self.wconn is None:
            self.wconn = open_db(self.path)
        conn = self.wconn
        # Space check before anything touches the disk: a change that might
        # not fit is answered 507 and never reaches SQLite, so SQLite never
        # half-writes a commit on a full disk. Lookups (repeat key, 409, 404)
        # need no space and still answer.
        free = free_bytes(self.data_dir)
        budget: int | None = None if free is None else free - RESERVE_BASE
        used = 0
        conn.execute("BEGIN IMMEDIATE")
        last = int(conn.execute("SELECT COALESCE(MAX(n), 0) FROM changes").fetchall()[0][0])
        start = last
        results: list[Result] = []
        for req in batch:
            row = conn.execute("SELECT n, fp FROM changes WHERE key = ?", (req.key,)).fetchone()
            if row is not None:
                if bytes(row[1]) == req.fp:
                    results.append((200, {"n": int(row[0])}))
                else:
                    results.append((409, {"error": "key used with a different request"}))
                continue
            if req.op == OP_REMOVE:
                if conn.execute("SELECT 1 FROM live WHERE id = ?", (req.id,)).fetchone() is None:
                    results.append((404, {"error": "no such id"}))
                    continue
            if budget is not None and used + req.cost > budget:
                results.append((507, {"error": "insufficient storage"}))
                continue
            used += req.cost
            if req.op == OP_REMOVE:
                conn.execute("DELETE FROM live WHERE id = ?", (req.id,))
            else:
                conn.execute("INSERT OR IGNORE INTO live(id) VALUES (?)", (req.id,))
            last += 1
            conn.execute(
                "INSERT INTO changes(n, id, op, data, key, fp) VALUES (?, ?, ?, ?, ?, ?)",
                (last, req.id, req.op, req.data, req.key, req.fp),
            )
            results.append((200, {"n": last}))
        conn.execute("COMMIT")
        return results, (last if last != start else None)

    # ---- readers -------------------------------------------------------
    def _reader_conn(self) -> sqlite3.Connection:
        conn: sqlite3.Connection | None = getattr(self._tl, "conn", None)
        if conn is None:
            conn = open_db(self.path, readonly=True)
            self._tl.conn = conn
        return conn

    def _drop_reader_conn(self) -> None:
        conn: sqlite3.Connection | None = getattr(self._tl, "conn", None)
        self._tl.conn = None
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    def read_since(self, n: int, bound: int, limit: int) -> bytes:
        try:
            return self._read_since(n, bound, limit)
        except sqlite3.Error:
            self._drop_reader_conn()
            return self._read_since(n, bound, limit)

    def _read_since(self, n: int, bound: int, limit: int) -> bytes:
        conn = self._reader_conn()
        cur = conn.execute(
            "SELECT n, id, op, data FROM changes WHERE n > ? AND n <= ? ORDER BY n LIMIT ?",
            (n, bound, limit),
        )
        parts: list[str] = []
        size = 0
        try:
            for row in cur:
                item: dict[str, Any] = {"n": int(row[0]), "id": row[1]}
                if int(row[2]) == OP_REMOVE:
                    item["op"] = "remove"
                else:
                    item["op"] = "put"
                    item["data"] = row[3] if row[3] is not None else ""
                s = json.dumps(item, ensure_ascii=False, separators=(",", ":"))
                parts.append(s)
                size += len(s)
                if size >= RESPONSE_CAP:
                    break
        finally:
            cur.close()
        body = '{"changes":[' + ",".join(parts) + '],"last":' + str(bound) + "}"
        return body.encode("utf-8")


def valid_text(v: Any, max_len: int, allow_empty: bool) -> bool:
    if not isinstance(v, str):
        return False
    if not allow_empty and len(v) == 0:
        return False
    if len(v) > max_len:
        return False
    try:
        v.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def parse_uint(s: str | None, lo: int, hi: int | None) -> int | None:
    if s is None or len(s) == 0 or len(s) > 40 or not s.isascii() or not s.isdigit():
        return None
    v = int(s)
    if v < lo or (hi is not None and v > hi):
        return None
    return v


class Server:
    def __init__(self, store: Store, last: int) -> None:
        self.store = store
        self.last = last
        self.event = asyncio.Event()
        self.read_pool = ThreadPoolExecutor(max_workers=READER_THREADS, thread_name_prefix="reader")
        self.loop = asyncio.get_running_loop()

    def on_commit(self, new_last: int) -> None:
        if new_last > self.last:
            self.last = new_last
            ev = self.event
            self.event = asyncio.Event()
            ev.set()

    # ---- HTTP plumbing ---------------------------------------------------
    async def handle_conn(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                keep = await self._one_request(reader, writer)
                if not keep:
                    break
        except Exception:
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def _send(
        self, writer: asyncio.StreamWriter, status: int, body: bytes, keep: bool
    ) -> None:
        head = "HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n" % (
            status,
            REASONS.get(status, "Status"),
            len(body),
        )
        if not keep:
            head += "Connection: close\r\n"
        head += "\r\n"
        writer.write(head.encode("ascii") + body)
        await asyncio.wait_for(writer.drain(), WRITE_TIMEOUT)

    async def _send_json(
        self, writer: asyncio.StreamWriter, status: int, payload: dict[str, Any], keep: bool
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        await self._send(writer, status, body, keep)

    async def _read_head(self, reader: asyncio.StreamReader) -> bytes | None:
        while True:
            try:
                head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), IDLE_TIMEOUT)
            except asyncio.LimitOverrunError:
                raise HttpError(400, close=True)
            except (asyncio.IncompleteReadError, TimeoutError, ConnectionError):
                return None
            stripped = head.lstrip(b"\r\n")
            if stripped:
                return stripped
            # Only blank lines: keep reading.

    async def _read_body(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        headers: dict[str, str],
    ) -> bytes:
        te = headers.get("transfer-encoding")
        cl = headers.get("content-length")
        expect = headers.get("expect", "").lower() == "100-continue"
        if te is not None:
            if te.strip().lower() != "chunked":
                raise HttpError(400, close=True)
            if expect:
                writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
            return await asyncio.wait_for(self._read_chunked(reader), BODY_TIMEOUT)
        if cl is not None:
            length = parse_uint(cl.strip(), 0, None)
            if length is None:
                raise HttpError(400, close=True)
            if length > MAX_BODY:
                raise HttpError(413, close=True)
            if length == 0:
                return b""
            if expect:
                writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
            try:
                return await asyncio.wait_for(reader.readexactly(length), BODY_TIMEOUT)
            except (asyncio.IncompleteReadError, TimeoutError):
                raise ConnectionError("body not received")
        return b""

    async def _read_chunked(self, reader: asyncio.StreamReader) -> bytes:
        chunks: list[bytes] = []
        total = 0
        while True:
            try:
                line = await reader.readuntil(b"\r\n")
            except asyncio.LimitOverrunError:
                raise HttpError(400, close=True)
            size_s = line[:-2].split(b";", 1)[0].strip()
            try:
                size = int(size_s, 16)
            except ValueError:
                raise HttpError(400, close=True)
            if size < 0:
                raise HttpError(400, close=True)
            if size == 0:
                while True:
                    trailer = await reader.readuntil(b"\r\n")
                    if trailer == b"\r\n":
                        break
                return b"".join(chunks)
            total += size
            if total > MAX_BODY:
                raise HttpError(413, close=True)
            chunk = await reader.readexactly(size + 2)
            if chunk[-2:] != b"\r\n":
                raise HttpError(400, close=True)
            chunks.append(chunk[:-2])

    async def _one_request(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> bool:
        try:
            head = await self._read_head(reader)
        except HttpError as e:
            await self._send_json(writer, e.status, {"error": "bad request"}, False)
            return False
        if head is None:
            return False
        lines = head.decode("latin-1").split("\r\n")
        parts = lines[0].split(" ")
        if len(parts) != 3 or not parts[2].startswith("HTTP/1."):
            await self._send_json(writer, 400, {"error": "bad request line"}, False)
            return False
        method, target, version = parts
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if not line:
                continue
            name, sep, value = line.partition(":")
            if not sep or not name.strip():
                await self._send_json(writer, 400, {"error": "bad header"}, False)
                return False
            headers[name.strip().lower()] = value.strip()
        conn_hdr = headers.get("connection", "").lower()
        if version == "HTTP/1.0":
            keep = "keep-alive" in conn_hdr
        else:
            keep = "close" not in conn_hdr

        try:
            body = await self._read_body(reader, writer, headers)
        except HttpError as e:
            await self._send_json(writer, e.status, {"error": REASONS.get(e.status, "error")}, False)
            return False
        except (ConnectionError, asyncio.IncompleteReadError, TimeoutError):
            return False

        try:
            status, payload = await self._dispatch(method, target, body)
        except Exception:
            status, payload = 500, {"error": "internal"}
        if isinstance(payload, bytes):
            await self._send(writer, status, payload, keep)
        else:
            await self._send_json(writer, status, payload, keep)
        return keep

    # ---- routing ---------------------------------------------------------
    async def _dispatch(
        self, method: str, target: str, body: bytes
    ) -> tuple[int, dict[str, Any] | bytes]:
        path, _, query = target.partition("?")
        if path == "/put" or path == "/remove":
            if method != "POST":
                return 405, {"error": "method not allowed"}
            return await self._write(OP_PUT if path == "/put" else OP_REMOVE, body)
        if path == "/since":
            if method != "GET":
                return 405, {"error": "method not allowed"}
            return await self._since(query)
        return 404, {"error": "not found"}

    async def _write(self, op: int, body: bytes) -> tuple[int, dict[str, Any] | bytes]:
        try:
            obj = json.loads(body)
        except (ValueError, RecursionError):
            return 400, {"error": "malformed json"}
        if not isinstance(obj, dict):
            return 400, {"error": "expected an object"}
        id_ = obj.get("id")
        key = obj.get("key")
        if not valid_text(id_, MAX_ID, False):
            return 400, {"error": "bad id"}
        if not valid_text(key, MAX_ID, False):
            return 400, {"error": "bad key"}
        assert isinstance(id_, str) and isinstance(key, str)
        data: str | None = None
        if op == OP_PUT:
            raw = obj.get("data")
            if not isinstance(raw, str):
                return 400, {"error": "bad data"}
            if len(raw) > MAX_DATA:
                return 413, {"error": "data too long"}
            if not valid_text(raw, MAX_DATA, True):
                return 400, {"error": "bad data"}
            data = raw
        fut: asyncio.Future[Result] = self.loop.create_future()
        req = WriteReq(
            op=op,
            id=id_,
            key=key,
            data=data,
            fp=fingerprint(op, id_, data),
            cost=change_cost(id_, key, data),
            loop=self.loop,
            fut=fut,
        )
        self.store.q.put(req)
        status, payload = await asyncio.shield(fut)
        return status, payload

    async def _since(self, query: str) -> tuple[int, dict[str, Any] | bytes]:
        params: dict[str, str] = {}
        try:
            for part in query.split("&"):
                if not part:
                    continue
                k, _, v = part.partition("=")
                k = unquote_plus(k, errors="strict")
                v = unquote_plus(v, errors="strict")
                if k not in params:
                    params[k] = v
        except UnicodeDecodeError:
            return 400, {"error": "bad query"}
        if "n" not in params:
            return 400, {"error": "n is required"}
        n = parse_uint(params["n"], 0, None)
        if n is None:
            return 400, {"error": "bad n"}
        limit = 100
        if "limit" in params:
            lv = parse_uint(params["limit"], 1, 1000)
            if lv is None:
                return 400, {"error": "bad limit"}
            limit = lv
        wait_ms = 0
        if "wait_ms" in params:
            wv = parse_uint(params["wait_ms"], 0, 30000)
            if wv is None:
                return 400, {"error": "bad wait_ms"}
            wait_ms = wv
        if n > self.last:
            return 410, {"error": "n is above the last change", "last": self.last}
        if n >= self.last and wait_ms > 0:
            deadline = self.loop.time() + wait_ms / 1000.0
            while self.last <= n:
                remaining = deadline - self.loop.time()
                if remaining <= 0:
                    break
                ev = self.event
                try:
                    await asyncio.wait_for(ev.wait(), remaining)
                except TimeoutError:
                    break
        bound = self.last
        if bound <= n:
            return 200, {"changes": [], "last": bound}
        body = await self.loop.run_in_executor(
            self.read_pool, self.store.read_since, n, bound, limit
        )
        return 200, body


async def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    data_dir = os.environ.get("DATA_DIR", ".")
    store = Store(data_dir)
    last = store.init()
    server = Server(store, last)
    store.loop = asyncio.get_running_loop()
    store.on_commit = server.on_commit
    store.start_writer()
    srv = await asyncio.start_server(
        server.handle_conn, host="127.0.0.1", port=port, backlog=1024, limit=MAX_HEAD
    )
    async with srv:
        await srv.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
