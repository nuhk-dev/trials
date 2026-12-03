"""Lease service: decides who holds each camera.

Standard library only. Single asyncio event loop; every decision is made
synchronously on the loop (so it is atomic), appended to a log, and no
answer is sent until the log holding everything the answer depends on has
been fsynced (group commit).
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qs, urlsplit

MAX_BODY: int = 64 * 1024
MAX_HEAD: int = 64 * 1024
MAX_STR: int = 200
MAX_TTL: int = 86_400_000
IDLE_TIMEOUT: float = 120.0
LOG_NAME: str = "leases.log"
TMP_NAME: str = "leases.log.tmp"

REASONS: dict[int, str] = {
    200: "OK",
    400: "Bad Request",
    404: "Not Found",
    405: "Method Not Allowed",
    409: "Conflict",
    413: "Payload Too Large",
    431: "Request Header Fields Too Large",
    500: "Internal Server Error",
}

POST_PATHS: frozenset[str] = frozenset({"/acquire", "/renew", "/release", "/write"})
GET_PATHS: frozenset[str] = frozenset({"/lease"})


def now_ms() -> int:
    return time.time_ns() // 1_000_000


@dataclass
class Camera:
    max_token: int = 0
    holder: str | None = None
    token: int = 0
    expiry: int = 0

    def live(self, now: int) -> bool:
        return self.holder is not None and self.expiry > now


class BadRequest(Exception):
    pass


class Store:
    """In-memory state plus an append-only, fsynced log of full camera states."""

    def __init__(self, data_dir: str) -> None:
        self.dir: str = data_dir
        self.path: str = os.path.join(data_dir, LOG_NAME)
        self.cams: dict[str, Camera] = {}
        self.pending: list[bytes] = []
        self.appended: int = 0
        self.synced: int = 0
        self.waiters: list[tuple[int, asyncio.Future[None]]] = []
        self.flushing: bool = False
        self.fd: int = -1

    # ---- startup -------------------------------------------------------

    def load(self) -> None:
        os.makedirs(self.dir, exist_ok=True)
        data = b""
        try:
            with open(self.path, "rb") as f:
                data = f.read()
        except FileNotFoundError:
            pass
        parts = data.split(b"\n")
        # The last part has no trailing newline: empty or a torn write. Drop it.
        for line in parts[:-1]:
            if not line:
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            self._apply(rec)
        self._compact()
        self.fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)

    def _apply(self, rec: Any) -> None:
        if not isinstance(rec, dict):
            return
        c = rec.get("c")
        m = rec.get("m")
        h = rec.get("h")
        t = rec.get("t")
        e = rec.get("e")
        if not isinstance(c, str) or type(m) is not int or type(t) is not int or type(e) is not int:
            return
        if h is not None and not isinstance(h, str):
            return
        cam = self.cams.get(c)
        if cam is None:
            cam = Camera()
            self.cams[c] = cam
        cam.max_token = max(cam.max_token, m)
        cam.holder = h
        cam.token = t
        cam.expiry = e

    def _compact(self) -> None:
        tmp = os.path.join(self.dir, TMP_NAME)
        now = now_ms()
        chunks: list[bytes] = []
        for name, cam in self.cams.items():
            if not cam.live(now):
                cam.holder = None
                cam.token = 0
                cam.expiry = 0
            chunks.append(self._record(name, cam))
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        try:
            self._write_all(fd, b"".join(chunks))
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self.path)
        self._sync_dir()

    def _sync_dir(self) -> None:
        try:
            dfd = os.open(self.dir, os.O_RDONLY)
        except OSError:
            return
        try:
            os.fsync(dfd)
        except OSError:
            pass
        finally:
            os.close(dfd)

    @staticmethod
    def _record(name: str, cam: Camera) -> bytes:
        rec = {"c": name, "m": cam.max_token, "h": cam.holder, "t": cam.token, "e": cam.expiry}
        return (json.dumps(rec, ensure_ascii=True, separators=(",", ":")) + "\n").encode("ascii")

    @staticmethod
    def _write_all(fd: int, buf: bytes) -> None:
        view = memoryview(buf)
        while view:
            n = os.write(fd, view)
            view = view[n:]

    # ---- group commit --------------------------------------------------

    def append(self, name: str, cam: Camera) -> None:
        self.pending.append(self._record(name, cam))
        self.appended += 1
        self._kick()

    def _kick(self) -> None:
        if not self.flushing and self.pending:
            self.flushing = True
            asyncio.get_running_loop().create_task(self._flush())

    def _write_sync(self, buf: bytes) -> None:
        self._write_all(self.fd, buf)
        os.fsync(self.fd)

    async def _flush(self) -> None:
        loop = asyncio.get_running_loop()
        try:
            while self.pending:
                buf = b"".join(self.pending)
                target = self.appended
                self.pending = []
                try:
                    await loop.run_in_executor(None, self._write_sync, buf)
                except BaseException as exc:  # disk failure: memory is ahead of disk
                    sys.stderr.write(f"fatal: log write failed: {exc!r}\n")
                    sys.stderr.flush()
                    os._exit(1)
                self.synced = target
                still: list[tuple[int, asyncio.Future[None]]] = []
                for n, fut in self.waiters:
                    if n <= target:
                        if not fut.done():
                            fut.set_result(None)
                    else:
                        still.append((n, fut))
                self.waiters = still
        finally:
            self.flushing = False
        self._kick()

    async def durable(self) -> None:
        """Wait until everything decided so far is on disk."""
        n = self.appended
        if self.synced >= n:
            return
        fut: asyncio.Future[None] = asyncio.get_running_loop().create_future()
        self.waiters.append((n, fut))
        self._kick()
        await fut

    # ---- operations (synchronous: atomic on the event loop) ------------

    def _cam(self, name: str) -> Camera:
        cam = self.cams.get(name)
        if cam is None:
            cam = Camera()
            self.cams[name] = cam
        return cam

    def acquire(self, camera: str, holder: str, ttl: int) -> tuple[int, dict[str, Any]]:
        now = now_ms()
        cam = self._cam(camera)
        if cam.live(now):
            return 409, {"holder": cam.holder}
        cam.max_token += 1
        cam.holder = holder
        cam.token = cam.max_token
        cam.expiry = now + ttl
        self.append(camera, cam)
        return 200, {"token": cam.token}

    def renew(self, camera: str, holder: str, token: int, ttl: int) -> tuple[int, dict[str, Any]]:
        now = now_ms()
        cam = self.cams.get(camera)
        if cam is None or not cam.live(now) or cam.holder != holder or cam.token != token:
            return 409, {"error": "not the current lease"}
        cam.expiry = now + ttl
        self.append(camera, cam)
        return 200, {"token": cam.token}

    def release(self, camera: str, holder: str, token: int) -> tuple[int, dict[str, Any]]:
        now = now_ms()
        cam = self.cams.get(camera)
        if cam is None or not cam.live(now) or cam.holder != holder or cam.token != token:
            return 409, {"error": "not the current lease"}
        cam.holder = None
        cam.token = 0
        cam.expiry = 0
        self.append(camera, cam)
        return 200, {}

    def lease(self, camera: str) -> tuple[int, dict[str, Any]]:
        cam = self.cams.get(camera)
        if cam is None or not cam.live(now_ms()):
            return 404, {"error": "not held"}
        return 200, {"holder": cam.holder, "token": cam.token}

    def write(self, camera: str, token: int) -> tuple[int, dict[str, Any]]:
        cam = self.cams.get(camera)
        if cam is None or cam.max_token == 0 or token != cam.max_token:
            return 409, {"error": "stale token"}
        return 200, {}


# ---- validation ------------------------------------------------------------


def get_str(body: dict[str, Any], key: str) -> str:
    v = body.get(key)
    if not isinstance(v, str) or not (1 <= len(v) <= MAX_STR):
        raise BadRequest(key)
    return v


def get_int(body: dict[str, Any], key: str, lo: int, hi: int | None) -> int:
    v = body.get(key)
    if type(v) is not int or v < lo or (hi is not None and v > hi):
        raise BadRequest(key)
    return v


def parse_body(raw: bytes) -> dict[str, Any]:
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise BadRequest("json")
    if not isinstance(obj, dict):
        raise BadRequest("json")
    return obj


# ---- HTTP ------------------------------------------------------------------


class Server:
    def __init__(self, store: Store) -> None:
        self.store = store

    def dispatch(self, method: str, target: str, raw: bytes) -> tuple[int, dict[str, Any]]:
        parts = urlsplit(target)
        path = parts.path
        if path in GET_PATHS:
            if method != "GET":
                return 405, {"error": "method not allowed"}
            qs = parse_qs(parts.query, keep_blank_values=True)
            vals = qs.get("camera", [])
            if len(vals) != 1 or not (1 <= len(vals[0]) <= MAX_STR):
                raise BadRequest("camera")
            return self.store.lease(vals[0])
        if path not in POST_PATHS:
            return 404, {"error": "not found"}
        if method != "POST":
            return 405, {"error": "method not allowed"}
        body = parse_body(raw)
        s = self.store
        if path == "/acquire":
            return s.acquire(get_str(body, "camera"), get_str(body, "holder"),
                             get_int(body, "ttl_ms", 1, MAX_TTL))
        if path == "/renew":
            return s.renew(get_str(body, "camera"), get_str(body, "holder"),
                           get_int(body, "token", 1, None), get_int(body, "ttl_ms", 1, MAX_TTL))
        if path == "/release":
            return s.release(get_str(body, "camera"), get_str(body, "holder"),
                             get_int(body, "token", 1, None))
        # /write
        return s.write(get_str(body, "camera"), get_int(body, "token", 1, None))

    def route_status(self, method: str, target: str) -> int:
        """Status for a request whose body is rejected before it is read."""
        path = urlsplit(target).path
        if path in GET_PATHS:
            return 405 if method != "GET" else 413
        if path not in POST_PATHS:
            return 404
        return 405 if method != "POST" else 413

    @staticmethod
    async def send(writer: asyncio.StreamWriter, status: int, payload: dict[str, Any], keep: bool) -> None:
        body = json.dumps(payload).encode("ascii")
        head = (
            f"HTTP/1.1 {status} {REASONS.get(status, 'Error')}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Connection: {'keep-alive' if keep else 'close'}\r\n\r\n"
        ).encode("ascii")
        writer.write(head + body)
        await writer.drain()

    async def read_chunked(self, reader: asyncio.StreamReader) -> bytes | None:
        """Returns the body, or None if it exceeds MAX_BODY. Raises on malformed input."""
        out = bytearray()
        while True:
            line = await reader.readuntil(b"\r\n")
            size_s = line[:-2].split(b";", 1)[0].strip()
            size = int(size_s, 16)
            if size < 0:
                raise BadRequest("chunk")
            if size == 0:
                while True:
                    trailer = await reader.readuntil(b"\r\n")
                    if trailer == b"\r\n":
                        return bytes(out)
            if len(out) + size > MAX_BODY:
                return None
            data = await reader.readexactly(size + 2)
            if data[-2:] != b"\r\n":
                raise BadRequest("chunk")
            out += data[:-2]

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                try:
                    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), IDLE_TIMEOUT)
                except (asyncio.IncompleteReadError, TimeoutError):
                    return
                except asyncio.LimitOverrunError:
                    await self.send(writer, 431, {"error": "headers too large"}, False)
                    return
                lines = head.decode("latin-1").split("\r\n")
                req = lines[0].split(" ")
                if len(req) != 3 or not req[2].startswith("HTTP/"):
                    await self.send(writer, 400, {"error": "bad request line"}, False)
                    return
                method, target, version = req
                headers: dict[str, str] = {}
                for ln in lines[1:]:
                    if not ln:
                        continue
                    k, sep, v = ln.partition(":")
                    if not sep:
                        continue
                    key = k.strip().lower()
                    val = v.strip()
                    if key in headers:
                        headers[key] = headers[key] + "," + val
                    else:
                        headers[key] = val
                conn = headers.get("connection", "").lower()
                if version == "HTTP/1.0":
                    keep = "keep-alive" in conn
                else:
                    keep = "close" not in conn
                chunked = "chunked" in headers.get("transfer-encoding", "").lower()
                length = 0
                if not chunked and "content-length" in headers:
                    try:
                        length = int(headers["content-length"].split(",")[0].strip())
                    except ValueError:
                        await self.send(writer, 400, {"error": "bad content-length"}, False)
                        return
                    if length < 0:
                        await self.send(writer, 400, {"error": "bad content-length"}, False)
                        return
                if length > MAX_BODY:
                    st = self.route_status(method, target)
                    await self.send(writer, st, {"error": REASONS[st].lower()}, False)
                    return
                if "100-continue" in headers.get("expect", "").lower() and (chunked or length > 0):
                    writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
                    await writer.drain()
                try:
                    if chunked:
                        maybe = await asyncio.wait_for(self.read_chunked(reader), IDLE_TIMEOUT)
                        if maybe is None:
                            st = self.route_status(method, target)
                            await self.send(writer, st, {"error": REASONS[st].lower()}, False)
                            return
                        raw = maybe
                    elif length:
                        raw = await asyncio.wait_for(reader.readexactly(length), IDLE_TIMEOUT)
                    else:
                        raw = b""
                except (asyncio.IncompleteReadError, TimeoutError):
                    return
                except (asyncio.LimitOverrunError, ValueError, BadRequest):
                    await self.send(writer, 400, {"error": "bad body"}, False)
                    return
                try:
                    status, payload = self.dispatch(method, target, raw)
                except BadRequest as e:
                    status, payload = 400, {"error": f"invalid {e}"}
                # Never answer before everything this answer may depend on is durable.
                await self.store.durable()
                await self.send(writer, status, payload, keep)
                if not keep:
                    return
        except (ConnectionError, OSError):
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass


async def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    data_dir = os.environ.get("DATA_DIR", "./data")
    store = Store(data_dir)
    store.load()
    server = Server(store)
    srv = await asyncio.start_server(
        server.handle, "127.0.0.1", port, limit=MAX_HEAD, backlog=1024, reuse_address=True
    )
    async with srv:
        await srv.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
