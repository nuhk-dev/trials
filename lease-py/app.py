"""Lease service: decides who holds each camera.

Single asyncio event loop owns all state. Every state change is appended to a
JSON-lines log and fsync'd (group commit) before any answer that depends on it
is sent. On start the log is replayed and compacted into a fresh snapshot.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qs

MAX_BODY = 64 * 1024
MAX_STR = 200
MAX_TTL = 86_400_000
LOG_NAME = "leases.log"
TMP_NAME = "leases.log.tmp"
COMPACT_AFTER = 100_000
HEAD_LIMIT = 64 * 1024
IDLE_TIMEOUT = 120.0
IO_TIMEOUT = 30.0

REASONS: dict[int, str] = {
    100: "Continue",
    200: "OK",
    400: "Bad Request",
    404: "Not Found",
    405: "Method Not Allowed",
    409: "Conflict",
    413: "Content Too Large",
    431: "Request Header Fields Too Large",
    500: "Internal Server Error",
}

ROUTES: dict[str, str] = {
    "/acquire": "POST",
    "/renew": "POST",
    "/release": "POST",
    "/write": "POST",
    "/lease": "GET",
}


def now_ms() -> int:
    return time.time_ns() // 1_000_000


def log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


@dataclass
class Camera:
    max_token: int = 0
    holder: str | None = None
    token: int = 0
    expires: int = 0

    def live(self, now: int) -> bool:
        return self.holder is not None and now < self.expires


def write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while len(view) > 0:
        n = os.write(fd, view)
        view = view[n:]


def encode(rec: dict[str, Any]) -> bytes:
    return (json.dumps(rec, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")


class Store:
    def __init__(self, data_dir: str) -> None:
        self.dir: str = data_dir
        self.path: str = os.path.join(data_dir, LOG_NAME)
        self.tmp: str = os.path.join(data_dir, TMP_NAME)
        self.cams: dict[str, Camera] = {}
        self.fd: int = -1
        self.records: int = 0
        self.batch: list[bytes] = []
        self.batch_fut: asyncio.Future[None] | None = None
        self.inflight_fut: asyncio.Future[None] | None = None
        self.wake: asyncio.Event | None = None

    # ---------- startup ----------

    def apply(self, rec: dict[str, Any]) -> None:
        op = rec["op"]
        c = rec["c"]
        if not isinstance(c, str):
            raise ValueError("bad camera")
        cam = self.cams.get(c)
        if cam is None:
            cam = Camera()
            self.cams[c] = cam
        if op == "acq":
            t = int(rec["t"])
            h = rec["h"]
            if not isinstance(h, str):
                raise ValueError("bad holder")
            cam.max_token = max(cam.max_token, t)
            cam.holder = h
            cam.token = t
            cam.expires = int(rec["e"])
        elif op == "ren":
            if cam.token == int(rec["t"]):
                cam.expires = int(rec["e"])
        elif op == "rel":
            if cam.token == int(rec["t"]):
                cam.holder = None
        elif op == "set":
            cam.max_token = max(cam.max_token, int(rec["m"]))
            h2 = rec.get("h")
            if h2 is not None and not isinstance(h2, str):
                raise ValueError("bad holder")
            cam.holder = h2
            cam.token = int(rec.get("t", 0))
            cam.expires = int(rec.get("e", 0))
        else:
            raise ValueError("unknown op")

    def load(self) -> None:
        os.makedirs(self.dir, exist_ok=True)
        try:
            os.unlink(self.tmp)
        except FileNotFoundError:
            pass
        try:
            with open(self.path, "rb") as f:
                data = f.read()
        except FileNotFoundError:
            data = b""
        lines = data.split(b"\n")
        # The last element follows the final newline: empty, or a torn write.
        good = 0
        for line in lines[:-1]:
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
                if not isinstance(rec, dict):
                    raise ValueError("not an object")
                self.apply(rec)
            except Exception as e:  # corrupt tail: stop replaying here
                log(f"log replay stopped at a bad record: {e!r}")
                break
            good += 1
        log(f"replayed {good} records, {len(self.cams)} cameras")
        snap, count = self.snapshot(now_ms())
        self.write_snapshot(snap)
        self.records = count

    # ---------- disk ----------

    def snapshot(self, now: int) -> tuple[bytes, int]:
        parts: list[bytes] = []
        for name, cam in self.cams.items():
            rec: dict[str, Any] = {"op": "set", "c": name, "m": cam.max_token}
            if cam.live(now):
                rec["h"] = cam.holder
                rec["t"] = cam.token
                rec["e"] = cam.expires
            parts.append(encode(rec))
        return b"".join(parts), len(parts)

    def fsync_dir(self) -> None:
        dfd = os.open(self.dir, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)

    def write_snapshot(self, data: bytes) -> None:
        tfd = os.open(self.tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        try:
            write_all(tfd, data)
            os.fsync(tfd)
        finally:
            os.close(tfd)
        os.replace(self.tmp, self.path)
        self.fsync_dir()
        if self.fd >= 0:
            os.close(self.fd)
        self.fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)

    def append_sync(self, data: bytes) -> None:
        write_all(self.fd, data)
        os.fsync(self.fd)

    # ---------- group commit ----------

    def append(self, rec: dict[str, Any]) -> None:
        if self.batch_fut is None:
            self.batch_fut = asyncio.get_running_loop().create_future()
        self.batch.append(encode(rec))
        if self.wake is not None:
            self.wake.set()

    def barrier(self) -> asyncio.Future[None] | None:
        """Future that completes once everything decided so far is on disk."""
        if self.batch_fut is not None:
            return self.batch_fut
        return self.inflight_fut

    async def run_flusher(self) -> None:
        self.wake = asyncio.Event()
        if self.batch:
            self.wake.set()
        while True:
            await self.wake.wait()
            self.wake.clear()
            if not self.batch:
                continue
            data = b"".join(self.batch)
            n = len(self.batch)
            fut = self.batch_fut
            self.batch = []
            self.batch_fut = None
            self.inflight_fut = fut
            try:
                if self.records + n > max(COMPACT_AFTER, 2 * len(self.cams)):
                    snap, count = self.snapshot(now_ms())
                    await asyncio.to_thread(self.write_snapshot, snap)
                    self.records = count
                else:
                    await asyncio.to_thread(self.append_sync, data)
                    self.records += n
            except Exception as e:
                # State in memory is ahead of disk; the only safe move is to stop.
                log(f"fatal: could not persist log: {e!r}")
                os._exit(1)
            self.inflight_fut = None
            if fut is not None and not fut.done():
                fut.set_result(None)


def is_name(v: object) -> bool:
    return isinstance(v, str) and 0 < len(v) <= MAX_STR


def is_ttl(v: object) -> bool:
    return type(v) is int and 1 <= v <= MAX_TTL


def is_token(v: object) -> bool:
    return type(v) is int and v >= 1


Reply = tuple[int, dict[str, Any]]


class App:
    def __init__(self, store: Store) -> None:
        self.store = store

    async def durable(self) -> None:
        b = self.store.barrier()
        if b is not None:
            await asyncio.shield(b)

    async def dispatch(self, path: str, query: str, body: bytes) -> Reply:
        if path == "/lease":
            return await self.lease(query)
        try:
            data = json.loads(body)
        except Exception:
            return 400, {"error": "body must be JSON"}
        if not isinstance(data, dict):
            return 400, {"error": "body must be a JSON object"}
        if path == "/acquire":
            return await self.acquire(data)
        if path == "/renew":
            return await self.renew(data)
        if path == "/release":
            return await self.release(data)
        if path == "/write":
            return await self.write(data)
        return 404, {"error": "not found"}

    async def acquire(self, d: dict[str, Any]) -> Reply:
        c, h, ttl = d.get("camera"), d.get("holder"), d.get("ttl_ms")
        if not (is_name(c) and is_name(h) and is_ttl(ttl)):
            return 400, {"error": "invalid camera, holder or ttl_ms"}
        assert isinstance(c, str) and isinstance(h, str) and isinstance(ttl, int)
        now = now_ms()
        cam = self.store.cams.get(c)
        if cam is not None and cam.live(now):
            holder = cam.holder
            await self.durable()
            return 409, {"holder": holder}
        if cam is None:
            cam = Camera()
            self.store.cams[c] = cam
        token = cam.max_token + 1
        cam.max_token = token
        cam.holder = h
        cam.token = token
        cam.expires = now + ttl
        self.store.append({"op": "acq", "c": c, "h": h, "t": token, "e": cam.expires})
        await self.durable()
        return 200, {"token": token}

    async def renew(self, d: dict[str, Any]) -> Reply:
        c, h, t, ttl = d.get("camera"), d.get("holder"), d.get("token"), d.get("ttl_ms")
        if not (is_name(c) and is_name(h) and is_token(t) and is_ttl(ttl)):
            return 400, {"error": "invalid camera, holder, token or ttl_ms"}
        assert isinstance(c, str) and isinstance(ttl, int)
        now = now_ms()
        cam = self.store.cams.get(c)
        if cam is None or not cam.live(now) or cam.holder != h or cam.token != t:
            await self.durable()
            return 409, {"error": "not the current lease"}
        cam.expires = now + ttl
        self.store.append({"op": "ren", "c": c, "t": cam.token, "e": cam.expires})
        await self.durable()
        return 200, {"token": cam.token}

    async def release(self, d: dict[str, Any]) -> Reply:
        c, h, t = d.get("camera"), d.get("holder"), d.get("token")
        if not (is_name(c) and is_name(h) and is_token(t)):
            return 400, {"error": "invalid camera, holder or token"}
        assert isinstance(c, str)
        now = now_ms()
        cam = self.store.cams.get(c)
        if cam is None or not cam.live(now) or cam.holder != h or cam.token != t:
            await self.durable()
            return 409, {"error": "not the current lease"}
        cam.holder = None
        self.store.append({"op": "rel", "c": c, "t": cam.token})
        await self.durable()
        return 200, {}

    async def lease(self, query: str) -> Reply:
        try:
            qs = parse_qs(query, keep_blank_values=True, strict_parsing=False)
        except Exception:
            return 400, {"error": "bad query"}
        vals = qs.get("camera")
        if not vals or not is_name(vals[0]):
            return 400, {"error": "invalid camera"}
        c = vals[0]
        cam = self.store.cams.get(c)
        now = now_ms()
        if cam is None or not cam.live(now):
            await self.durable()
            return 404, {"error": "not held"}
        holder, token = cam.holder, cam.token
        await self.durable()
        return 200, {"holder": holder, "token": token}

    async def write(self, d: dict[str, Any]) -> Reply:
        c, t = d.get("camera"), d.get("token")
        if not (is_name(c) and is_token(t)):
            return 400, {"error": "invalid camera or token"}
        assert isinstance(c, str)
        cam = self.store.cams.get(c)
        ok = cam is not None and cam.max_token == t
        await self.durable()
        if ok:
            return 200, {}
        return 409, {"error": "token is not the newest"}


class BadRequest(Exception):
    pass


class TooLarge(Exception):
    pass


async def read_chunked(reader: asyncio.StreamReader) -> bytes:
    body = bytearray()
    while True:
        line = await reader.readuntil(b"\r\n")
        size_txt = line.split(b";", 1)[0].strip()
        try:
            size = int(size_txt, 16)
        except ValueError:
            raise BadRequest("bad chunk size")
        if size < 0:
            raise BadRequest("bad chunk size")
        if size == 0:
            while True:
                trailer = await reader.readuntil(b"\r\n")
                if trailer == b"\r\n":
                    return bytes(body)
        if len(body) + size > MAX_BODY:
            raise TooLarge()
        body += await reader.readexactly(size)
        if await reader.readexactly(2) != b"\r\n":
            raise BadRequest("bad chunk terminator")


class Server:
    def __init__(self, app: App) -> None:
        self.app = app

    async def send(
        self,
        writer: asyncio.StreamWriter,
        status: int,
        obj: dict[str, Any],
        keep_alive: bool,
        extra: dict[str, str] | None = None,
    ) -> None:
        body = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        lines = [
            f"HTTP/1.1 {status} {REASONS.get(status, 'Unknown')}",
            "Content-Type: application/json",
            f"Content-Length: {len(body)}",
            f"Connection: {'keep-alive' if keep_alive else 'close'}",
        ]
        if extra:
            for k, v in extra.items():
                lines.append(f"{k}: {v}")
        head = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
        writer.write(head + body)
        await asyncio.wait_for(writer.drain(), IO_TIMEOUT)

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                if not await self.one_request(reader, writer):
                    break
        except Exception:
            pass
        finally:
            try:
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), 5.0)
            except Exception:
                pass

    async def one_request(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> bool:
        """Handle one request; return True to keep the connection open."""
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), IDLE_TIMEOUT)
        except asyncio.LimitOverrunError:
            await self.send(writer, 431, {"error": "headers too large"}, False)
            return False
        except (asyncio.IncompleteReadError, TimeoutError, ConnectionError):
            return False

        text = head.decode("latin-1")
        lines = text.split("\r\n")
        parts = lines[0].split(" ")
        if len(parts) != 3 or not parts[2].startswith("HTTP/"):
            await self.send(writer, 400, {"error": "bad request line"}, False)
            return False
        method, target, version = parts
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if not line:
                continue
            if ":" not in line:
                await self.send(writer, 400, {"error": "bad header"}, False)
                return False
            k, v = line.split(":", 1)
            k = k.strip().lower()
            v = v.strip()
            if k in headers and k == "content-length" and headers[k] != v:
                await self.send(writer, 400, {"error": "conflicting content-length"}, False)
                return False
            headers[k] = v

        conn = headers.get("connection", "").lower()
        if version == "HTTP/1.0":
            keep_alive = "keep-alive" in conn
        else:
            keep_alive = "close" not in conn

        # Body
        chunked = "chunked" in headers.get("transfer-encoding", "").lower()
        body = b""
        try:
            if chunked:
                if headers.get("expect", "").lower() == "100-continue":
                    writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
                body = await asyncio.wait_for(read_chunked(reader), IO_TIMEOUT)
            elif "content-length" in headers:
                cl_txt = headers["content-length"]
                if not cl_txt.isdigit():
                    await self.send(writer, 400, {"error": "bad content-length"}, False)
                    return False
                cl = int(cl_txt)
                if cl > MAX_BODY:
                    await self.send(writer, 413, {"error": "body too large"}, False)
                    return False
                if cl > 0:
                    if headers.get("expect", "").lower() == "100-continue":
                        writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
                    body = await asyncio.wait_for(reader.readexactly(cl), IO_TIMEOUT)
        except TooLarge:
            await self.send(writer, 413, {"error": "body too large"}, False)
            return False
        except (BadRequest, asyncio.LimitOverrunError, ValueError):
            await self.send(writer, 400, {"error": "bad body"}, False)
            return False
        except (asyncio.IncompleteReadError, TimeoutError, ConnectionError):
            return False

        # Route
        if target.startswith("http://") or target.startswith("https://"):
            rest = target.split("://", 1)[1]
            slash = rest.find("/")
            target = rest[slash:] if slash >= 0 else "/"
        path, _, query = target.partition("?")
        want = ROUTES.get(path)
        if want is None:
            await self.send(writer, 404, {"error": "not found"}, keep_alive)
            return keep_alive
        if method != want:
            await self.send(writer, 405, {"error": "method not allowed"}, keep_alive, {"Allow": want})
            return keep_alive

        try:
            status, obj = await self.app.dispatch(path, query, body)
        except Exception as e:
            log(f"internal error: {e!r}")
            status, obj = 500, {"error": "internal error"}
        await self.send(writer, status, obj, keep_alive)
        return keep_alive


async def serve(port: int, data_dir: str) -> None:
    store = Store(data_dir)
    store.load()
    flusher = asyncio.create_task(store.run_flusher())
    server = Server(App(store))
    srv = await asyncio.start_server(
        server.handle, "127.0.0.1", port, limit=HEAD_LIMIT, reuse_address=True, backlog=1024
    )
    log(f"listening on 127.0.0.1:{port}, data in {data_dir}")
    try:
        async with srv:
            await srv.serve_forever()
    finally:
        flusher.cancel()


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    data_dir = os.environ.get("DATA_DIR", "data")
    try:
        asyncio.run(serve(port, data_dir))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
