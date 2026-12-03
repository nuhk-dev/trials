#!/usr/bin/env python3
"""Fan-out: a small WebSocket publish/subscribe service (standard library only)."""

from __future__ import annotations

import asyncio
import base64
import binascii
import collections
import hashlib
import json
import os
import re
import secrets
import signal
import struct
import time
from typing import Any

HOST = "127.0.0.1"
TOPIC_RE = re.compile(r"[a-z0-9.\-]{1,60}")
CONTENT_LENGTH_RE = re.compile(r"[0-9]{1,12}")
MAX_DATA = 16384
MAX_BODY = 1 << 20
MAX_HEADERS = 100
MAX_TOPICS = 200
MAX_WS_MSG = 4096
SLOW_MSGS = 1000
SLOW_BYTES = 1 << 20
REQ_TIMEOUT = 10.0
PING_EVERY = 2.0
IDLE_LIMIT = 10.0
TICK = 0.5
CLOSE_GRACE = 2.0
SLOW_GRACE = 1.5
WRITE_BATCH = 256 * 1024
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

OP_CONT = 0x0
OP_TEXT = 0x1
OP_BINARY = 0x2
OP_CLOSE = 0x8
OP_PING = 0x9
OP_PONG = 0xA

REASONS: dict[int, str] = {
    100: "Continue",
    101: "Switching Protocols",
    200: "OK",
    400: "Bad Request",
    404: "Not Found",
    405: "Method Not Allowed",
    413: "Content Too Large",
}


def encode_json(obj: Any) -> bytes:
    try:
        return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    except UnicodeEncodeError:
        # Lone surrogates cannot be UTF-8 encoded; fall back to \u escapes.
        return json.dumps(obj, ensure_ascii=True, separators=(",", ":")).encode("ascii")


def ws_frame(op: int, payload: bytes) -> bytes:
    n = len(payload)
    b0 = 0x80 | op
    if n < 126:
        return bytes((b0, n)) + payload
    if n < 65536:
        return struct.pack("!BBH", b0, 126, n) + payload
    return struct.pack("!BBQ", b0, 127, n) + payload


def unmask(data: bytes, key: bytes) -> bytes:
    n = len(data)
    if n == 0:
        return b""
    stream = (key * ((n >> 2) + 1))[:n]
    return (int.from_bytes(data, "big") ^ int.from_bytes(stream, "big")).to_bytes(n, "big")


def valid_close_code(code: int) -> bool:
    return (1000 <= code <= 1003) or (1007 <= code <= 1014) or (3000 <= code <= 4999)


def close_frame(code: int) -> bytes:
    return ws_frame(OP_CLOSE, struct.pack("!H", code))


PING_FRAME = ws_frame(OP_PING, b"")


class WSError(Exception):
    def __init__(self, code: int) -> None:
        super().__init__(code)
        self.code = code


class HTTPError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


class Request:
    __slots__ = ("method", "path", "version", "headers", "body")

    def __init__(self, method: str, path: str, version: str, headers: dict[str, str], body: bytes) -> None:
        self.method = method
        self.path = path
        self.version = version
        self.headers = headers
        self.body = body

    def tokens(self, name: str) -> list[str]:
        return [t.strip().lower() for t in self.headers.get(name, "").split(",") if t.strip()]

    def wants_close(self) -> bool:
        conn = self.tokens("connection")
        if "close" in conn:
            return True
        return self.version == "HTTP/1.0" and "keep-alive" not in conn


class Topic:
    __slots__ = ("last", "subs")

    def __init__(self) -> None:
        self.last: int = 0
        self.subs: set[WSClient] = set()


async def read_line(reader: asyncio.StreamReader) -> bytes:
    try:
        line = await reader.readline()
    except ValueError:
        raise HTTPError(400, "line too long") from None
    return line


async def read_request(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> Request | None:
    line = await read_line(reader)
    skipped = 0
    while line in (b"\r\n", b"\n") and skipped < 4:
        skipped += 1
        line = await read_line(reader)
    if not line:
        return None
    if not line.endswith(b"\n"):
        raise HTTPError(400, "incomplete request line")
    parts = line.decode("latin-1").rstrip("\r\n").split(" ")
    if len(parts) != 3 or not parts[0] or not parts[1]:
        raise HTTPError(400, "bad request line")
    method, target, version = parts
    if version not in ("HTTP/1.1", "HTTP/1.0"):
        raise HTTPError(400, "bad version")
    headers: dict[str, str] = {}
    count = 0
    while True:
        hline = await read_line(reader)
        if not hline.endswith(b"\n"):
            raise HTTPError(400, "incomplete headers")
        if hline in (b"\r\n", b"\n"):
            break
        count += 1
        if count > MAX_HEADERS:
            raise HTTPError(400, "too many headers")
        text = hline.decode("latin-1").rstrip("\r\n")
        name, sep, value = text.partition(":")
        if not sep or not name or name != name.strip() or " " in name or "\t" in name:
            raise HTTPError(400, "bad header")
        lname = name.lower()
        value = value.strip()
        if lname in headers:
            headers[lname] = headers[lname] + ", " + value
        else:
            headers[lname] = value

    expect_continue = headers.get("expect", "").lower() == "100-continue"
    body = b""
    te = headers.get("transfer-encoding")
    if te is not None:
        if te.strip().lower() != "chunked":
            raise HTTPError(400, "unsupported transfer-encoding")
        if expect_continue:
            writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
        body = await read_chunked(reader)
    elif "content-length" in headers:
        cl = headers["content-length"].strip()
        if not CONTENT_LENGTH_RE.fullmatch(cl):
            raise HTTPError(400, "bad content-length")
        n = int(cl)
        if n > MAX_BODY:
            raise HTTPError(413, "body too large")
        if n > 0:
            if expect_continue:
                writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
            body = await reader.readexactly(n)
    path = target.split("?", 1)[0]
    return Request(method, path, version, headers, body)


async def read_chunked(reader: asyncio.StreamReader) -> bytes:
    parts: list[bytes] = []
    total = 0
    while True:
        line = await read_line(reader)
        if not line.endswith(b"\n"):
            raise HTTPError(400, "bad chunk")
        size_s = line.split(b";", 1)[0].strip()
        if not size_s or any(c not in b"0123456789abcdefABCDEF" for c in size_s):
            raise HTTPError(400, "bad chunk size")
        size = int(size_s, 16)
        if size == 0:
            trailers = 0
            while True:
                t = await read_line(reader)
                if not t.endswith(b"\n"):
                    raise HTTPError(400, "bad trailer")
                if t in (b"\r\n", b"\n"):
                    break
                trailers += 1
                if trailers > MAX_HEADERS:
                    raise HTTPError(400, "too many trailers")
            break
        total += size
        if total > MAX_BODY:
            raise HTTPError(413, "body too large")
        parts.append(await reader.readexactly(size))
        crlf = await read_line(reader)
        if crlf not in (b"\r\n", b"\n"):
            raise HTTPError(400, "bad chunk end")
    return b"".join(parts)


def ws_accept_key(req: Request) -> str | None:
    if req.version != "HTTP/1.1" or req.method != "GET":
        return None
    if "websocket" not in req.tokens("upgrade"):
        return None
    if "upgrade" not in req.tokens("connection"):
        return None
    if req.headers.get("sec-websocket-version", "").strip() != "13":
        return None
    key = req.headers.get("sec-websocket-key", "").strip()
    try:
        raw = base64.b64decode(key, validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(raw) != 16:
        return None
    digest = hashlib.sha1((key + WS_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


async def respond(
    writer: asyncio.StreamWriter, status: int, obj: Any, close: bool, extra: str = ""
) -> None:
    body = encode_json(obj)
    head = (
        f"HTTP/1.1 {status} {REASONS.get(status, 'Error')}\r\n"
        f"Content-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"{extra}"
        f"{'Connection: close' + chr(13) + chr(10) if close else ''}"
        f"\r\n"
    )
    writer.write(head.encode("latin-1") + body)
    await writer.drain()


async def linger_close(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """Half-close and drain input briefly so the peer gets our reply rather than a reset."""
    try:
        if writer.can_write_eof():
            writer.write_eof()
        async with asyncio.timeout(1.0):
            while await reader.read(65536):
                pass
    except Exception:
        pass


class WSClient:
    def __init__(self, hub: Hub, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.hub = hub
        self.reader = reader
        self.writer = writer
        self.transport: asyncio.WriteTransport = writer.transport
        self.out: collections.deque[tuple[bytes, int]] = collections.deque()
        self.out_msgs = 0
        self.out_bytes = 0
        self.wake = asyncio.Event()
        self.topics: set[str] = set()
        self.closing = False
        now = time.monotonic()
        self.last_recv = now
        self.last_ping = now
        self.writer_task: asyncio.Task[None] | None = None
        self.abort_handle: asyncio.TimerHandle | None = None

    # ---- outgoing -------------------------------------------------------

    def send_control(self, frame: bytes, front: bool = False) -> None:
        if self.closing:
            return
        if front:
            self.out.appendleft((frame, 0))
        else:
            self.out.append((frame, 0))
        self.wake.set()

    def send_json(self, obj: Any) -> None:
        self.send_control(ws_frame(OP_TEXT, encode_json(obj)))

    def send_message(self, frame: bytes) -> None:
        """Called synchronously by publish; never blocks."""
        if self.closing:
            return
        size = len(frame)
        self.out.append((frame, size))
        self.out_msgs += 1
        self.out_bytes += size
        if self.out_msgs > SLOW_MSGS or self.out_bytes > SLOW_BYTES:
            self.hub.dropped += 1
            self.start_close(1013, SLOW_GRACE)
            return
        self.wake.set()

    async def _writer_loop(self) -> None:
        try:
            while True:
                if not self.out:
                    self.wake.clear()
                    await self.wake.wait()
                    continue
                parts: list[bytes] = []
                total = 0
                while self.out and total < WRITE_BATCH:
                    frame, size = self.out.popleft()
                    if size:
                        self.out_msgs -= 1
                        self.out_bytes -= size
                    parts.append(frame)
                    total += len(frame)
                self.writer.write(parts[0] if len(parts) == 1 else b"".join(parts))
                await self.writer.drain()
        except asyncio.CancelledError:
            raise
        except Exception:
            self._detach()
            self.transport.abort()

    # ---- lifecycle ------------------------------------------------------

    def _detach(self) -> None:
        if self.closing:
            return
        self.closing = True
        self.hub.clients.discard(self)
        for name in self.topics:
            t = self.hub.topics.get(name)
            if t is not None:
                t.subs.discard(self)
        self.topics.clear()
        self.out.clear()
        self.out_msgs = 0
        self.out_bytes = 0

    def _schedule_abort(self, grace: float) -> None:
        if self.abort_handle is None:
            self.abort_handle = asyncio.get_running_loop().call_later(grace, self.transport.abort)

    def start_close(self, code: int, grace: float = CLOSE_GRACE) -> None:
        """Send a close frame (bypassing the queue) and end the connection within `grace`."""
        if self.closing:
            return
        self._detach()
        if self.writer_task is not None:
            self.writer_task.cancel()
        tr = self.transport
        if tr.is_closing():
            return
        try:
            tr.write(close_frame(code))
            if tr.can_write_eof():
                tr.write_eof()
        except Exception:
            tr.abort()
            return
        self._schedule_abort(grace)

    async def run(self) -> None:
        self.hub.clients.add(self)
        self.writer_task = asyncio.create_task(self._writer_loop())
        self.send_json({"hello": self.hub.epoch})
        try:
            try:
                await self._read_loop()
            except WSError as e:
                self.start_close(e.code)
            if self.closing:
                await self._discard_input()
        except Exception:
            pass
        finally:
            self._detach()
            if self.writer_task is not None:
                self.writer_task.cancel()
            try:
                self.transport.close()
            except Exception:
                pass
            self._schedule_abort(CLOSE_GRACE)

    async def _discard_input(self) -> None:
        try:
            async with asyncio.timeout(CLOSE_GRACE):
                while await self.reader.read(65536):
                    pass
        except Exception:
            pass

    # ---- incoming -------------------------------------------------------

    async def _read_loop(self) -> None:
        rd = self.reader
        frag_open = False
        frag: list[bytes] = []
        frag_len = 0
        while not self.closing:
            hdr = await rd.readexactly(2)
            self.last_recv = time.monotonic()
            b0 = hdr[0]
            b1 = hdr[1]
            fin = bool(b0 & 0x80)
            op = b0 & 0x0F
            if b0 & 0x70:
                raise WSError(1002)
            if not b1 & 0x80:
                raise WSError(1002)
            if op >= 8:
                if op not in (OP_CLOSE, OP_PING, OP_PONG):
                    raise WSError(1002)
                if not fin or (b1 & 0x7F) > 125:
                    raise WSError(1002)
            elif op == OP_CONT:
                if not frag_open:
                    raise WSError(1002)
            elif op in (OP_TEXT, OP_BINARY):
                if frag_open:
                    raise WSError(1002)
            else:
                raise WSError(1002)
            ln = b1 & 0x7F
            if ln == 126:
                ln = struct.unpack("!H", await rd.readexactly(2))[0]
            elif ln == 127:
                ln = struct.unpack("!Q", await rd.readexactly(8))[0]
                if ln >> 63:
                    raise WSError(1002)
            if op == OP_BINARY:
                raise WSError(1003)
            if op < 8 and frag_len + ln > MAX_WS_MSG:
                raise WSError(1009)
            mask = await rd.readexactly(4)
            payload = unmask(await rd.readexactly(ln), mask) if ln else b""
            self.last_recv = time.monotonic()
            if self.closing:
                break
            if op == OP_CLOSE:
                self._on_close(payload)
                break
            if op == OP_PING:
                self.send_control(ws_frame(OP_PONG, payload))
                continue
            if op == OP_PONG:
                continue
            if op == OP_TEXT:
                if fin:
                    self._on_text(payload)
                else:
                    frag_open = True
                    frag = [payload]
                    frag_len = ln
                continue
            # continuation
            frag.append(payload)
            frag_len += ln
            if fin:
                data = b"".join(frag)
                frag = []
                frag_len = 0
                frag_open = False
                self._on_text(data)

    def _on_close(self, payload: bytes) -> None:
        if len(payload) == 0:
            code = 1000
        elif len(payload) == 1:
            raise WSError(1002)
        else:
            code = struct.unpack("!H", payload[:2])[0]
            if not valid_close_code(code):
                raise WSError(1002)
            try:
                payload[2:].decode("utf-8")
            except UnicodeDecodeError:
                raise WSError(1007) from None
        self.start_close(code)

    def _on_text(self, data: bytes) -> None:
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            raise WSError(1007) from None
        try:
            obj = json.loads(text)
        except (ValueError, RecursionError):
            raise WSError(1008) from None
        if not isinstance(obj, dict) or len(obj) != 1:
            raise WSError(1008)
        key, name = next(iter(obj.items()))
        if not isinstance(name, str) or not TOPIC_RE.fullmatch(name):
            raise WSError(1008)
        hub = self.hub
        if key == "sub":
            # Synchronous: no publish can run between reading `last` and joining `subs`,
            # and the reply is queued before any later message of this topic.
            if name in self.topics:
                t = hub.topic(name)
            else:
                if len(self.topics) >= MAX_TOPICS:
                    raise WSError(1008)
                t = hub.topic(name)
                t.subs.add(self)
                self.topics.add(name)
            self.send_json({"sub": name, "last": t.last})
        elif key == "unsub":
            if name in self.topics:
                self.topics.discard(name)
                t2 = hub.topics.get(name)
                if t2 is not None:
                    t2.subs.discard(self)
            self.send_json({"unsub": name})
        else:
            raise WSError(1008)


class Hub:
    def __init__(self) -> None:
        self.epoch: str = f"{secrets.token_hex(12)}-{time.time_ns():x}"
        self.topics: dict[str, Topic] = {}
        self.clients: set[WSClient] = set()
        self.dropped: int = 0
        self.conn_tasks: set[asyncio.Task[Any]] = set()
        self.http_conns: set[asyncio.StreamWriter] = set()
        self.stopping: bool = False

    def topic(self, name: str) -> Topic:
        t = self.topics.get(name)
        if t is None:
            t = Topic()
            self.topics[name] = t
        return t

    def publish(self, name: str, data: str) -> int:
        """Number and hand the message to every current subscriber, synchronously."""
        t = self.topic(name)
        t.last += 1
        n = t.last
        if t.subs:
            frame = ws_frame(OP_TEXT, encode_json({"topic": name, "n": n, "data": data}))
            for c in list(t.subs):
                c.send_message(frame)
        return n

    def do_publish(self, body: bytes) -> tuple[int, Any]:
        try:
            obj = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            return 400, {"error": "malformed json"}
        if not isinstance(obj, dict) or set(obj.keys()) != {"topic", "data"}:
            return 400, {"error": "expected {topic, data}"}
        name = obj["topic"]
        data = obj["data"]
        if not isinstance(name, str) or not TOPIC_RE.fullmatch(name):
            return 400, {"error": "bad topic"}
        if not isinstance(data, str):
            return 400, {"error": "data must be a string"}
        if len(data) > MAX_DATA:
            return 413, {"error": "data too long"}
        return 200, {"n": self.publish(name, data)}

    def route(self, req: Request) -> tuple[int, Any, str]:
        if req.path == "/publish":
            if req.method != "POST":
                return 405, {"error": "method not allowed"}, "Allow: POST\r\n"
            status, obj = self.do_publish(req.body)
            return status, obj, ""
        if req.path == "/stats":
            if req.method != "GET":
                return 405, {"error": "method not allowed"}, "Allow: GET\r\n"
            return 200, {"clients": len(self.clients), "dropped": self.dropped}, ""
        if req.path == "/ws":
            return 405, {"error": "method not allowed"}, "Allow: GET\r\n"
        return 404, {"error": "not found"}, ""

    async def heartbeat(self) -> None:
        while True:
            await asyncio.sleep(TICK)
            now = time.monotonic()
            for c in list(self.clients):
                if now - c.last_recv > IDLE_LIMIT:
                    c.start_close(1001)
                elif now - c.last_ping >= PING_EVERY:
                    c.last_ping = now
                    c.send_control(PING_FRAME, front=True)

    async def handle_conn(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        if task is not None:
            self.conn_tasks.add(task)
        self.http_conns.add(writer)
        upgraded = False
        try:
            while not self.stopping:
                try:
                    async with asyncio.timeout(REQ_TIMEOUT):
                        req = await read_request(reader, writer)
                except TimeoutError:
                    break
                except HTTPError as e:
                    await respond(writer, e.status, {"error": e.message}, True)
                    await linger_close(reader, writer)
                    break
                if req is None:
                    break
                if req.path == "/ws" and req.method == "GET":
                    accept = ws_accept_key(req)
                    if accept is None:
                        await respond(writer, 400, {"error": "bad websocket upgrade"}, True)
                        await linger_close(reader, writer)
                        break
                    self.http_conns.discard(writer)
                    upgraded = True
                    writer.write(
                        (
                            "HTTP/1.1 101 Switching Protocols\r\n"
                            "Upgrade: websocket\r\n"
                            "Connection: Upgrade\r\n"
                            f"Sec-WebSocket-Accept: {accept}\r\n"
                            "\r\n"
                        ).encode("ascii")
                    )
                    await WSClient(self, reader, writer).run()
                    return
                close = req.wants_close() or self.stopping
                status, obj, extra = self.route(req)
                await respond(writer, status, obj, close, extra)
                if close:
                    break
        except Exception:
            pass
        finally:
            self.http_conns.discard(writer)
            if task is not None:
                self.conn_tasks.discard(task)
            if not upgraded:
                tr = writer.transport
                try:
                    tr.close()
                except Exception:
                    pass
                try:
                    asyncio.get_running_loop().call_later(CLOSE_GRACE, tr.abort)
                except RuntimeError:
                    pass


async def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    hub = Hub()
    loop = asyncio.get_running_loop()
    stop = asyncio.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, stop.set)
        except (NotImplementedError, RuntimeError, ValueError):
            pass

    server = await asyncio.start_server(hub.handle_conn, HOST, port, limit=65536, backlog=1024)
    hb = asyncio.create_task(hub.heartbeat())
    await stop.wait()

    hub.stopping = True
    server.close()
    hb.cancel()
    for w in list(hub.http_conns):
        try:
            w.transport.abort()
        except Exception:
            pass
    for c in list(hub.clients):
        c.start_close(1001, CLOSE_GRACE)
    pending = [t for t in hub.conn_tasks if not t.done()]
    if pending:
        await asyncio.wait(pending, timeout=2.0)
    for t in list(hub.conn_tasks):
        if not t.done():
            t.cancel()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
