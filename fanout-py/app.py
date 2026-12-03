"""Fan-out: publish messages over HTTP, deliver them to WebSocket subscribers.

Single asyncio event loop, standard library only. All shared state is touched
only from synchronous code between awaits, so publish/subscribe are atomic.
"""

from __future__ import annotations

import asyncio
import base64
import codecs
import hashlib
import json
import os
import re
import signal
import struct
import sys
import time
import uuid
from collections import deque
from typing import Any, Final

HOST: Final[str] = "127.0.0.1"
TOPIC_RE: Final[re.Pattern[str]] = re.compile(r"[a-z0-9.\-]{1,60}")
DIGITS_RE: Final[re.Pattern[str]] = re.compile(r"[0-9]{1,18}")
MAX_DATA: Final[int] = 16384
MAX_BODY: Final[int] = 1 << 20
MAX_HEADER: Final[int] = 65536
MAX_WS_MSG: Final[int] = 4096
MAX_TOPICS: Final[int] = 200
SLOW_BYTES: Final[int] = 1 << 20
SLOW_MSGS: Final[int] = 1000
PING_EVERY: Final[float] = 2.0
IDLE_LIMIT: Final[float] = 10.0
CLOSE_GRACE: Final[float] = 1.5
HTTP_TIMEOUT: Final[float] = 10.0
WRITE_HIGH: Final[int] = 256 * 1024
WS_GUID: Final[bytes] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
EPOCH: Final[str] = f"{uuid.uuid4().hex}-{time.time_ns():x}"

REASONS: Final[dict[int, str]] = {
    200: "OK",
    400: "Bad Request",
    404: "Not Found",
    405: "Method Not Allowed",
    413: "Payload Too Large",
    503: "Service Unavailable",
}


# ---------------------------------------------------------------- frames


def build_frame(opcode: int, payload: bytes) -> bytes:
    n = len(payload)
    b0 = 0x80 | opcode
    if n < 126:
        header = bytes((b0, n))
    elif n < 65536:
        header = struct.pack("!BBH", b0, 126, n)
    else:
        header = struct.pack("!BBQ", b0, 127, n)
    return header + payload


def encode_json(obj: Any) -> bytes:
    try:
        return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    except UnicodeEncodeError:
        # Lone surrogates: fall back to pure-ASCII JSON escapes.
        return json.dumps(obj, ensure_ascii=True, separators=(",", ":")).encode("ascii")


def text_frame(obj: Any) -> bytes:
    return build_frame(0x1, encode_json(obj))


def close_frame(code: int | None) -> bytes:
    payload = b"" if code is None else struct.pack("!H", code)
    return build_frame(0x8, payload)


PING_FRAME: Final[bytes] = build_frame(0x9, b"")


def unmask(data: bytes, mask: bytes) -> bytes:
    n = len(data)
    if n == 0:
        return data
    m = (mask * (n // 4 + 1))[:n]
    return (int.from_bytes(data, "big") ^ int.from_bytes(m, "big")).to_bytes(n, "big")


def valid_close_code(code: int) -> bool:
    if 1000 <= code <= 1003 or 1007 <= code <= 1014:
        return True
    return 3000 <= code <= 4999


# ---------------------------------------------------------------- state


class Topic:
    __slots__ = ("last", "subs")

    def __init__(self) -> None:
        self.last: int = 0
        self.subs: set[WsClient] = set()


class State:
    def __init__(self) -> None:
        self.topics: dict[str, Topic] = {}
        self.clients: set[WsClient] = set()  # open WebSockets (not closing)
        self.sessions: set[WsClient] = set()  # WebSocket connections still alive
        self.http_conns: set[asyncio.WriteTransport] = set()
        self.dropped: int = 0
        self.stopping: bool = False

    def topic(self, name: str) -> Topic:
        t = self.topics.get(name)
        if t is None:
            t = Topic()
            self.topics[name] = t
        return t


STATE: Final[State] = State()


# ---------------------------------------------------------------- websocket


class WsClient:
    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.reader: asyncio.StreamReader = reader
        self.writer: asyncio.StreamWriter = writer
        self.transport: asyncio.WriteTransport = writer.transport  # type: ignore[assignment]
        self.loop: asyncio.AbstractEventLoop = asyncio.get_running_loop()
        self.queue: deque[tuple[bytes, int, int]] = deque()
        # Cumulative counters (messages, data bytes): enqueued, written to the
        # transport, and confirmed read by the client (via an ack ping's pong).
        self.enq_n: int = 0
        self.enq_bytes: int = 0
        self.wr_n: int = 0
        self.wr_bytes: int = 0
        self.ack_n: int = 0
        self.ack_bytes: int = 0
        self.ack_seq: int = 0
        self.ack_token: bytes | None = None
        self.ack_ping_n: int = 0
        self.ack_ping_bytes: int = 0
        self.wake: asyncio.Event = asyncio.Event()
        self.topics: set[str] = set()
        self.close_sent: bool = False
        self.last_recv: float = time.monotonic()
        self.abort_handle: asyncio.TimerHandle | None = None

    # -- outgoing

    def enqueue(self, frame: bytes, size: int, count: int = 0) -> None:
        """Queue a frame. `count` is 1 for topic messages, 0 for replies.

        A message waits for the client from the moment it is queued until the
        client answers a ping written after it, so messages sitting in the
        transport or kernel buffers of a client that is not reading still count.
        """
        if self.close_sent:
            return
        self.queue.append((frame, size, count))
        self.enq_n += count
        self.enq_bytes += size
        if (
            self.enq_n - self.ack_n > SLOW_MSGS
            or self.enq_bytes - self.ack_bytes > SLOW_BYTES
        ):
            STATE.dropped += 1
            self.initiate_close(1013)
            return
        self.wake.set()

    def send_ack_ping(self) -> None:
        """Ping after the frames written so far; its pong confirms they were read."""
        if self.close_sent or self.ack_token is not None:
            return
        if self.wr_n == self.ack_n and self.wr_bytes == self.ack_bytes:
            return
        if self.transport.is_closing():
            return
        self.ack_seq += 1
        token = b"a" + struct.pack("!Q", self.ack_seq)
        self.ack_token = token
        self.ack_ping_n = self.wr_n
        self.ack_ping_bytes = self.wr_bytes
        self.transport.write(build_frame(0x9, token))

    def on_pong(self, payload: bytes) -> None:
        if self.ack_token is not None and payload == self.ack_token:
            self.ack_token = None
            self.ack_n = self.ack_ping_n
            self.ack_bytes = self.ack_ping_bytes
            self.send_ack_ping()

    def write_now(self, frame: bytes) -> None:
        # Every transport write is a whole frame, so direct writes never split one.
        if not self.transport.is_closing():
            self.transport.write(frame)

    def detach(self) -> None:
        for name in self.topics:
            t = STATE.topics.get(name)
            if t is not None:
                t.subs.discard(self)
        self.topics.clear()
        STATE.clients.discard(self)

    def initiate_close(self, code: int | None) -> None:
        if self.close_sent:
            return
        self.close_sent = True
        self.detach()
        self.queue.clear()
        self.write_now(close_frame(code))
        self.wake.set()
        self.abort_handle = self.loop.call_later(CLOSE_GRACE, self.transport.abort)

    async def write_loop(self) -> None:
        tr = self.transport
        try:
            while True:
                while not self.queue:
                    if self.close_sent or tr.is_closing():
                        return
                    self.wake.clear()
                    await self.wake.wait()
                if self.close_sent or tr.is_closing():
                    return
                while self.queue:
                    frame, size, count = self.queue.popleft()
                    self.wr_n += count
                    self.wr_bytes += size
                    tr.write(frame)
                    if tr.get_write_buffer_size() >= WRITE_HIGH:
                        break
                self.send_ack_ping()
                await self.writer.drain()
        except (ConnectionError, OSError):
            return

    async def heartbeat(self) -> None:
        last_ping = time.monotonic()
        while not self.close_sent:
            await asyncio.sleep(0.5)
            if self.close_sent:
                return
            now = time.monotonic()
            if now - self.last_recv > IDLE_LIMIT:
                self.initiate_close(1001)
                return
            if now - last_ping >= PING_EVERY:
                last_ping = now
                self.write_now(PING_FRAME)

    # -- incoming

    async def skip(self, n: int) -> None:
        while n > 0:
            chunk = await self.reader.read(min(n, 65536))
            if not chunk:
                raise asyncio.IncompleteReadError(b"", n)
            n -= len(chunk)

    async def read_loop(self) -> None:
        reader = self.reader
        frag_op = 0
        frag_len = 0
        decoder: codecs.IncrementalDecoder | None = None
        parts: list[str] = []
        while True:
            head = await reader.readexactly(2)
            self.last_recv = time.monotonic()
            fin = bool(head[0] & 0x80)
            rsv = head[0] & 0x70
            op = head[0] & 0x0F
            masked = bool(head[1] & 0x80)
            ln = head[1] & 0x7F
            if ln == 126:
                ln = int.from_bytes(await reader.readexactly(2), "big")
            elif ln == 127:
                ln = int.from_bytes(await reader.readexactly(8), "big")
            mask = await reader.readexactly(4) if masked else b""
            self.last_recv = time.monotonic()

            if self.close_sent:
                # Closing: only wait for the peer's close frame.
                if op == 0x8:
                    return
                await self.skip(ln)
                continue

            err = 0
            if rsv:
                err = 1002
            elif op not in (0x0, 0x1, 0x2, 0x8, 0x9, 0xA):
                err = 1002
            elif not masked:
                err = 1002
            elif op >= 0x8 and (not fin or ln > 125):
                err = 1002
            elif op == 0x0 and frag_op == 0:
                err = 1002
            elif op in (0x1, 0x2) and frag_op != 0:
                err = 1002
            elif op == 0x2:
                err = 1003
            elif op in (0x0, 0x1) and frag_len + ln > MAX_WS_MSG:
                err = 1009
            if err:
                self.initiate_close(err)
                await self.skip(ln)
                continue

            payload = unmask(await reader.readexactly(ln), mask) if ln else b""
            self.last_recv = time.monotonic()

            if op == 0x8:
                reply: int | None = None
                if ln == 1:
                    reply = 1002
                elif ln >= 2:
                    code = int.from_bytes(payload[:2], "big")
                    if not valid_close_code(code):
                        reply = 1002
                    else:
                        try:
                            payload[2:].decode("utf-8")
                            reply = code
                        except UnicodeDecodeError:
                            reply = 1007
                self.initiate_close(reply)
                return
            if op == 0x9:
                self.write_now(build_frame(0xA, payload))
                continue
            if op == 0xA:
                self.on_pong(payload)
                continue

            # Text data (first fragment or continuation).
            if op == 0x1:
                frag_op = 0x1
                frag_len = 0
                decoder = codecs.getincrementaldecoder("utf-8")("strict")
                parts = []
            frag_len += ln
            assert decoder is not None
            try:
                parts.append(decoder.decode(payload, final=fin))
            except UnicodeDecodeError:
                self.initiate_close(1007)
                continue
            if fin:
                text = "".join(parts)
                frag_op = 0
                frag_len = 0
                decoder = None
                parts = []
                self.handle_text(text)

    def handle_text(self, text: str) -> None:
        try:
            obj = json.loads(text)
        except (ValueError, RecursionError):
            self.initiate_close(1008)
            return
        if not isinstance(obj, dict) or len(obj) != 1:
            self.initiate_close(1008)
            return
        ((key, name),) = obj.items()
        if not isinstance(name, str) or TOPIC_RE.fullmatch(name) is None:
            self.initiate_close(1008)
            return
        if key == "sub":
            if name in self.topics:
                t = STATE.topic(name)
            else:
                if len(self.topics) >= MAX_TOPICS:
                    self.initiate_close(1008)
                    return
                t = STATE.topic(name)
                t.subs.add(self)
                self.topics.add(name)
            # Reply and registration happen together: every later message
            # (n > last) is queued after this reply, none before.
            self.enqueue(text_frame({"sub": name, "last": t.last}), 0)
        elif key == "unsub":
            if name in self.topics:
                self.topics.discard(name)
                t2 = STATE.topics.get(name)
                if t2 is not None:
                    t2.subs.discard(self)
            self.enqueue(text_frame({"unsub": name}), 0)
        else:
            self.initiate_close(1008)

    # -- lifecycle

    async def run(self) -> None:
        STATE.sessions.add(self)
        STATE.clients.add(self)
        try:
            self.transport.set_write_buffer_limits(high=WRITE_HIGH)
        except (AttributeError, ValueError, NotImplementedError):
            pass
        self.enqueue(text_frame({"hello": EPOCH}), 0)
        wt = asyncio.create_task(self.write_loop())
        ht = asyncio.create_task(self.heartbeat())
        try:
            await self.read_loop()
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            pass
        finally:
            self.detach()
            ht.cancel()
            wt.cancel()
            self.queue.clear()
            if self.close_sent:
                self.transport.close()
            else:
                self.close_sent = True
                self.transport.abort()
            try:
                await asyncio.wait_for(self.writer.wait_closed(), CLOSE_GRACE + 0.5)
            except Exception:
                pass
            self.transport.abort()
            if self.abort_handle is not None:
                self.abort_handle.cancel()
            STATE.sessions.discard(self)


# ---------------------------------------------------------------- http


class HttpError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status: int = status
        self.message: str = message


class Request:
    __slots__ = ("method", "path", "version", "headers", "body")

    def __init__(
        self, method: str, path: str, version: str, headers: dict[str, str], body: bytes
    ) -> None:
        self.method: str = method
        self.path: str = path
        self.version: str = version
        self.headers: dict[str, str] = headers
        self.body: bytes = body


async def read_chunked(reader: asyncio.StreamReader) -> bytes:
    body = bytearray()
    while True:
        line = await reader.readuntil(b"\r\n")
        size_txt = line.split(b";", 1)[0].strip()
        try:
            size = int(size_txt, 16)
        except ValueError:
            raise HttpError(400, "bad chunk size") from None
        if size < 0:
            raise HttpError(400, "bad chunk size")
        if size == 0:
            while True:
                trailer = await reader.readuntil(b"\r\n")
                if trailer == b"\r\n":
                    return bytes(body)
        if len(body) + size > MAX_BODY:
            raise HttpError(413, "body too large")
        body += await reader.readexactly(size)
        if await reader.readexactly(2) != b"\r\n":
            raise HttpError(400, "bad chunk")


async def read_request(reader: asyncio.StreamReader) -> Request | None:
    try:
        head = await reader.readuntil(b"\r\n\r\n")
    except asyncio.IncompleteReadError as e:
        if not e.partial.strip():
            return None
        raise HttpError(400, "incomplete request") from None
    except asyncio.LimitOverrunError:
        raise HttpError(400, "header too large") from None
    lines = head.decode("latin-1").lstrip("\r\n").split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) != 3:
        raise HttpError(400, "bad request line")
    method, target, version = parts
    if not method or not target or version not in ("HTTP/1.1", "HTTP/1.0"):
        raise HttpError(400, "bad request line")
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if not line:
            continue
        name, sep, value = line.partition(":")
        if not sep or not name or name != name.strip():
            raise HttpError(400, "bad header")
        key = name.lower()
        value = value.strip()
        headers[key] = f"{headers[key]}, {value}" if key in headers else value
    te = headers.get("transfer-encoding")
    if te is not None:
        if te.strip().lower() != "chunked":
            raise HttpError(400, "unsupported transfer-encoding")
        body = await read_chunked(reader)
    elif "content-length" in headers:
        cl = headers["content-length"].strip()
        if DIGITS_RE.fullmatch(cl) is None:
            raise HttpError(400, "bad content-length")
        n = int(cl)
        if n > MAX_BODY:
            raise HttpError(413, "body too large")
        body = await reader.readexactly(n)
    else:
        body = b""
    path = target.split("?", 1)[0]
    return Request(method, path, version, headers, body)


def keep_alive(req: Request) -> bool:
    conn = [t.strip().lower() for t in req.headers.get("connection", "").split(",")]
    if req.version == "HTTP/1.0":
        return "keep-alive" in conn
    return "close" not in conn


def ws_accept(req: Request) -> str | None:
    h = req.headers
    if req.version != "HTTP/1.1":
        return None
    if "websocket" not in [t.strip().lower() for t in h.get("upgrade", "").split(",")]:
        return None
    if "upgrade" not in [t.strip().lower() for t in h.get("connection", "").split(",")]:
        return None
    if h.get("sec-websocket-version", "").strip() != "13":
        return None
    key = h.get("sec-websocket-key", "").strip()
    try:
        raw = base64.b64decode(key, validate=True)
    except ValueError:
        return None
    if len(raw) != 16:
        return None
    return base64.b64encode(hashlib.sha1(key.encode("ascii") + WS_GUID).digest()).decode("ascii")


def do_publish(body: bytes) -> tuple[int, dict[str, Any]]:
    try:
        obj = json.loads(body)
    except (ValueError, RecursionError):
        return 400, {"error": "invalid json"}
    if not isinstance(obj, dict) or set(obj.keys()) != {"topic", "data"}:
        return 400, {"error": "expected {topic, data}"}
    topic = obj["topic"]
    data = obj["data"]
    if not isinstance(topic, str) or TOPIC_RE.fullmatch(topic) is None:
        return 400, {"error": "invalid topic"}
    if not isinstance(data, str):
        return 400, {"error": "data must be a string"}
    if len(data) > MAX_DATA:
        return 413, {"error": "data too long"}
    t = STATE.topic(topic)
    t.last += 1
    n = t.last
    if t.subs:
        frame = text_frame({"topic": topic, "n": n, "data": data})
        size = len(data)
        for c in list(t.subs):
            c.enqueue(frame, size, 1)
    return 200, {"n": n}


def route(req: Request) -> tuple[int, dict[str, Any], str | None]:
    if req.path == "/publish":
        if req.method != "POST":
            return 405, {"error": "method not allowed"}, "POST"
        status, payload = do_publish(req.body)
        return status, payload, None
    if req.path == "/stats":
        if req.method != "GET":
            return 405, {"error": "method not allowed"}, "GET"
        return 200, {"clients": len(STATE.clients), "dropped": STATE.dropped}, None
    return 404, {"error": "not found"}, None


async def send_response(
    writer: asyncio.StreamWriter,
    status: int,
    payload: dict[str, Any],
    close: bool,
    allow: str | None = None,
) -> None:
    body = json.dumps(payload, separators=(",", ":")).encode("ascii")
    head = [
        f"HTTP/1.1 {status} {REASONS.get(status, 'Error')}",
        "Content-Type: application/json",
        f"Content-Length: {len(body)}",
    ]
    if allow is not None:
        head.append(f"Allow: {allow}")
    if close:
        head.append("Connection: close")
    writer.write(("\r\n".join(head) + "\r\n\r\n").encode("ascii") + body)
    async with asyncio.timeout(HTTP_TIMEOUT):
        await writer.drain()


async def handle_conn(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    tr: asyncio.WriteTransport = writer.transport  # type: ignore[assignment]
    if STATE.stopping:
        tr.abort()
        return
    STATE.http_conns.add(tr)
    graceful = False
    try:
        while True:
            try:
                async with asyncio.timeout(HTTP_TIMEOUT):
                    req = await read_request(reader)
            except HttpError as e:
                await send_response(writer, e.status, {"error": e.message}, True)
                graceful = True
                return
            if req is None:
                graceful = True
                return
            if req.path == "/ws":
                if req.method != "GET":
                    keep = keep_alive(req)
                    await send_response(
                        writer, 405, {"error": "method not allowed"}, not keep, "GET"
                    )
                    if not keep:
                        graceful = True
                        return
                    continue
                accept = ws_accept(req)
                if accept is None:
                    await send_response(writer, 400, {"error": "bad websocket upgrade"}, True)
                    graceful = True
                    return
                if STATE.stopping:
                    await send_response(writer, 503, {"error": "shutting down"}, True)
                    graceful = True
                    return
                writer.write(
                    (
                        "HTTP/1.1 101 Switching Protocols\r\n"
                        "Upgrade: websocket\r\n"
                        "Connection: Upgrade\r\n"
                        f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                    ).encode("ascii")
                )
                STATE.http_conns.discard(tr)
                client = WsClient(reader, writer)
                await client.run()
                return
            status, payload, allow = route(req)
            keep = keep_alive(req)
            await send_response(writer, status, payload, not keep, allow)
            if not keep:
                graceful = True
                return
    except (TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError,
            ConnectionError, OSError, HttpError):
        pass
    finally:
        STATE.http_conns.discard(tr)
        if not tr.is_closing():
            if graceful:
                tr.close()
                asyncio.get_running_loop().call_later(HTTP_TIMEOUT, tr.abort)
            else:
                tr.abort()


# ---------------------------------------------------------------- main


async def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    loop = asyncio.get_running_loop()
    stop = asyncio.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    server = await asyncio.start_server(
        handle_conn, HOST, port, limit=MAX_HEADER, backlog=1024, reuse_address=True
    )
    await stop.wait()
    STATE.stopping = True
    server.close()
    for c in list(STATE.sessions):
        c.initiate_close(1001)
    for tr in list(STATE.http_conns):
        tr.abort()
    deadline = loop.time() + 2.0
    while STATE.sessions and loop.time() < deadline:
        await asyncio.sleep(0.05)
    for c in list(STATE.sessions):
        c.transport.abort()
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(0)


if __name__ == "__main__":
    asyncio.run(main())
