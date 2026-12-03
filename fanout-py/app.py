#!/usr/bin/env python3
"""Fan-out: a small WebSocket publish/subscribe service (standard library only)."""

from __future__ import annotations

import asyncio
import base64
import binascii
import codecs
import hashlib
import json
import os
import re
import signal
import sys
import uuid
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Final

HOST: Final[str] = "127.0.0.1"
TOPIC_RE: Final[re.Pattern[str]] = re.compile(r"[a-z0-9.-]{1,60}")
MAX_DATA_CHARS: Final[int] = 16384
MAX_BODY: Final[int] = 1 << 20
MAX_WS_MESSAGE: Final[int] = 4096
MAX_TOPICS: Final[int] = 200
SLOW_BYTES: Final[int] = 1 << 20
SLOW_COUNT: Final[int] = 1000
REQUEST_TIMEOUT: Final[float] = 10.0
IDLE_TIMEOUT: Final[float] = 10.0
PING_INTERVAL: Final[float] = 1.9
TICK: Final[float] = 1.0
CLOSE_GRACE: Final[float] = 1.5
WRITE_HIGH_WATER: Final[int] = 256 * 1024
WRITE_BATCH: Final[int] = 64 * 1024
MARK_RETRY: Final[float] = 0.25
MAX_MARKERS: Final[int] = 16
WS_GUID: Final[bytes] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
EPOCH: Final[str] = uuid.uuid4().hex

UTF8_DECODER: Final = codecs.getincrementaldecoder("utf-8")

REASONS: Final[dict[int, str]] = {
    200: "OK",
    400: "Bad Request",
    404: "Not Found",
    405: "Method Not Allowed",
    413: "Content Too Large",
}

VALID_CLOSE_CODES: Final[frozenset[int]] = frozenset(
    {1000, 1001, 1002, 1003, 1007, 1008, 1009, 1010, 1011, 1012, 1013, 1014}
)


# --------------------------------------------------------------------------- helpers


def dumps(obj: object) -> bytes:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def ws_frame(opcode: int, payload: bytes) -> bytes:
    n = len(payload)
    first = 0x80 | opcode
    if n < 126:
        header = bytes((first, n))
    elif n < 65536:
        header = bytes((first, 126)) + n.to_bytes(2, "big")
    else:
        header = bytes((first, 127)) + n.to_bytes(8, "big")
    return header + payload


def text_frame(payload: bytes) -> bytes:
    return ws_frame(0x1, payload)


def close_frame(code: int) -> bytes:
    return ws_frame(0x8, code.to_bytes(2, "big"))


def unmask(data: bytes, mask: bytes) -> bytes:
    n = len(data)
    key = (mask * (n // 4 + 1))[:n]
    return (int.from_bytes(data, "little") ^ int.from_bytes(key, "little")).to_bytes(n, "little")


def valid_close_code(code: int) -> bool:
    return code in VALID_CLOSE_CODES or 3000 <= code <= 4999


# --------------------------------------------------------------------------- state


class Topic:
    __slots__ = ("last", "subs")

    def __init__(self) -> None:
        self.last: int = 0
        self.subs: set[Client] = set()


class State:
    def __init__(self) -> None:
        self.topics: dict[str, Topic] = {}
        self.clients: set[Client] = set()
        self.open_count: int = 0
        self.dropped: int = 0
        self.transports: set[asyncio.WriteTransport] = set()
        self.http_transports: set[asyncio.WriteTransport] = set()
        self.sessions: set[asyncio.Task[Any]] = set()


STATE: Final[State] = State()


def drop_topic_if_unused(name: str, topic: Topic) -> None:
    if not topic.subs and topic.last == 0 and STATE.topics.get(name) is topic:
        del STATE.topics[name]


def publish(name: str, data: str, cost: int) -> int:
    topic = STATE.topics.get(name)
    if topic is None:
        topic = Topic()
        STATE.topics[name] = topic
    topic.last += 1
    n = topic.last
    if topic.subs:
        frame = text_frame(dumps({"topic": name, "n": n, "data": data}))
        for client in list(topic.subs):
            client.enqueue(frame, cost)
    return n


class WsError(Exception):
    def __init__(self, code: int) -> None:
        super().__init__(code)
        self.code = code


# --------------------------------------------------------------------------- client


class Client:
    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.reader: asyncio.StreamReader = reader
        self.writer: asyncio.StreamWriter = writer
        self.transport: asyncio.WriteTransport = writer.transport
        self.loop: asyncio.AbstractEventLoop = asyncio.get_running_loop()
        self.queue: deque[tuple[bytes, int, int]] = deque()
        self.qbytes: int = 0
        self.qmsgs: int = 0
        # Messages already handed to the socket. They count as waiting until
        # the client answers a marker ping sent after them: TCP buffers can
        # hold thousands of small messages for a client that reads nothing.
        self.sent_msgs: int = 0
        self.sent_bytes: int = 0
        self.acked_msgs: int = 0
        self.acked_bytes: int = 0
        self.marked_msgs: int = 0
        self.marker_seq: int = 0
        self.markers: deque[tuple[int, int, int, float]] = deque()
        self.wake: asyncio.Event = asyncio.Event()
        self.topics: set[str] = set()
        self.closing: bool = False
        self.detached: bool = False
        now = self.loop.time()
        self.last_recv: float = now
        self.last_ping: float = now
        self.abort_handle: asyncio.TimerHandle | None = None

    # Outbound queue. Everything that must keep its order (replies and topic
    # messages) goes through here; only control frames bypass it.
    def enqueue(self, frame: bytes, cost: int, count: int = 1) -> None:
        if self.closing:
            return
        self.queue.append((frame, cost, count))
        self.qbytes += cost
        self.qmsgs += count
        waiting_msgs = self.qmsgs + self.sent_msgs - self.acked_msgs
        waiting_bytes = self.qbytes + self.sent_bytes - self.acked_bytes
        if waiting_bytes > SLOW_BYTES or waiting_msgs > SLOW_COUNT:
            STATE.dropped += 1
            self.close(1013)
            return
        self.wake.set()

    def maybe_mark(self) -> None:
        """Send a marker ping covering every message written so far."""
        if self.closing or self.sent_msgs == self.marked_msgs:
            return
        now = self.loop.time()
        if self.markers and now - self.markers[-1][3] < MARK_RETRY:
            return
        self.marker_seq += 1
        seq = self.marker_seq
        self.markers.append((seq, self.sent_msgs, self.sent_bytes, now))
        if len(self.markers) > MAX_MARKERS:
            self.markers.popleft()
        self.marked_msgs = self.sent_msgs
        self.send_direct(ws_frame(0x9, seq.to_bytes(8, "big")))

    def on_pong(self, payload: bytes) -> None:
        if len(payload) != 8 or not self.markers:
            return
        seq = int.from_bytes(payload, "big")
        if seq > self.marker_seq:
            return
        acked: tuple[int, int, int, float] | None = None
        while self.markers and self.markers[0][0] <= seq:
            acked = self.markers.popleft()
        if acked is not None:
            if acked[1] > self.acked_msgs:
                self.acked_msgs = acked[1]
            if acked[2] > self.acked_bytes:
                self.acked_bytes = acked[2]
        self.maybe_mark()

    def send_direct(self, frame: bytes) -> None:
        if self.closing or self.transport.is_closing():
            return
        try:
            self.transport.write(frame)
        except Exception:
            pass

    def schedule_abort(self) -> None:
        if self.abort_handle is None:
            self.abort_handle = self.loop.call_later(CLOSE_GRACE, self.transport.abort)

    def detach(self) -> None:
        """Release everything this client holds. Idempotent."""
        if self.detached:
            return
        self.detached = True
        self.closing = True
        STATE.open_count -= 1
        STATE.clients.discard(self)
        for name in self.topics:
            topic = STATE.topics.get(name)
            if topic is not None:
                topic.subs.discard(self)
                drop_topic_if_unused(name, topic)
        self.topics.clear()
        self.queue.clear()
        self.qbytes = 0
        self.qmsgs = 0
        self.markers.clear()
        self.wake.set()

    def close(self, code: int) -> None:
        if self.closing:
            return
        self.detach()
        t = self.transport
        if not t.is_closing():
            try:
                t.write(close_frame(code))
                if t.can_write_eof():
                    t.write_eof()
            except Exception:
                pass
        self.schedule_abort()

    def handle_text(self, text: str) -> None:
        try:
            obj: Any = json.loads(text)
        except Exception:
            self.close(1008)
            return
        if not isinstance(obj, dict) or len(obj) != 1:
            self.close(1008)
            return
        key, val = next(iter(obj.items()))
        if key not in ("sub", "unsub") or not isinstance(val, str) or TOPIC_RE.fullmatch(val) is None:
            self.close(1008)
            return
        if key == "sub":
            topic = STATE.topics.get(val)
            if val not in self.topics:
                if len(self.topics) >= MAX_TOPICS:
                    self.close(1008)
                    return
                if topic is None:
                    topic = Topic()
                    STATE.topics[val] = topic
                topic.subs.add(self)
                self.topics.add(val)
            assert topic is not None
            self.enqueue(text_frame(dumps({"sub": val, "last": topic.last})), 0, 0)
        else:
            if val in self.topics:
                self.topics.discard(val)
                topic = STATE.topics.get(val)
                if topic is not None:
                    topic.subs.discard(self)
                    drop_topic_if_unused(val, topic)
            self.enqueue(text_frame(dumps({"unsub": val})), 0, 0)


async def writer_loop(c: Client) -> None:
    t = c.transport
    q = c.queue
    try:
        while True:
            if c.closing:
                return
            if not q:
                c.wake.clear()
                await c.wake.wait()
                continue
            parts: list[bytes] = []
            size = 0
            while q and size < WRITE_BATCH:
                frame, cost, count = q.popleft()
                c.qbytes -= cost
                c.qmsgs -= count
                c.sent_bytes += cost
                c.sent_msgs += count
                parts.append(frame)
                size += len(frame)
            t.write(parts[0] if len(parts) == 1 else b"".join(parts))
            c.maybe_mark()
            await c.writer.drain()
    except asyncio.CancelledError:
        raise
    except Exception:
        return


def handle_close_frame(c: Client, payload: bytes) -> None:
    if len(payload) == 1:
        raise WsError(1002)
    code = 1000
    if len(payload) >= 2:
        code = int.from_bytes(payload[:2], "big")
        if not valid_close_code(code):
            raise WsError(1002)
        try:
            payload[2:].decode("utf-8")
        except UnicodeDecodeError:
            raise WsError(1007) from None
    if c.closing:
        return
    c.close(code)


async def read_frames(c: Client) -> None:
    r = c.reader
    loop = c.loop
    in_text = False
    parts: list[str] = []
    size = 0
    dec = UTF8_DECODER("strict")
    while True:
        head = await r.readexactly(2)
        c.last_recv = loop.time()
        b0 = head[0]
        b1 = head[1]
        fin = (b0 & 0x80) != 0
        op = b0 & 0x0F
        if b0 & 0x70:
            raise WsError(1002)
        if not (b1 & 0x80):
            raise WsError(1002)
        ln = b1 & 0x7F
        if op >= 8:
            if op not in (0x8, 0x9, 0xA):
                raise WsError(1002)
            if not fin or ln > 125:
                raise WsError(1002)
        else:
            if op not in (0x0, 0x1, 0x2):
                raise WsError(1002)
            if op == 0x0:
                if not in_text:
                    raise WsError(1002)
            else:
                if in_text:
                    raise WsError(1002)
                if op == 0x2:
                    raise WsError(1003)
            if ln == 126:
                ln = int.from_bytes(await r.readexactly(2), "big")
            elif ln == 127:
                ln = int.from_bytes(await r.readexactly(8), "big")
                if ln >> 63:
                    raise WsError(1002)
            if size + ln > MAX_WS_MESSAGE:
                raise WsError(1009)
        mask = await r.readexactly(4)
        payload = unmask(await r.readexactly(ln), mask) if ln else b""
        c.last_recv = loop.time()
        if op == 0x8:
            handle_close_frame(c, payload)
            return
        if op == 0x9:
            c.send_direct(ws_frame(0xA, payload))
            continue
        if op == 0xA:
            c.on_pong(payload)
            continue
        if op == 0x1:
            in_text = True
            parts = []
            size = 0
            dec = UTF8_DECODER("strict")
        try:
            parts.append(dec.decode(payload, fin))
        except UnicodeDecodeError:
            raise WsError(1007) from None
        size += ln
        if fin:
            in_text = False
            text = "".join(parts)
            parts = []
            size = 0
            if not c.closing:
                c.handle_text(text)


async def read_loop(c: Client) -> None:
    try:
        await read_frames(c)
    except WsError as e:
        c.close(e.code)
        # The stream is out of sync now: discard input until the peer goes
        # away (or the abort timer fires), so our close frame is not lost to a
        # reset caused by unread data.
        try:
            while await c.reader.read(65536):
                pass
        except Exception:
            pass
    except (asyncio.IncompleteReadError, ConnectionError):
        pass


async def ws_session(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, accept: str) -> None:
    c = Client(reader, writer)
    STATE.clients.add(c)
    STATE.open_count += 1
    task = asyncio.current_task()
    if task is not None:
        STATE.sessions.add(task)
    t = c.transport
    wtask: asyncio.Task[None] | None = None
    try:
        t.set_write_buffer_limits(high=WRITE_HIGH_WATER)
        response = (
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
        ).encode("ascii")
        t.write(response + text_frame(dumps({"hello": EPOCH})))
        wtask = asyncio.create_task(writer_loop(c))
        await read_loop(c)
    except asyncio.CancelledError:
        raise
    except Exception:
        pass
    finally:
        c.detach()
        if wtask is not None:
            wtask.cancel()
        if task is not None:
            STATE.sessions.discard(task)
        try:
            t.close()
        except Exception:
            pass
        c.schedule_abort()


# --------------------------------------------------------------------------- HTTP


class HttpError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


@dataclass(slots=True)
class HttpRequest:
    method: str
    target: str
    version: str
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    too_large: bool = False
    keep_alive: bool = True


def header_tokens(value: str) -> list[str]:
    return [x.strip().lower() for x in value.split(",") if x.strip()]


async def read_chunked(reader: asyncio.StreamReader) -> tuple[bytes, bool]:
    body = bytearray()
    while True:
        line = await reader.readuntil(b"\r\n")
        size_text = line.split(b";", 1)[0].strip()
        try:
            size = int(size_text, 16)
        except ValueError:
            raise HttpError(400, "bad chunk size") from None
        if size < 0:
            raise HttpError(400, "bad chunk size")
        if size == 0:
            while True:
                trailer = await reader.readuntil(b"\r\n")
                if trailer == b"\r\n":
                    return bytes(body), False
        if len(body) + size > MAX_BODY:
            return b"", True
        body += await reader.readexactly(size)
        if await reader.readexactly(2) != b"\r\n":
            raise HttpError(400, "bad chunk")


async def read_request(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> HttpRequest | None:
    try:
        raw = await reader.readuntil(b"\r\n\r\n")
    except asyncio.IncompleteReadError as e:
        if e.partial.strip():
            raise HttpError(400, "incomplete request") from None
        return None
    except asyncio.LimitOverrunError:
        raise HttpError(400, "request head too large") from None
    text = raw.decode("latin-1").lstrip("\r\n")
    lines = text.split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) != 3:
        raise HttpError(400, "bad request line")
    method, target, version = parts
    if version not in ("HTTP/1.1", "HTTP/1.0") or not method or not target.startswith("/"):
        raise HttpError(400, "bad request line")
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if not line:
            continue
        name, sep, value = line.partition(":")
        if not sep or not name or name != name.strip() or " " in name or "\t" in name:
            raise HttpError(400, "bad header")
        key = name.lower()
        value = value.strip()
        if key in headers:
            headers[key] = headers[key] + ", " + value
        else:
            headers[key] = value
    conn = header_tokens(headers.get("connection", ""))
    keep_alive = ("close" not in conn) if version == "HTTP/1.1" else ("keep-alive" in conn)
    req = HttpRequest(method=method, target=target, version=version, headers=headers, keep_alive=keep_alive)

    te = headers.get("transfer-encoding")
    if te is not None:
        if header_tokens(te) != ["chunked"]:
            raise HttpError(400, "unsupported transfer-encoding")
        if "100-continue" in header_tokens(headers.get("expect", "")):
            writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
        body, too_large = await read_chunked(reader)
        req.body = body
        req.too_large = too_large
    elif "content-length" in headers:
        cl = headers["content-length"]
        if not cl.isdigit() or not cl.isascii():
            raise HttpError(400, "bad content-length")
        n = int(cl)
        if n > MAX_BODY:
            req.too_large = True
        else:
            if n > 0 and "100-continue" in header_tokens(headers.get("expect", "")):
                writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
            req.body = await reader.readexactly(n) if n else b""
    if req.too_large:
        req.keep_alive = False
    return req


def http_response(status: int, obj: object, keep_alive: bool, extra: str = "") -> bytes:
    body = dumps(obj)
    head = (
        f"HTTP/1.1 {status} {REASONS.get(status, 'Error')}\r\n"
        "Content-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: {'keep-alive' if keep_alive else 'close'}\r\n"
        f"{extra}\r\n"
    )
    return head.encode("latin-1") + body


async def send(writer: asyncio.StreamWriter, data: bytes) -> bool:
    try:
        writer.write(data)
        async with asyncio.timeout(REQUEST_TIMEOUT):
            await writer.drain()
        return True
    except asyncio.CancelledError:
        raise
    except Exception:
        return False


def websocket_accept(req: HttpRequest) -> str | None:
    if req.version != "HTTP/1.1":
        return None
    h = req.headers
    if "websocket" not in header_tokens(h.get("upgrade", "")):
        return None
    if "upgrade" not in header_tokens(h.get("connection", "")):
        return None
    if h.get("sec-websocket-version", "").strip() != "13":
        return None
    key = h.get("sec-websocket-key", "").strip()
    try:
        raw = base64.b64decode(key, validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(raw) != 16:
        return None
    return base64.b64encode(hashlib.sha1(key.encode("ascii") + WS_GUID).digest()).decode("ascii")


def do_publish(req: HttpRequest) -> tuple[int, dict[str, Any]]:
    if req.too_large:
        return 413, {"error": "body too large"}
    try:
        obj: Any = json.loads(req.body.decode("utf-8"))
    except Exception:
        return 400, {"error": "malformed JSON"}
    if not isinstance(obj, dict) or set(obj.keys()) != {"topic", "data"}:
        return 400, {"error": "expected {topic, data}"}
    topic = obj["topic"]
    data = obj["data"]
    if not isinstance(topic, str) or TOPIC_RE.fullmatch(topic) is None:
        return 400, {"error": "bad topic"}
    if not isinstance(data, str):
        return 400, {"error": "data must be a string"}
    if len(data) > MAX_DATA_CHARS:
        return 413, {"error": "data too long"}
    try:
        cost = len(data.encode("utf-8"))
    except UnicodeEncodeError:
        return 400, {"error": "data is not valid unicode"}
    n = publish(topic, data, cost)
    return 200, {"n": n}


async def handle_conn(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    transport: asyncio.WriteTransport = writer.transport
    STATE.transports.add(transport)
    STATE.http_transports.add(transport)
    upgraded = False
    try:
        while True:
            try:
                async with asyncio.timeout(REQUEST_TIMEOUT):
                    req = await read_request(reader, writer)
            except HttpError as e:
                await send(writer, http_response(e.status, {"error": e.message}, False))
                return
            except (TimeoutError, ConnectionError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
                return
            if req is None:
                return
            path = req.target.split("?", 1)[0]
            keep = req.keep_alive
            status: int
            obj: dict[str, Any]
            extra: str
            if path == "/ws":
                if req.method != "GET":
                    status, obj, extra = 405, {"error": "method not allowed"}, "Allow: GET\r\n"
                else:
                    accept = websocket_accept(req)
                    if accept is None:
                        status, obj, extra = 400, {"error": "not a valid WebSocket upgrade"}, ""
                        keep = False
                    else:
                        upgraded = True
                        STATE.http_transports.discard(transport)
                        await ws_session(reader, writer, accept)
                        return
            elif path == "/publish":
                if req.method != "POST":
                    status, obj, extra = 405, {"error": "method not allowed"}, "Allow: POST\r\n"
                else:
                    status, obj = do_publish(req)
                    extra = ""
            elif path == "/stats":
                if req.method != "GET":
                    status, obj, extra = 405, {"error": "method not allowed"}, "Allow: GET\r\n"
                else:
                    status, obj, extra = 200, {"clients": STATE.open_count, "dropped": STATE.dropped}, ""
            else:
                status, obj, extra = 404, {"error": "not found"}, ""
            ok = await send(writer, http_response(status, obj, keep, extra))
            if not ok or not keep:
                return
    except asyncio.CancelledError:
        raise
    except Exception:
        pass
    finally:
        STATE.http_transports.discard(transport)
        STATE.transports.discard(transport)
        if not upgraded:
            try:
                transport.close()
            except Exception:
                pass
            asyncio.get_running_loop().call_later(CLOSE_GRACE, transport.abort)


# --------------------------------------------------------------------------- main


async def ticker() -> None:
    loop = asyncio.get_running_loop()
    ping = ws_frame(0x9, b"")
    while True:
        await asyncio.sleep(TICK)
        now = loop.time()
        for c in list(STATE.clients):
            if c.closing:
                continue
            if now - c.last_recv > IDLE_TIMEOUT:
                c.close(1001)
            else:
                if now - c.last_ping >= PING_INTERVAL:
                    c.last_ping = now
                    c.send_direct(ping)
                c.maybe_mark()


async def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    server = await asyncio.start_server(handle_conn, HOST, port, backlog=1024)
    loop = asyncio.get_running_loop()
    stop = asyncio.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, stop.set)
        except (NotImplementedError, RuntimeError):
            pass
    tick = asyncio.create_task(ticker())
    await stop.wait()

    tick.cancel()
    server.close()
    for c in list(STATE.clients):
        c.close(1001)
    for t in list(STATE.http_transports):
        t.abort()
    pending = set(STATE.sessions)
    if pending:
        await asyncio.wait(pending, timeout=CLOSE_GRACE)
    for t in list(STATE.transports):
        t.abort()
    await asyncio.sleep(0.05)


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
    sys.exit(0)
