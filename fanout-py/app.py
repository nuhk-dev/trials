from __future__ import annotations

import asyncio
import base64
import binascii
import codecs
import hashlib
import json
import os
import re
import secrets
import signal
import time
import urllib.parse
from collections import deque
from dataclasses import dataclass, field
from typing import Final

HOST: Final[str] = "127.0.0.1"
PORT: Final[int] = int(os.environ.get("PORT", "8000"))
GUID: Final[str] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

TOPIC_RE: Final[re.Pattern[str]] = re.compile(r"[a-z0-9.-]{1,60}")
MAX_TOPICS_PER_CLIENT: Final[int] = 200
MAX_DATA_CHARS: Final[int] = 16384
MAX_MESSAGE_BYTES: Final[int] = 4096
MAX_QUEUED_MESSAGES: Final[int] = 1000
MAX_QUEUED_DATA_BYTES: Final[int] = 1024 * 1024
MAX_HTTP_BODY: Final[int] = 1024 * 1024
REQUEST_TIMEOUT: Final[float] = 10.0
IDLE_TIMEOUT: Final[float] = 10.0
PING_INTERVAL: Final[float] = 2.0
HEARTBEAT_TICK: Final[float] = 0.5
READER_LIMIT: Final[int] = 65536

REASONS: Final[dict[int, str]] = {
    101: "Switching Protocols",
    200: "OK",
    400: "Bad Request",
    404: "Not Found",
    405: "Method Not Allowed",
    413: "Content Too Large",
}


class WSError(Exception):
    """A WebSocket protocol failure that must close the connection."""

    def __init__(self, code: int) -> None:
        super().__init__(code)
        self.code: int = code


class _Closed(Exception):
    """Internal sentinel: the close handshake is complete."""


class HttpError(Exception):
    """An HTTP-level failure detected while reading a request."""

    def __init__(self, status: int, message: str, close: bool = True) -> None:
        super().__init__(message)
        self.status: int = status
        self.message: str = message
        self.close: bool = close


@dataclass(slots=True)
class OutMessage:
    frame: bytes
    data_bytes: int


@dataclass(slots=True)
class Topic:
    last: int = 0
    subs: set[ClientConnection] = field(default_factory=set)


class State:
    def __init__(self) -> None:
        self.topics: dict[str, Topic] = {}
        self.clients: set[ClientConnection] = set()
        self.dropped: int = 0
        self.hello: str = secrets.token_hex(16)


@dataclass(slots=True)
class Request:
    method: str
    target: str
    version: str
    headers: dict[str, str]
    body: bytes
    keep_alive: bool


def encode_frame(opcode: int, payload: bytes, fin: bool = True) -> bytes:
    b0 = (0x80 if fin else 0x00) | (opcode & 0x0F)
    length = len(payload)
    if length < 126:
        header = bytes((b0, length))
    elif length <= 0xFFFF:
        header = bytes((b0, 126)) + length.to_bytes(2, "big")
    else:
        header = bytes((b0, 127)) + length.to_bytes(8, "big")
    return header + payload


def close_payload(code: int, reason: str = "") -> bytes:
    return code.to_bytes(2, "big") + reason.encode("utf-8")[:123]


def valid_close_code(code: int) -> bool:
    if 1000 <= code <= 1003:
        return True
    if 1007 <= code <= 1014:
        return True
    if 3000 <= code <= 4999:
        return True
    return False


def header_tokens(value: str) -> list[str]:
    return [part.strip().lower() for part in value.split(",") if part.strip()]


def error_body(message: str) -> bytes:
    return json.dumps({"error": message}, separators=(",", ":")).encode("utf-8")


async def send_response(
    writer: asyncio.StreamWriter,
    status: int,
    body: bytes,
    *,
    keep_alive: bool,
    extra_headers: dict[str, str] | None = None,
) -> None:
    reason = REASONS.get(status, "Error")
    lines = [
        f"HTTP/1.1 {status} {reason}",
        "Content-Type: application/json",
        f"Content-Length: {len(body)}",
        f"Connection: {'keep-alive' if keep_alive else 'close'}",
    ]
    if extra_headers is not None:
        for name, value in extra_headers.items():
            lines.append(f"{name}: {value}")
    data = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body
    writer.write(data)
    await writer.drain()


async def send_error(
    writer: asyncio.StreamWriter,
    status: int,
    message: str,
    *,
    keep_alive: bool,
    extra: dict[str, str] | None = None,
) -> None:
    await send_response(
        writer,
        status,
        error_body(message),
        keep_alive=keep_alive,
        extra_headers=extra,
    )


async def read_chunked(reader: asyncio.StreamReader) -> bytes:
    body = bytearray()
    total = 0
    while True:
        try:
            line = await reader.readuntil(b"\r\n")
        except asyncio.LimitOverrunError:
            raise HttpError(400, "chunk line too long", True)
        if not line.endswith(b"\r\n"):
            raise HttpError(400, "bad chunk", True)
        size_part = line[:-2].split(b";", 1)[0].strip()
        try:
            size = int(size_part, 16)
        except ValueError:
            raise HttpError(400, "bad chunk size", True)
        if size < 0:
            raise HttpError(400, "bad chunk size", True)
        if size == 0:
            while True:
                try:
                    trailer = await reader.readuntil(b"\r\n")
                except asyncio.LimitOverrunError:
                    raise HttpError(400, "trailer too long", True)
                if trailer == b"\r\n":
                    return bytes(body)
        total += size
        if total > MAX_HTTP_BODY:
            raise HttpError(413, "body too large", True)
        try:
            body.extend(await reader.readexactly(size))
        except asyncio.IncompleteReadError:
            raise HttpError(400, "incomplete chunk", True)
        try:
            crlf = await reader.readexactly(2)
        except asyncio.IncompleteReadError:
            raise HttpError(400, "incomplete chunk", True)
        if crlf != b"\r\n":
            raise HttpError(400, "bad chunk terminator", True)


async def read_request(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter
) -> Request | None:
    try:
        head = await reader.readuntil(b"\r\n\r\n")
    except asyncio.IncompleteReadError as exc:
        if not exc.partial:
            return None
        raise HttpError(400, "incomplete request", True)
    except asyncio.LimitOverrunError:
        raise HttpError(400, "headers too large", True)

    if not head.endswith(b"\r\n\r\n"):
        raise HttpError(400, "bad request", True)
    raw = head[:-4]
    text = raw.decode("latin-1")
    lines = text.split("\r\n")
    if not lines:
        raise HttpError(400, "empty request", True)
    request_line = lines[0]
    parts = request_line.split(" ")
    if len(parts) != 3:
        raise HttpError(400, "bad request line", True)
    method, target, version = parts
    if not method or not target or not version.startswith("HTTP/"):
        raise HttpError(400, "bad request line", True)

    headers: dict[str, str] = {}
    for line in lines[1:]:
        if not line:
            raise HttpError(400, "bad header", True)
        if ":" not in line:
            raise HttpError(400, "bad header", True)
        name, value = line.split(":", 1)
        name = name.strip().lower()
        if not name or " " in name or "\t" in name:
            raise HttpError(400, "bad header name", True)
        value = value.strip()
        if name in headers:
            headers[name] = headers[name] + ", " + value
        else:
            headers[name] = value

    transfer = headers.get("transfer-encoding", "").lower()
    chunked = "chunked" in header_tokens(transfer)
    has_length = "content-length" in headers
    content_length = 0
    if has_length:
        try:
            content_length = int(headers["content-length"].strip())
        except ValueError:
            raise HttpError(400, "bad content-length", True)
        if content_length < 0:
            raise HttpError(400, "bad content-length", True)
        if content_length > MAX_HTTP_BODY:
            raise HttpError(413, "body too large", True)

    expect = headers.get("expect", "").strip().lower()
    if expect == "100-continue" and (chunked or content_length > 0):
        writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
        await writer.drain()

    if chunked:
        body = await read_chunked(reader)
    elif has_length and content_length > 0:
        try:
            body = await reader.readexactly(content_length)
        except asyncio.IncompleteReadError:
            raise HttpError(400, "incomplete body", True)
    else:
        body = b""

    conn_tokens = header_tokens(headers.get("connection", ""))
    if version == "HTTP/1.0":
        keep_alive = "keep-alive" in conn_tokens
    else:
        keep_alive = "close" not in conn_tokens

    return Request(method, target, version, headers, body, keep_alive)


def is_websocket_upgrade(req: Request) -> bool:
    if req.version != "HTTP/1.1":
        return False
    if "websocket" not in header_tokens(req.headers.get("upgrade", "")):
        return False
    if "upgrade" not in header_tokens(req.headers.get("connection", "")):
        return False
    if req.headers.get("sec-websocket-version", "").strip() != "13":
        return False
    key = req.headers.get("sec-websocket-key")
    if key is None:
        return False
    key = key.strip()
    try:
        raw = base64.b64decode(key, validate=True)
    except (binascii.Error, ValueError):
        return False
    if len(raw) != 16:
        return False
    try:
        key.encode("ascii")
    except UnicodeEncodeError:
        return False
    return True


def websocket_accept(key: str) -> str:
    digest = hashlib.sha1((key + GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def handle_publish(state: State, body: bytes) -> tuple[int, bytes]:
    try:
        value = json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError, ValueError, RecursionError):
        return 400, error_body("malformed json")
    if not isinstance(value, dict):
        return 400, error_body("body must be an object")
    if set(value.keys()) != {"topic", "data"}:
        return 400, error_body("expected exactly topic and data")
    topic = value["topic"]
    data = value["data"]
    if not isinstance(topic, str) or not isinstance(data, str):
        return 400, error_body("topic and data must be strings")
    if TOPIC_RE.fullmatch(topic) is None:
        return 400, error_body("invalid topic")
    if len(data) > MAX_DATA_CHARS:
        return 413, error_body("data too long")

    topic_state = state.topics.get(topic)
    if topic_state is None:
        topic_state = Topic()
        state.topics[topic] = topic_state
    topic_state.last += 1
    number = topic_state.last

    data_bytes = len(data.encode("utf-8", "surrogatepass"))
    text = json.dumps(
        {"topic": topic, "n": number, "data": data},
        ensure_ascii=True,
        separators=(",", ":"),
    )
    message = OutMessage(encode_frame(0x1, text.encode("utf-8")), data_bytes)
    for client in tuple(topic_state.subs):
        client.enqueue_message(message)
    return 200, json.dumps({"n": number}, separators=(",", ":")).encode("utf-8")


class ClientConnection:
    __slots__ = (
        "state",
        "reader",
        "writer",
        "subs",
        "queue",
        "wake",
        "send_lock",
        "pending_msgs",
        "pending_bytes",
        "last_activity",
        "last_ping",
        "closed",
        "finalized",
        "slow",
        "closing",
        "writer_task",
        "heartbeat_task",
        "close_task",
        "decoder",
        "fragments",
        "frag_len",
        "frag_active",
    )

    def __init__(
        self,
        state: State,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        self.state: State = state
        self.reader: asyncio.StreamReader = reader
        self.writer: asyncio.StreamWriter = writer
        self.subs: set[str] = set()
        self.queue: deque[OutMessage | bytes] = deque()
        self.wake: asyncio.Event = asyncio.Event()
        self.send_lock: asyncio.Lock = asyncio.Lock()
        self.pending_msgs: int = 0
        self.pending_bytes: int = 0
        self.last_activity: float = time.monotonic()
        self.last_ping: float = time.monotonic()
        self.closed: bool = False
        self.finalized: bool = False
        self.slow: bool = False
        self.closing: bool = False
        self.writer_task: asyncio.Task[None] | None = None
        self.heartbeat_task: asyncio.Task[None] | None = None
        self.close_task: asyncio.Task[None] | None = None
        self.decoder: codecs.IncrementalDecoder = codecs.getincrementaldecoder(
            "utf-8"
        )("strict")
        self.fragments: list[str] = []
        self.frag_len: int = 0
        self.frag_active: bool = False

    async def run(self) -> None:
        self.state.clients.add(self)
        hello_text = json.dumps(
            {"hello": self.state.hello}, separators=(",", ":")
        )
        self.queue.append(encode_frame(0x1, hello_text.encode("utf-8")))
        self.wake.set()
        self.writer_task = asyncio.create_task(self.writer_loop())
        self.heartbeat_task = asyncio.create_task(self.heartbeat_loop())
        try:
            await self.reader_loop()
        except asyncio.CancelledError:
            raise
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            pass
        finally:
            self.finalize()
            await self.cancel_tasks()
            self.shutdown_transport()
            try:
                await asyncio.wait_for(self.writer.wait_closed(), 0.5)
            except Exception:
                self.abort()

    async def reader_loop(self) -> None:
        while not self.closed:
            try:
                text = await self.read_frame()
            except _Closed:
                return
            except WSError as exc:
                await self.fail(exc.code)
                return
            except (asyncio.IncompleteReadError, ConnectionError, OSError):
                return
            if text is not None and not self.process_text(text):
                await self.fail(1008)
                return

    async def read_frame(self) -> str | None:
        header = await self.reader.readexactly(2)
        b0 = header[0]
        b1 = header[1]
        fin = (b0 & 0x80) != 0
        if b0 & 0x70:
            raise WSError(1002)
        opcode = b0 & 0x0F
        masked = (b1 & 0x80) != 0
        length = b1 & 0x7F
        if not masked:
            raise WSError(1002)
        if opcode not in (0x0, 0x1, 0x2, 0x8, 0x9, 0xA):
            raise WSError(1002)

        if length == 126:
            ext = await self.reader.readexactly(2)
            length = int.from_bytes(ext, "big")
        elif length == 127:
            ext = await self.reader.readexactly(8)
            if ext[0] & 0x80:
                raise WSError(1002)
            length = int.from_bytes(ext, "big")

        control = opcode >= 0x8
        if control:
            if not fin or length > 125:
                raise WSError(1002)
        else:
            if opcode == 0x2:
                raise WSError(1003)
            if opcode == 0x1:
                if self.frag_active:
                    raise WSError(1002)
            else:
                if not self.frag_active:
                    raise WSError(1002)
            if self.frag_len + length > MAX_MESSAGE_BYTES:
                raise WSError(1009)

        key = await self.reader.readexactly(4)
        payload = await self.reader.readexactly(length)
        if payload:
            payload = bytes(
                byte ^ key[index & 3] for index, byte in enumerate(payload)
            )
        self.last_activity = time.monotonic()

        if control:
            await self.handle_control(opcode, payload)
            return None

        if opcode == 0x1:
            self.frag_active = True
            self.frag_len = 0
            self.fragments.clear()
            self.decoder = codecs.getincrementaldecoder("utf-8")("strict")

        try:
            piece = self.decoder.decode(payload, final=fin)
        except UnicodeDecodeError:
            raise WSError(1007)
        self.frag_len += length
        self.fragments.append(piece)
        if not fin:
            return None
        self.frag_active = False
        self.frag_len = 0
        full = "".join(self.fragments)
        self.fragments.clear()
        return full

    async def handle_control(self, opcode: int, payload: bytes) -> None:
        if opcode == 0x9:
            frame = encode_frame(0xA, payload)
            try:
                await asyncio.wait_for(self.write_frame(frame, 0.75), 1.0)
            except Exception:
                pass
            return
        if opcode == 0xA:
            return
        await self.handle_close(payload)
        raise _Closed()

    async def handle_close(self, payload: bytes) -> None:
        if len(payload) == 1:
            raise WSError(1002)
        if len(payload) >= 2:
            code = int.from_bytes(payload[:2], "big")
            if not valid_close_code(code):
                raise WSError(1002)
            try:
                payload[2:].decode("utf-8")
            except UnicodeDecodeError:
                raise WSError(1007)
        if self.closing:
            return
        self.closing = True
        frame = encode_frame(0x8, payload)
        ok = False
        try:
            ok = await asyncio.wait_for(
                self.write_frame(frame, 0.75, allow_closing=True), 1.0
            )
        except Exception:
            ok = False
        if ok:
            self.shutdown_transport()
        else:
            self.abort()

    def process_text(self, text: str) -> bool:
        if self.slow or self.closing or self.closed:
            return True
        try:
            value = json.loads(text)
        except (json.JSONDecodeError, ValueError, TypeError, RecursionError):
            return False
        if not isinstance(value, dict) or len(value) != 1:
            return False

        if "sub" in value:
            topic = value["sub"]
            if not isinstance(topic, str):
                return False
            if TOPIC_RE.fullmatch(topic) is None:
                return False
            if topic not in self.subs:
                if len(self.subs) >= MAX_TOPICS_PER_CLIENT:
                    return False
                topic_state = self.state.topics.get(topic)
                if topic_state is None:
                    topic_state = Topic()
                    self.state.topics[topic] = topic_state
                topic_state.subs.add(self)
                self.subs.add(topic)
            else:
                topic_state = self.state.topics.get(topic)
            last = topic_state.last if topic_state is not None else 0
            ack = json.dumps(
                {"sub": topic, "last": last}, separators=(",", ":")
            )
            self.enqueue_raw(encode_frame(0x1, ack.encode("utf-8")))
            return True

        if "unsub" in value:
            topic = value["unsub"]
            if not isinstance(topic, str):
                return False
            if TOPIC_RE.fullmatch(topic) is None:
                return False
            if topic in self.subs:
                self.subs.discard(topic)
                topic_state = self.state.topics.get(topic)
                if topic_state is not None:
                    topic_state.subs.discard(self)
            ack = json.dumps({"unsub": topic}, separators=(",", ":"))
            self.enqueue_raw(encode_frame(0x1, ack.encode("utf-8")))
            return True

        return False

    async def writer_loop(self) -> None:
        try:
            while not self.closed:
                if self.closing:
                    return
                if not self.queue:
                    self.wake.clear()
                    if not self.queue:
                        await self.wake.wait()
                        continue
                    continue
                item = self.queue.popleft()
                if isinstance(item, OutMessage):
                    ok = await self.write_frame(item.frame, None)
                    if self.pending_msgs > 0:
                        self.pending_msgs -= 1
                    if self.pending_bytes >= item.data_bytes:
                        self.pending_bytes -= item.data_bytes
                    else:
                        self.pending_bytes = 0
                else:
                    ok = await self.write_frame(item, None)
                if not ok:
                    if self.closing or self.closed:
                        return
                    self.abort()
                    return
        except asyncio.CancelledError:
            raise
        except Exception:
            self.abort()

    async def write_frame(
        self, frame: bytes, timeout: float | None, *, allow_closing: bool = False
    ) -> bool:
        if self.closed:
            return False
        try:
            if timeout is None:
                await self.send_lock.acquire()
            else:
                await asyncio.wait_for(self.send_lock.acquire(), timeout)
        except asyncio.TimeoutError:
            return False
        try:
            if self.closed or (self.closing and not allow_closing):
                return False
            if self.writer.is_closing():
                return False
            self.writer.write(frame)
            if timeout is None:
                await self.writer.drain()
            else:
                await asyncio.wait_for(self.writer.drain(), timeout)
            return True
        except (ConnectionError, OSError, RuntimeError, asyncio.TimeoutError):
            return False
        finally:
            self.send_lock.release()

    def enqueue_raw(self, frame: bytes) -> None:
        if self.closed or self.closing or self.slow:
            return
        self.queue.append(frame)
        self.wake.set()
        # Acks and the hello are not published messages, so they do not count
        # toward the slow-client thresholds; this looser bound only keeps an
        # ack flood from growing the queue without limit.
        if len(self.queue) > MAX_QUEUED_MESSAGES * 2:
            self.mark_slow()

    def enqueue_message(self, message: OutMessage) -> None:
        if self.closed or self.closing or self.slow:
            return
        self.queue.append(message)
        self.pending_msgs += 1
        self.pending_bytes += message.data_bytes
        self.wake.set()
        if (
            self.pending_msgs > MAX_QUEUED_MESSAGES
            or self.pending_bytes > MAX_QUEUED_DATA_BYTES
        ):
            self.mark_slow()

    def mark_slow(self) -> None:
        if self.slow or self.closed:
            return
        self.slow = True
        self.state.dropped += 1
        for name in tuple(self.subs):
            topic = self.state.topics.get(name)
            if topic is not None:
                topic.subs.discard(self)
        self.subs.clear()
        self.queue.clear()
        self.pending_msgs = 0
        self.pending_bytes = 0
        self.wake.set()
        self.close_task = asyncio.get_running_loop().create_task(
            self.slow_close()
        )

    async def slow_close(self) -> None:
        if self.closed or self.closing:
            return
        self.closing = True
        frame = encode_frame(0x8, close_payload(1013))
        try:
            await asyncio.wait_for(
                self.write_frame(frame, 0.5, allow_closing=True), 0.75
            )
        except Exception:
            pass
        await asyncio.sleep(0.05)
        self.abort()

    async def heartbeat_loop(self) -> None:
        try:
            while not self.closed:
                await asyncio.sleep(HEARTBEAT_TICK)
                if self.closed or self.closing:
                    return
                now = time.monotonic()
                if now - self.last_activity > IDLE_TIMEOUT:
                    await self.timeout_close()
                    return
                if now - self.last_ping >= PING_INTERVAL:
                    self.last_ping = now
                    frame = encode_frame(0x9, b"")
                    await self.write_frame(frame, 0.5)
        except asyncio.CancelledError:
            raise
        except Exception:
            pass

    async def timeout_close(self) -> None:
        if self.closed or self.closing:
            return
        self.closing = True
        frame = encode_frame(0x8, close_payload(1001))
        ok = False
        try:
            ok = await asyncio.wait_for(
                self.write_frame(frame, 0.5, allow_closing=True), 0.75
            )
        except Exception:
            ok = False
        if ok:
            self.shutdown_transport()
        else:
            self.abort()

    async def shutdown_close(self) -> None:
        if self.closed or self.closing:
            return
        self.closing = True
        frame = encode_frame(0x8, close_payload(1001))
        ok = False
        try:
            ok = await asyncio.wait_for(
                self.write_frame(frame, 0.5, allow_closing=True), 0.75
            )
        except Exception:
            ok = False
        if ok:
            self.shutdown_transport()
        else:
            self.abort()

    async def fail(self, code: int) -> None:
        if self.closing or self.closed:
            return
        self.closing = True
        frame = encode_frame(0x8, close_payload(code))
        try:
            await asyncio.wait_for(
                self.write_frame(frame, 0.5, allow_closing=True), 0.75
            )
        except Exception:
            pass
        # Give the close frame a moment to reach a peer that may still be
        # sending the rejected frame, then end the connection.
        await asyncio.sleep(0.05)
        self.shutdown_transport()

    def shutdown_transport(self) -> None:
        try:
            self.writer.close()
        except Exception:
            self.abort()

    def abort(self) -> None:
        self.closed = True
        self.wake.set()
        try:
            transport = self.writer.transport
            transport.abort()
        except Exception:
            try:
                self.writer.close()
            except Exception:
                pass

    def finalize(self) -> None:
        if self.finalized:
            return
        self.finalized = True
        self.closed = True
        self.wake.set()
        for name in tuple(self.subs):
            topic = self.state.topics.get(name)
            if topic is not None:
                topic.subs.discard(self)
        self.subs.clear()
        self.queue.clear()
        self.pending_msgs = 0
        self.pending_bytes = 0
        self.state.clients.discard(self)

    async def cancel_tasks(self) -> None:
        current = asyncio.current_task()
        tasks: list[asyncio.Task[None]] = []
        for task in (self.writer_task, self.heartbeat_task, self.close_task):
            if task is not None and task is not current:
                tasks.append(task)
        for task in tasks:
            task.cancel()
        for task in tasks:
            try:
                await task
            except asyncio.CancelledError:
                pass
            except Exception:
                pass


class HttpServer:
    __slots__ = ("state", "server", "conn_writers")

    def __init__(self, state: State) -> None:
        self.state: State = state
        self.server: asyncio.AbstractServer | None = None
        self.conn_writers: set[asyncio.StreamWriter] = set()

    async def handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        self.conn_writers.add(writer)
        try:
            await self.serve(reader, writer)
        except HttpError as exc:
            try:
                await send_response(
                    writer,
                    exc.status,
                    error_body(exc.message),
                    keep_alive=not exc.close,
                )
            except Exception:
                pass
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            pass
        finally:
            self.conn_writers.discard(writer)
            try:
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), 1.0)
            except Exception:
                try:
                    writer.transport.abort()
                except Exception:
                    pass

    async def serve(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        while True:
            try:
                req = await asyncio.wait_for(
                    read_request(reader, writer), REQUEST_TIMEOUT
                )
            except asyncio.TimeoutError:
                return
            if req is None:
                return

            try:
                path = urllib.parse.urlsplit(req.target).path
            except ValueError:
                await send_error(
                    writer, 400, "bad request target", keep_alive=False
                )
                return

            if path not in ("/publish", "/stats", "/ws"):
                await send_error(
                    writer, 404, "not found", keep_alive=req.keep_alive
                )
                if not req.keep_alive:
                    return
                continue

            if path == "/publish":
                if req.method != "POST":
                    await send_error(
                        writer,
                        405,
                        "method not allowed",
                        keep_alive=req.keep_alive,
                        extra={"Allow": "POST"},
                    )
                    if not req.keep_alive:
                        return
                    continue
                status, body = handle_publish(self.state, req.body)
                await send_response(
                    writer, status, body, keep_alive=req.keep_alive
                )
                if not req.keep_alive:
                    return
                continue

            if path == "/stats":
                if req.method != "GET":
                    await send_error(
                        writer,
                        405,
                        "method not allowed",
                        keep_alive=req.keep_alive,
                        extra={"Allow": "GET"},
                    )
                    if not req.keep_alive:
                        return
                    continue
                body = json.dumps(
                    {
                        "clients": len(self.state.clients),
                        "dropped": self.state.dropped,
                    },
                    separators=(",", ":"),
                ).encode("utf-8")
                await send_response(
                    writer, 200, body, keep_alive=req.keep_alive
                )
                if not req.keep_alive:
                    return
                continue

            if req.method != "GET":
                await send_error(
                    writer,
                    405,
                    "method not allowed",
                    keep_alive=req.keep_alive,
                    extra={"Allow": "GET"},
                )
                if not req.keep_alive:
                    return
                continue

            if not is_websocket_upgrade(req):
                await send_error(
                    writer,
                    400,
                    "not a websocket upgrade",
                    keep_alive=req.keep_alive,
                )
                if not req.keep_alive:
                    return
                continue

            key = req.headers["sec-websocket-key"].strip()
            accept = websocket_accept(key)
            writer.write(
                (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n"
                    "\r\n"
                ).encode("ascii")
            )
            try:
                await asyncio.wait_for(writer.drain(), REQUEST_TIMEOUT)
            except asyncio.TimeoutError:
                return
            client = ClientConnection(self.state, reader, writer)
            await client.run()
            return


async def main() -> None:
    state = State()
    http_server = HttpServer(state)

    loop = asyncio.get_running_loop()
    stop = asyncio.Event()

    def on_signal() -> None:
        stop.set()

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, on_signal)
        except (NotImplementedError, RuntimeError):
            pass

    server = await asyncio.start_server(
        http_server.handle,
        HOST,
        PORT,
        limit=READER_LIMIT,
        backlog=1024,
    )
    http_server.server = server

    await stop.wait()

    async def hard_exit() -> None:
        await asyncio.sleep(2.7)
        os._exit(0)

    hard_exit_task: asyncio.Task[None] = asyncio.create_task(hard_exit())
    _ = hard_exit_task
    server.close()

    clients = list(state.clients)
    if clients:
        try:
            await asyncio.wait_for(
                asyncio.gather(
                    *(client.shutdown_close() for client in clients),
                    return_exceptions=True,
                ),
                timeout=2.0,
            )
        except asyncio.TimeoutError:
            pass

    for writer in list(http_server.conn_writers):
        try:
            writer.close()
        except Exception:
            pass

    try:
        await asyncio.wait_for(server.wait_closed(), 0.5)
    except Exception:
        pass

    os._exit(0)


if __name__ == "__main__":
    asyncio.run(main())
