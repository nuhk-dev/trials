"""Fan-out: a small WebSocket pub/sub service.

Python 3.13, standard library only.  Nothing is written to disk.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import re
import secrets
import signal
import socket
import struct
import time
from collections import deque
from typing import Any, Final

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

WS_GUID: Final[str] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
TOPIC_RE: Final[re.Pattern[str]] = re.compile(r"[a-z0-9.-]{1,60}")
MAX_DATA_CHARS: Final[int] = 16384
MAX_TOPICS_PER_CLIENT: Final[int] = 200
MAX_WS_MESSAGE: Final[int] = 4096

# Slow-client limits.  A little headroom is kept below the exact wording so
# that a client which is keeping up is never caught by accounting noise.
MAX_PENDING_BYTES: Final[int] = 1024 * 1024
MAX_PENDING_MESSAGES: Final[int] = 1000

PING_INTERVAL: Final[float] = 1.0       # must be <= 3 s
PING_EVERY_MESSAGES: Final[int] = 100   # extra ping so readers keep credit
IDLE_TIMEOUT: Final[float] = 10.0       # close after this much silence
IDLE_CHECK: Final[float] = 0.5          # how often the timeout is checked
HTTP_TIMEOUT: Final[float] = 10.0
MAX_HTTP_BODY: Final[int] = 1024 * 1024

CLOSE_NORMAL: Final[int] = 1000
CLOSE_GOING_AWAY: Final[int] = 1001
CLOSE_PROTOCOL: Final[int] = 1002
CLOSE_UNSUPPORTED: Final[int] = 1003
CLOSE_INVALID_DATA: Final[int] = 1007
CLOSE_POLICY: Final[int] = 1008
CLOSE_TOO_BIG: Final[int] = 1009
CLOSE_TRY_AGAIN: Final[int] = 1013

_VALID_CLOSE_CODES: Final[frozenset[int]] = frozenset(
    {1000, 1001, 1002, 1003, 1007, 1008, 1009, 1010, 1011, 1012, 1013, 1014}
)


# ---------------------------------------------------------------------------
# WebSocket framing helpers
# ---------------------------------------------------------------------------


def ws_frame(opcode: int, payload: bytes) -> bytes:
    """Build an unmasked (server) WebSocket frame."""
    length = len(payload)
    if length < 126:
        header = bytes((0x80 | opcode, length))
    elif length < 65536:
        header = bytes((0x80 | opcode, 126)) + struct.pack(">H", length)
    else:
        header = bytes((0x80 | opcode, 127)) + struct.pack(">Q", length)
    return header + payload


def ws_json_frame(obj: Any) -> bytes:
    return ws_frame(0x1, json_bytes(obj))


def ws_close_frame(code: int) -> bytes:
    return ws_frame(0x8, struct.pack(">H", code))


def ws_pong_frame(payload: bytes) -> bytes:
    return ws_frame(0xA, payload)


def ws_ping_frame(payload: bytes) -> bytes:
    return ws_frame(0x9, payload)


def unmask(data: bytes, mask: bytes) -> bytes:
    return bytes(b ^ mask[i & 3] for i, b in enumerate(data))


def json_bytes(obj: Any) -> bytes:
    # ensure_ascii keeps the result valid UTF-8 even for odd JSON input.
    return json.dumps(obj, ensure_ascii=True, separators=(",", ":")).encode("ascii")


def _strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """object_pairs_hook that rejects duplicate keys as malformed."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def parse_json(data: bytes | str) -> Any:
    return json.loads(data, object_pairs_hook=_strict_object)


def valid_close_code(code: int) -> bool:
    return code in _VALID_CLOSE_CODES or 3000 <= code <= 4999


class WSClose(Exception):
    """Raised inside the frame reader to request a close with a code."""

    def __init__(self, code: int) -> None:
        super().__init__(code)
        self.code: int = code


# ---------------------------------------------------------------------------
# Hub / topics
# ---------------------------------------------------------------------------


class Topic:
    __slots__ = ("last", "subs")

    def __init__(self) -> None:
        self.last: int = 0
        self.subs: set[Client] = set()


class Hub:
    """Process-wide state.

    Every mutation is synchronous (no ``await`` inside), so on a single event
    loop the publish / subscribe / unsubscribe critical sections are atomic
    with respect to each other.
    """

    __slots__ = ("topics", "clients", "dropped", "hello")

    def __init__(self) -> None:
        self.topics: dict[str, Topic] = {}
        self.clients: set[Client] = set()
        self.dropped: int = 0
        self.hello: str = secrets.token_hex(16)

    def register(self, client: Client) -> None:
        self.clients.add(client)

    def unregister(self, client: Client) -> None:
        if client in self.clients:
            self.clients.discard(client)
        for name in client.subs:
            topic = self.topics.get(name)
            if topic is not None:
                topic.subs.discard(client)
        client.subs.clear()

    def publish(self, topic_name: str, data: str) -> int:
        """Number and fan out one message.  Returns its number."""
        topic = self.topics.get(topic_name)
        if topic is None:
            topic = Topic()
            self.topics[topic_name] = topic
        topic.last += 1
        number = topic.last
        payload = json_bytes({"topic": topic_name, "n": number, "data": data})
        frame = ws_frame(0x1, payload)
        # A snapshot: enqueue_message never awaits, so the set cannot change
        # underneath us.  Slow clients are removed asynchronously later.
        for client in list(topic.subs):
            client.enqueue_message(frame)
        return number


# ---------------------------------------------------------------------------
# Outbound queue
# ---------------------------------------------------------------------------


class OutQueue:
    """A tiny deque-backed queue with an event, to avoid asyncio.Queue cost."""

    __slots__ = ("_items", "_event")

    def __init__(self) -> None:
        self._items: deque[tuple[bytes, bool]] = deque()
        self._event: asyncio.Event = asyncio.Event()

    def put(self, item: tuple[bytes, bool]) -> None:
        self._items.append(item)
        self._event.set()

    async def get(self) -> tuple[bytes, bool]:
        while not self._items:
            self._event.clear()
            await self._event.wait()
        return self._items.popleft()

    def clear(self) -> None:
        self._items.clear()


# ---------------------------------------------------------------------------
# WebSocket client
# ---------------------------------------------------------------------------


class Client:
    """One upgraded WebSocket connection."""

    __slots__ = (
        "hub",
        "reader",
        "writer",
        "out",
        "subs",
        "pending_bytes",
        "pending_messages",
        "pending_items",
        "data_seq",
        "ping_seq",
        "ping_id",
        "last_ping_seq",
        "last_recv",
        "last_ping",
        "closed",
        "slow",
        "writer_task",
        "ping_task",
        "_close_started",
        "_finalized",
        "_close_done",
    )

    def __init__(
        self, hub: Hub, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        self.hub: Hub = hub
        self.reader: asyncio.StreamReader = reader
        self.writer: asyncio.StreamWriter = writer
        self.out: OutQueue = OutQueue()
        self.subs: set[str] = set()
        self.pending_bytes: int = 0
        self.pending_messages: int = 0
        # Data messages enqueued but not yet proven read by the peer, in
        # order.  A message is credited only by a pong, never by drain():
        # handing bytes to the kernel says nothing about the client reading.
        self.pending_items: deque[int] = deque()
        self.data_seq: int = 0
        # (ping id, data_seq at the moment the ping was enqueued).
        self.ping_seq: deque[tuple[int, int]] = deque()
        self.ping_id: int = 0
        self.last_ping_seq: int = 0
        self.last_recv: float = time.monotonic()
        self.last_ping: float = 0.0
        self.closed: bool = False
        self.slow: bool = False
        self.writer_task: asyncio.Task[None] | None = None
        self.ping_task: asyncio.Task[None] | None = None
        self._close_started: bool = False
        self._finalized: bool = False
        self._close_done: asyncio.Future[None] = (
            asyncio.get_running_loop().create_future()
        )

    # -- enqueue / slow detection -------------------------------------------

    def enqueue_message(self, frame: bytes) -> None:
        if self.closed:
            return
        self.data_seq += 1
        self.pending_bytes += len(frame)
        self.pending_messages += 1
        self.pending_items.append(self.data_seq)
        self.out.put((frame, True))
        self._maybe_ping()
        self._check_slow()

    def enqueue_control(self, frame: bytes) -> None:
        if self.closed:
            return
        self.pending_bytes += len(frame)
        self.out.put((frame, False))
        if self.pending_bytes > MAX_PENDING_BYTES:
            self.mark_slow()

    def _check_slow(self) -> None:
        if (
            self.pending_bytes > MAX_PENDING_BYTES
            or self.pending_messages > MAX_PENDING_MESSAGES
        ):
            self.mark_slow()

    def _credit(self, seq: int) -> None:
        """The peer has read everything up to data message ``seq``."""
        items = self.pending_items
        while items and items[0] <= seq:
            items.popleft()
            if self.pending_messages > 0:
                self.pending_messages -= 1

    def _send_ping(self) -> None:
        if self.closed:
            return
        pid = self.ping_id
        self.ping_id += 1
        self.last_ping_seq = self.data_seq
        self.ping_seq.append((pid, self.data_seq))
        while len(self.ping_seq) > 64:
            self.ping_seq.popleft()
        self.enqueue_control(ws_ping_frame(struct.pack(">Q", pid)))

    def _maybe_ping(self) -> None:
        if self.data_seq - self.last_ping_seq >= PING_EVERY_MESSAGES:
            self._send_ping()

    def _on_pong(self, payload: bytes) -> None:
        if not self.ping_seq:
            return
        if len(payload) == 8:
            pid = struct.unpack(">Q", payload)[0]
            for index, (known, _) in enumerate(self.ping_seq):
                if known == pid:
                    seq = self.ping_seq[index][1]
                    for _ in range(index + 1):
                        self.ping_seq.popleft()
                    self._credit(seq)
                    return
        # A pong whose payload we cannot match still answers the oldest
        # ping we have not yet accounted for.
        seq = self.ping_seq.popleft()[1]
        self._credit(seq)

    def mark_slow(self) -> None:
        """Count a slow close and arrange it.  Never blocks the caller."""
        if self.slow:
            return
        self.slow = True
        self.hub.dropped += 1
        asyncio.create_task(self._send_close_and_finalize(CLOSE_TRY_AGAIN))

    # -- writer / ping ------------------------------------------------------

    async def _writer_loop(self) -> None:
        try:
            while True:
                frame, _is_message = await self.out.get()
                self.writer.write(frame)
                await self.writer.drain()
                # Only bytes are retired here; the message count is retired
                # by a pong, because drain() only proves the kernel took it.
                self.pending_bytes -= len(frame)
        except asyncio.CancelledError:
            return
        except (ConnectionError, OSError, RuntimeError):
            pass
        except BaseException:  # pragma: no cover - defensive
            pass
        # The writer dying means messages can no longer be delivered, so the
        # connection must not stay open.
        if not self.closed:
            asyncio.create_task(self._send_close_and_finalize(None))

    async def _ping_loop(self) -> None:
        try:
            while not self.closed:
                await asyncio.sleep(IDLE_CHECK)
                if self.closed:
                    return
                now = time.monotonic()
                if now - self.last_recv >= IDLE_TIMEOUT:
                    await self._send_close_and_finalize(CLOSE_GOING_AWAY)
                    return
                if now - self.last_ping >= PING_INTERVAL:
                    self.last_ping = now
                    self._send_ping()
        except asyncio.CancelledError:
            return
        except Exception:  # pragma: no cover - defensive
            if not self.closed:
                asyncio.create_task(self._send_close_and_finalize(None))

    # -- close / cleanup ----------------------------------------------------

    async def close(self, code: int | None) -> None:
        await self._send_close_and_finalize(code)

    async def _send_close_and_finalize(self, code: int | None) -> None:
        if self._close_started:
            try:
                await self._close_done
            except Exception:  # pragma: no cover - defensive
                pass
            return
        self._close_started = True
        self.closed = True
        self.hub.unregister(self)
        if code is not None:
            try:
                self.writer.write(ws_close_frame(code))
            except (ConnectionError, OSError, RuntimeError):
                pass
        await self._finalize()

    async def _finalize(self) -> None:
        if self._finalized:
            return
        self._finalized = True
        self.closed = True
        self.out.clear()
        current = asyncio.current_task()
        for task in (self.writer_task, self.ping_task):
            if task is not None and task is not current:
                task.cancel()
        try:
            self.writer.close()
        except (ConnectionError, OSError, RuntimeError):
            pass
        try:
            await asyncio.wait_for(self.writer.wait_closed(), 0.5)
        except Exception:
            transport = getattr(self.writer, "transport", None)
            if transport is not None:
                try:
                    transport.abort()
                except Exception:
                    pass
        if not self._close_done.done():
            self._close_done.set_result(None)

    # -- inbound ------------------------------------------------------------

    async def run(self) -> None:
        if self.closed:
            await self._send_close_and_finalize(None)
            return
        self.writer_task = asyncio.create_task(self._writer_loop())
        self.ping_task = asyncio.create_task(self._ping_loop())
        try:
            await self._read_loop()
        except WSClose as exc:
            await self._send_close_and_finalize(exc.code)
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            await self._send_close_and_finalize(None)
        except asyncio.CancelledError:
            await self._send_close_and_finalize(None)
        finally:
            await self._send_close_and_finalize(None)

    async def _read_loop(self) -> None:
        fragment: list[bytes] = []
        fragment_len = 0
        fragment_active = False

        while not self.closed:
            b1, b2 = await self.reader.readexactly(2)
            fin = (b1 & 0x80) != 0
            if b1 & 0x70:  # RSV1..RSV3 must be zero
                raise WSClose(CLOSE_PROTOCOL)
            opcode = b1 & 0x0F
            if (b2 & 0x80) == 0:  # client frames must be masked
                raise WSClose(CLOSE_PROTOCOL)
            length = b2 & 0x7F

            if opcode >= 0x8:
                # Control frame.
                if opcode not in (0x8, 0x9, 0xA):
                    raise WSClose(CLOSE_PROTOCOL)
                if not fin or length > 125:
                    raise WSClose(CLOSE_PROTOCOL)
            else:
                if opcode not in (0x0, 0x1, 0x2):
                    raise WSClose(CLOSE_PROTOCOL)

            if length == 126:
                length = struct.unpack(">H", await self.reader.readexactly(2))[0]
            elif length == 127:
                length = struct.unpack(">Q", await self.reader.readexactly(8))[0]

            # Enforce limits before consuming the payload, so an oversized
            # message is rejected without waiting for the rest of it.
            if opcode == 0x0:  # continuation
                if not fragment_active:
                    raise WSClose(CLOSE_PROTOCOL)
                if fragment_len + length > MAX_WS_MESSAGE:
                    raise WSClose(CLOSE_TOO_BIG)
            elif opcode == 0x1:  # text
                if fragment_active:
                    raise WSClose(CLOSE_PROTOCOL)
                if length > MAX_WS_MESSAGE:
                    raise WSClose(CLOSE_TOO_BIG)
            elif opcode == 0x2:  # binary
                if fragment_active:
                    raise WSClose(CLOSE_PROTOCOL)
                raise WSClose(CLOSE_UNSUPPORTED)

            mask = await self.reader.readexactly(4)
            payload = unmask(await self.reader.readexactly(length), mask)
            if self.closed:
                return
            self.last_recv = time.monotonic()

            if opcode == 0x8:  # close
                code = self._close_code_from_payload(payload)
                await self._send_close_and_finalize(code)
                return
            if opcode == 0x9:  # ping
                self.enqueue_control(ws_pong_frame(payload))
                continue
            if opcode == 0xA:  # pong
                self._on_pong(payload)
                continue

            if opcode == 0x1:
                if fin:
                    self._handle_text(self._decode_text(payload))
                else:
                    fragment_active = True
                    fragment = [payload]
                    fragment_len = length
            else:  # 0x0 continuation
                fragment.append(payload)
                fragment_len += length
                if fin:
                    data = b"".join(fragment)
                    fragment = []
                    fragment_len = 0
                    fragment_active = False
                    self._handle_text(self._decode_text(data))

    @staticmethod
    def _decode_text(payload: bytes) -> str:
        try:
            return payload.decode("utf-8")
        except UnicodeDecodeError:
            raise WSClose(CLOSE_INVALID_DATA) from None

    @staticmethod
    def _close_code_from_payload(payload: bytes) -> int:
        if len(payload) == 1:
            raise WSClose(CLOSE_PROTOCOL)
        if len(payload) < 2:
            return CLOSE_NORMAL
        code = struct.unpack(">H", payload[:2])[0]
        if not valid_close_code(code):
            raise WSClose(CLOSE_PROTOCOL)
        try:
            payload[2:].decode("utf-8")
        except UnicodeDecodeError:
            raise WSClose(CLOSE_INVALID_DATA) from None
        return code

    def _handle_text(self, text: str) -> None:
        if self.closed:
            return
        try:
            message = parse_json(text)
        except Exception:
            raise WSClose(CLOSE_POLICY) from None
        if not isinstance(message, dict) or len(message) != 1:
            raise WSClose(CLOSE_POLICY)
        key, value = next(iter(message.items()))
        if key not in ("sub", "unsub") or not isinstance(value, str):
            raise WSClose(CLOSE_POLICY)
        if TOPIC_RE.fullmatch(value) is None:
            raise WSClose(CLOSE_POLICY)

        if key == "sub":
            self._subscribe(value)
        else:
            self._unsubscribe(value)

    def _subscribe(self, topic_name: str) -> None:
        if self.closed:
            return
        topic = self.hub.topics.get(topic_name)
        if topic_name not in self.subs:
            if len(self.subs) >= MAX_TOPICS_PER_CLIENT:
                raise WSClose(CLOSE_POLICY)
            if topic is None:
                topic = Topic()
                self.hub.topics[topic_name] = topic
            self.subs.add(topic_name)
            topic.subs.add(self)
        last = topic.last if topic is not None else 0
        # The ack goes through the same queue as data messages, and this
        # method never awaits, so it is ordered exactly at L.
        self.enqueue_control(ws_json_frame({"sub": topic_name, "last": last}))

    def _unsubscribe(self, topic_name: str) -> None:
        if self.closed:
            return
        if topic_name in self.subs:
            self.subs.discard(topic_name)
            topic = self.hub.topics.get(topic_name)
            if topic is not None:
                topic.subs.discard(self)
        self.enqueue_control(ws_json_frame({"unsub": topic_name}))


# ---------------------------------------------------------------------------
# HTTP handling
# ---------------------------------------------------------------------------


class Request:
    __slots__ = ("method", "path", "version", "headers", "body")

    def __init__(
        self,
        method: str,
        path: str,
        version: str,
        headers: dict[str, str],
        body: bytes,
    ) -> None:
        self.method: str = method
        self.path: str = path
        self.version: str = version
        self.headers: dict[str, str] = headers
        self.body: bytes = body


def parse_head(head: bytes) -> Request | None:
    """Parse the request line and headers.  Returns None if malformed."""
    try:
        text = head[:-4].decode("latin-1")
    except UnicodeDecodeError:  # pragma: no cover - latin-1 never fails
        return None
    lines = text.split("\r\n")
    if not lines:
        return None
    parts = lines[0].split(" ")
    if len(parts) != 3:
        return None
    method, target, version = parts
    if not method or not target or not version.startswith("HTTP/1."):
        return None
    if not target.startswith("/"):
        return None
    path = target.split("?", 1)[0]

    headers: dict[str, str] = {}
    for line in lines[1:]:
        if not line:
            continue
        name, sep, value = line.partition(":")
        if not sep:
            return None
        key = name.strip().lower()
        if not key:
            return None
        val = value.strip()
        if key in headers:
            headers[key] = headers[key] + ", " + val
        else:
            headers[key] = val
    return Request(method, path, version, headers, b"")


def http_response(status: int, body: bytes, extra: tuple[tuple[str, str], ...] = ()) -> bytes:
    reasons = {
        200: "OK",
        400: "Bad Request",
        404: "Not Found",
        405: "Method Not Allowed",
        413: "Payload Too Large",
    }
    reason = reasons.get(status, "Error")
    head = (
        f"HTTP/1.1 {status} {reason}\r\n"
        f"Content-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n"
    )
    for name, value in extra:
        head += f"{name}: {value}\r\n"
    head += "\r\n"
    return head.encode("latin-1") + body


async def write_and_close(writer: asyncio.StreamWriter, data: bytes) -> None:
    try:
        writer.write(data)
        await asyncio.wait_for(writer.drain(), 5.0)
    except (asyncio.TimeoutError, ConnectionError, OSError, RuntimeError):
        pass
    try:
        writer.close()
    except (ConnectionError, OSError, RuntimeError):
        pass


def is_ws_upgrade(req: Request) -> bool:
    if req.version != "HTTP/1.1":
        return False
    upgrade = [t.strip().lower() for t in req.headers.get("upgrade", "").split(",")]
    if "websocket" not in upgrade:
        return False
    connection = [t.strip().lower() for t in req.headers.get("connection", "").split(",")]
    if "upgrade" not in connection:
        return False
    if req.headers.get("sec-websocket-version", "").strip() != "13":
        return False
    key = req.headers.get("sec-websocket-key", "").strip()
    if not key:
        return False
    try:
        if len(base64.b64decode(key, validate=True)) != 16:
            return False
    except (ValueError, TypeError):
        return False
    return True


def ws_accept(key: str) -> str:
    digest = hashlib.sha1((key + WS_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


async def handle_connection(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, hub: Hub
) -> None:
    sock = writer.get_extra_info("socket")
    if sock is not None:
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except Exception:  # pragma: no cover - platform dependent
            pass

    req: Request | None = None
    too_large = False
    try:
        async with asyncio.timeout(HTTP_TIMEOUT):
            head = await reader.readuntil(b"\r\n\r\n")
            req = parse_head(head)
            if req is not None and req.method == "POST" and req.path == "/publish":
                raw_len = req.headers.get("content-length", "0").strip()
                try:
                    content_length = int(raw_len)
                except ValueError:
                    content_length = -1
                if content_length < 0:
                    req = None
                elif content_length > MAX_HTTP_BODY:
                    # Answered as 413 below; no need to drain the body.
                    too_large = True
                else:
                    req.body = await reader.readexactly(content_length)
    except (asyncio.TimeoutError, asyncio.IncompleteReadError):
        try:
            writer.close()
        except (ConnectionError, OSError, RuntimeError):
            pass
        return
    except asyncio.LimitOverrunError:
        await write_and_close(
            writer, http_response(400, json_bytes({"error": "bad request"}))
        )
        return
    except (ConnectionError, OSError):
        try:
            writer.close()
        except (ConnectionError, OSError, RuntimeError):
            pass
        return

    if req is None:
        await write_and_close(
            writer, http_response(400, json_bytes({"error": "bad request"}))
        )
        return

    if req.path == "/publish":
        if req.method != "POST":
            await write_and_close(
                writer,
                http_response(
                    405,
                    json_bytes({"error": "method not allowed"}),
                    (("Allow", "POST"),),
                ),
            )
            return
        if too_large:
            await write_and_close(
                writer, http_response(413, json_bytes({"error": "too large"}))
            )
            return
        await _handle_publish(writer, hub, req)
        return

    if req.path == "/stats":
        if req.method != "GET":
            await write_and_close(
                writer,
                http_response(
                    405,
                    json_bytes({"error": "method not allowed"}),
                    (("Allow", "GET"),),
                ),
            )
            return
        body = json_bytes({"clients": len(hub.clients), "dropped": hub.dropped})
        await write_and_close(writer, http_response(200, body))
        return

    if req.path == "/ws":
        if req.method != "GET":
            await write_and_close(
                writer,
                http_response(
                    405,
                    json_bytes({"error": "method not allowed"}),
                    (("Allow", "GET"),),
                ),
            )
            return
        if not is_ws_upgrade(req):
            await write_and_close(
                writer,
                http_response(400, json_bytes({"error": "bad websocket upgrade"})),
            )
            return
        key = req.headers["sec-websocket-key"].strip()
        response = (
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {ws_accept(key)}\r\n"
            "\r\n"
        ).encode("latin-1")
        try:
            writer.write(response)
            await writer.drain()
        except (ConnectionError, OSError, RuntimeError):
            try:
                writer.close()
            except (ConnectionError, OSError, RuntimeError):
                pass
            return
        client = Client(hub, reader, writer)
        hub.register(client)
        client.enqueue_control(ws_json_frame({"hello": hub.hello}))
        try:
            await client.run()
        except Exception:  # pragma: no cover - defensive
            pass
        return

    await write_and_close(writer, http_response(404, json_bytes({"error": "not found"})))


async def _handle_publish(
    writer: asyncio.StreamWriter, hub: Hub, req: Request
) -> None:
    try:
        payload = parse_json(req.body)
    except Exception:
        await write_and_close(
            writer, http_response(400, json_bytes({"error": "bad request"}))
        )
        return
    if not isinstance(payload, dict) or set(payload.keys()) != {"topic", "data"}:
        await write_and_close(
            writer, http_response(400, json_bytes({"error": "bad request"}))
        )
        return
    topic = payload["topic"]
    data = payload["data"]
    if not isinstance(topic, str) or not isinstance(data, str):
        await write_and_close(
            writer, http_response(400, json_bytes({"error": "bad request"}))
        )
        return
    if TOPIC_RE.fullmatch(topic) is None:
        await write_and_close(
            writer, http_response(400, json_bytes({"error": "bad request"}))
        )
        return
    if len(data) > MAX_DATA_CHARS:
        await write_and_close(
            writer, http_response(413, json_bytes({"error": "too large"}))
        )
        return
    number = hub.publish(topic, data)
    await write_and_close(writer, http_response(200, json_bytes({"n": number})))


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def raise_fd_limit() -> None:
    """Best effort: make room for the 300-client workload."""
    try:
        import resource

        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if soft != resource.RLIM_INFINITY and soft < 4096:
            target = 4096 if hard == resource.RLIM_INFINITY else min(4096, hard)
            if target > soft:
                resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
    except Exception:  # pragma: no cover - platform dependent
        pass


async def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    raise_fd_limit()
    hub = Hub()

    server = await asyncio.start_server(
        lambda reader, writer: handle_connection(reader, writer, hub),
        host="127.0.0.1",
        port=port,
        backlog=1024,
    )

    loop = asyncio.get_running_loop()
    stop = asyncio.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, stop.set)
        except (NotImplementedError, RuntimeError):  # pragma: no cover
            pass

    await stop.wait()

    # SIGTERM: stop accepting, tell every open WebSocket 1001, then exit 0.
    # ``Server.wait_closed()`` is deliberately avoided: it waits for live
    # connections, which would prevent us from closing them.  A hard
    # backstop makes the three-second budget unconditional.
    server.close()
    loop.call_later(2.5, os._exit, 0)
    tasks = [
        asyncio.create_task(client.close(CLOSE_GOING_AWAY))
        for client in list(hub.clients)
    ]
    if tasks:
        await asyncio.wait(tasks, timeout=2.0)
    os._exit(0)


if __name__ == "__main__":
    asyncio.run(main())
