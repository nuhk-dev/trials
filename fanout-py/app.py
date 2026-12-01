#!/usr/bin/env python3
"""A small in-memory WebSocket fan-out service."""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import json
import os
import re
import secrets
import signal
import urllib.parse
from collections import deque
from dataclasses import dataclass
from typing import Any, Final, NoReturn

HOST: Final[str] = "127.0.0.1"
DEFAULT_PORT: Final[int] = 8080

MAX_HEADER_BYTES: Final[int] = 65536
MAX_HTTP_BODY: Final[int] = 1_048_576
MAX_DATA_CHARS: Final[int] = 16384
MAX_WS_MESSAGE: Final[int] = 4096
MAX_TOPICS_PER_CLIENT: Final[int] = 200
MAX_PENDING_MESSAGES: Final[int] = 1000
MAX_PENDING_BYTES: Final[int] = 1_048_576

HTTP_TIMEOUT: Final[float] = 10.0
HEARTBEAT_INTERVAL: Final[float] = 1.0
PING_INTERVAL: Final[float] = 2.0
IDLE_TIMEOUT: Final[float] = 10.0

WS_GUID: Final[str] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
TOPIC_PATTERN: Final[re.Pattern[str]] = re.compile(r"[a-z0-9.-]{1,60}")
TOKEN_PATTERN: Final[re.Pattern[str]] = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")

PING_FRAME: Final[bytes] = b"\x89\x00"

STATUS_REASONS: Final[dict[int, str]] = {
    200: "OK",
    400: "Bad Request",
    404: "Not Found",
    405: "Method Not Allowed",
    413: "Payload Too Large",
}


class JSONError(ValueError):
    """Raised when a JSON document is not strictly valid."""


class HttpError(Exception):
    """An HTTP request that should produce a status code and close."""

    def __init__(self, status: int) -> None:
        super().__init__(status)
        self.status = status


class ConnectionClosed(Exception):
    """The peer closed the TCP stream while an HTTP request was incomplete."""


@dataclass(slots=True)
class HttpRequest:
    method: str
    target: str
    version: str
    headers: dict[str, str]
    body: bytes
    keep_alive: bool

    @property
    def path(self) -> str:
        try:
            return urllib.parse.urlsplit(self.target).path
        except ValueError:
            return ""


def _reject_constant(value: str) -> NoReturn:
    raise JSONError(f"invalid JSON constant: {value}")


def _object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise JSONError("duplicate object key")
        result[key] = value
    return result


def parse_json_text(text: str) -> Any:
    try:
        return json.loads(
            text,
            object_pairs_hook=_object_pairs,
            parse_constant=_reject_constant,
        )
    except (json.JSONDecodeError, JSONError, RecursionError, ValueError) as exc:
        raise JSONError("malformed JSON") from exc


def parse_json_bytes(data: bytes) -> Any:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise JSONError("JSON is not UTF-8") from exc
    return parse_json_text(text)


def json_bytes(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=True, separators=(",", ":")).encode("utf-8")


def make_frame(opcode: int, payload: bytes) -> bytes:
    header = bytearray()
    header.append(0x80 | opcode)
    length = len(payload)
    if length < 126:
        header.append(length)
    elif length <= 0xFFFF:
        header.append(126)
        header.extend(length.to_bytes(2, "big"))
    else:
        header.append(127)
        header.extend(length.to_bytes(8, "big"))
    return bytes(header) + payload


def text_frame(value: Any) -> bytes:
    return make_frame(0x1, json_bytes(value))


def is_topic(value: object) -> bool:
    return isinstance(value, str) and TOPIC_PATTERN.fullmatch(value) is not None


def valid_close_code(code: int) -> bool:
    if 1000 <= code <= 1015:
        return code not in (1004, 1005, 1006, 1015)
    return 3000 <= code <= 4999


def websocket_accept(key: str) -> str:
    digest = hashlib.sha1((key + WS_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def error_text(status: int) -> str:
    return {
        400: "bad request",
        404: "not found",
        405: "method not allowed",
        413: "payload too large",
    }.get(status, "error")


def http_response(
    status: int,
    payload: Any,
    keep_alive: bool,
    extra_headers: dict[str, str] | None = None,
) -> bytes:
    body = json_bytes(payload)
    lines = [
        f"HTTP/1.1 {status} {STATUS_REASONS.get(status, 'Error')}",
        "Content-Type: application/json",
        f"Content-Length: {len(body)}",
        f"Connection: {'keep-alive' if keep_alive else 'close'}",
    ]
    if extra_headers is not None:
        for name, value in extra_headers.items():
            lines.append(f"{name}: {value}")
    head = "\r\n".join(lines) + "\r\n\r\n"
    return head.encode("iso-8859-1") + body


async def read_request(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
) -> HttpRequest:
    try:
        raw = await reader.readuntil(b"\r\n\r\n")
    except asyncio.LimitOverrunError as exc:
        raise HttpError(400) from exc
    except asyncio.IncompleteReadError as exc:
        raise ConnectionClosed() from exc
    except ValueError as exc:
        raise HttpError(400) from exc

    if len(raw) > MAX_HEADER_BYTES:
        raise HttpError(400)

    try:
        head = raw[:-4].decode("iso-8859-1")
    except UnicodeDecodeError as exc:
        raise HttpError(400) from exc

    lines = head.split("\r\n")
    if not lines or not lines[0]:
        raise HttpError(400)

    parts = lines[0].split(" ")
    if len(parts) != 3:
        raise HttpError(400)
    method, target, version = parts
    if not method or TOKEN_PATTERN.fullmatch(method) is None:
        raise HttpError(400)
    if version not in ("HTTP/1.1", "HTTP/1.0"):
        raise HttpError(400)
    if not target:
        raise HttpError(400)

    headers: dict[str, str] = {}
    for line in lines[1:]:
        if not line:
            raise HttpError(400)
        if line[0] in " \t":
            raise HttpError(400)
        if ":" not in line:
            raise HttpError(400)
        name, value = line.split(":", 1)
        name = name.strip().lower()
        value = value.strip()
        if not name or TOKEN_PATTERN.fullmatch(name) is None:
            raise HttpError(400)
        if name in headers:
            headers[name] = headers[name] + "," + value
        else:
            headers[name] = value

    content_length: int = 0
    content_length_values = headers.get("content-length")
    if content_length_values is not None:
        lengths: list[int] = []
        for item in content_length_values.split(","):
            item = item.strip()
            if not item or not item.isascii() or not item.isdigit():
                raise HttpError(400)
            if len(item) > 18:
                raise HttpError(413)
            lengths.append(int(item))
        if not lengths or len(set(lengths)) != 1:
            raise HttpError(400)
        content_length = lengths[0]

    transfer_encoding = headers.get("transfer-encoding")
    if transfer_encoding is not None:
        tokens = [token.strip().lower() for token in transfer_encoding.split(",")]
        if tokens != ["identity"]:
            raise HttpError(400)

    if content_length > MAX_HTTP_BODY:
        raise HttpError(413)

    body = b""
    if content_length:
        expect_tokens = {
            token.strip().lower()
            for token in headers.get("expect", "").split(",")
            if token.strip()
        }
        if "100-continue" in expect_tokens:
            try:
                writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
                await asyncio.wait_for(writer.drain(), timeout=2.0)
            except (ConnectionError, OSError, asyncio.TimeoutError) as exc:
                raise ConnectionClosed() from exc
        try:
            body = await reader.readexactly(content_length)
        except asyncio.IncompleteReadError as exc:
            raise ConnectionClosed() from exc

    connection_tokens = {
        token.strip().lower()
        for token in headers.get("connection", "").split(",")
        if token.strip()
    }
    if version == "HTTP/1.0":
        keep_alive = "keep-alive" in connection_tokens
    else:
        keep_alive = "close" not in connection_tokens

    return HttpRequest(
        method=method,
        target=target,
        version=version,
        headers=headers,
        body=body,
        keep_alive=keep_alive,
    )


async def close_writer(writer: asyncio.StreamWriter) -> None:
    try:
        writer.close()
    except Exception:
        pass
    try:
        await asyncio.wait_for(writer.wait_closed(), timeout=0.5)
    except asyncio.TimeoutError:
        try:
            writer.transport.abort()
        except Exception:
            pass
    except Exception:
        pass


class Client:
    def __init__(
        self,
        server: App,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        self.server: App = server
        self.reader: asyncio.StreamReader = reader
        self.writer: asyncio.StreamWriter = writer
        self.loop: asyncio.AbstractEventLoop = asyncio.get_running_loop()
        self.topics: set[str] = set()
        self.out_q: deque[tuple[bytes, int]] = deque()
        self.control_q: deque[tuple[bytes, bool]] = deque()
        self.event: asyncio.Event = asyncio.Event()
        self.pending_count: int = 0
        self.pending_bytes: int = 0
        self.last_recv: float = self.loop.time()
        self.last_ping: float = self.last_recv
        self.closing: bool = False
        self.close_started: bool = False
        self.close_sent: asyncio.Event = asyncio.Event()
        self.finished: bool = False
        self.drop_counted: bool = False
        self.writer_task: asyncio.Task[None] | None = None
        self.close_task: asyncio.Task[None] | None = None
        self.frag_opcode: int | None = None
        self.frag_buf: bytearray = bytearray()

    def start_writer(self) -> None:
        self.writer_task = asyncio.create_task(self._writer_loop())

    def request_close(self, code: int | bytes, wait_timeout: float = 1.0) -> asyncio.Task[None]:
        if self.close_task is not None and not self.close_task.done():
            return self.close_task
        task = asyncio.create_task(self._begin_close(code, wait_timeout))
        self.close_task = task
        self.server.track_task(task)
        return task

    def _unsubscribe_locked(self) -> None:
        for topic in self.topics:
            subscribers = self.server.subs.get(topic)
            if subscribers is not None:
                subscribers.discard(self)
                if not subscribers:
                    del self.server.subs[topic]
        self.topics.clear()

    def enqueue_data_locked(self, frame: bytes, data_size: int) -> None:
        if self.closing or self.finished:
            return
        if (
            self.pending_count + 1 > MAX_PENDING_MESSAGES
            or self.pending_bytes + data_size > MAX_PENDING_BYTES
        ):
            self._mark_slow_locked()
            return
        self.out_q.append((frame, data_size))
        self.pending_count += 1
        self.pending_bytes += data_size
        self.event.set()

    def enqueue_control_locked(self, frame: bytes, is_close: bool = False) -> None:
        if self.finished:
            return
        if self.close_started and not is_close:
            return
        self.control_q.append((frame, is_close))
        self.event.set()

    def _mark_slow_locked(self) -> None:
        if self.closing:
            return
        self.closing = True
        self._unsubscribe_locked()
        self.out_q.clear()
        self.pending_count = 0
        self.pending_bytes = 0
        if not self.drop_counted:
            self.drop_counted = True
            self.server.dropped += 1
        self.request_close(1013)

    async def _writer_loop(self) -> None:
        try:
            while True:
                control: tuple[bytes, bool] | None = None
                item: tuple[bytes, int] | None = None
                async with self.server.lock:
                    if self.control_q:
                        control = self.control_q.popleft()
                    elif self.out_q:
                        item = self.out_q.popleft()
                    else:
                        self.event.clear()

                if control is None and item is None:
                    await self.event.wait()
                    continue

                if control is not None:
                    frame, is_close = control
                    try:
                        self.writer.write(frame)
                        await self.writer.drain()
                    except (ConnectionError, OSError):
                        self.abort()
                        return
                    if is_close:
                        self.close_sent.set()
                        return
                    continue

                assert item is not None
                frame, size = item
                try:
                    self.writer.write(frame)
                    await self.writer.drain()
                except (ConnectionError, OSError):
                    self.abort()
                    return
                async with self.server.lock:
                    self.pending_count = max(0, self.pending_count - 1)
                    self.pending_bytes = max(0, self.pending_bytes - size)
        except asyncio.CancelledError:
            raise
        except Exception:
            self.abort()

    async def _begin_close(self, code: int | bytes, wait_timeout: float = 1.0) -> None:
        payload = code if isinstance(code, bytes) else code.to_bytes(2, "big")
        close_frame = make_frame(0x8, payload)

        async with self.server.lock:
            if self.close_started or self.finished:
                return
            self.close_started = True
            self.closing = True
            self._unsubscribe_locked()
            self.out_q.clear()
            self.pending_count = 0
            self.pending_bytes = 0
            self.control_q.clear()
            self.control_q.append((close_frame, True))
            self.event.set()

        sent = False
        try:
            await asyncio.wait_for(self.close_sent.wait(), timeout=wait_timeout)
            sent = True
        except asyncio.TimeoutError:
            pass
        except asyncio.CancelledError:
            self.abort()
            raise

        if sent:
            try:
                self.writer.close()
                await asyncio.wait_for(self.writer.wait_closed(), timeout=0.3)
            except asyncio.CancelledError:
                self.abort()
                raise
            except Exception:
                self.abort()
        else:
            self.abort()

        await self.finish()

    def abort(self) -> None:
        try:
            self.writer.transport.abort()
        except Exception:
            try:
                self.writer.close()
            except Exception:
                pass

    async def finish(self) -> None:
        if self.finished:
            return

        close_task = self.close_task
        if (
            close_task is not None
            and close_task is not asyncio.current_task()
            and not close_task.done()
        ):
            try:
                await close_task
            except asyncio.CancelledError:
                pass
            except Exception:
                pass
        if self.finished:
            return

        self.finished = True
        self.closing = True
        async with self.server.lock:
            self.server.clients.discard(self)
            self._unsubscribe_locked()
            self.out_q.clear()
            self.pending_count = 0
            self.pending_bytes = 0
            self.control_q.clear()
            self.frag_buf.clear()
            self.frag_opcode = None

        writer_task = self.writer_task
        if writer_task is not None and writer_task is not asyncio.current_task():
            writer_task.cancel()
            try:
                await writer_task
            except asyncio.CancelledError:
                pass
            except Exception:
                pass

        self.abort()

    async def read_loop(self) -> None:
        try:
            while not self.closing and not self.finished:
                keep_going = await self._read_frame()
                if not keep_going:
                    break
        except asyncio.IncompleteReadError:
            pass
        except (ConnectionError, OSError):
            pass
        except asyncio.CancelledError:
            raise
        except Exception:
            pass
        finally:
            await self.finish()

    async def _read_frame(self) -> bool:
        header = await self.reader.readexactly(2)
        first = header[0]
        second = header[1]

        fin = (first & 0x80) != 0
        rsv = first & 0x70
        opcode = first & 0x0F
        masked = (second & 0x80) != 0
        length = second & 0x7F

        if rsv != 0 or not masked or opcode not in (0x0, 0x1, 0x2, 0x8, 0x9, 0xA):
            return await self._fail(1002)

        if opcode >= 0x8:
            if not fin or length > 125:
                return await self._fail(1002)
        else:
            if length == 126:
                raw_length = await self.reader.readexactly(2)
                length = int.from_bytes(raw_length, "big")
                if length < 126:
                    return await self._fail(1002)
            elif length == 127:
                raw_length = await self.reader.readexactly(8)
                if raw_length[0] & 0x80:
                    return await self._fail(1002)
                length = int.from_bytes(raw_length, "big")
                if length <= 0xFFFF:
                    return await self._fail(1002)

        if opcode == 0x0:
            if self.frag_opcode is None:
                return await self._fail(1002)
            if len(self.frag_buf) + length > MAX_WS_MESSAGE:
                return await self._fail(1009)
        elif opcode == 0x1:
            if self.frag_opcode is not None:
                return await self._fail(1002)
            if length > MAX_WS_MESSAGE:
                return await self._fail(1009)
        elif opcode == 0x2:
            if self.frag_opcode is not None:
                return await self._fail(1002)
            return await self._fail(1003)

        mask = await self.reader.readexactly(4)
        payload = await self.reader.readexactly(length)
        self.last_recv = self.loop.time()

        if length:
            payload = bytes(
                byte ^ mask[index & 3] for index, byte in enumerate(payload)
            )

        if opcode == 0x8:
            return await self._handle_close(payload)
        if opcode == 0x9:
            await self._enqueue_control(make_frame(0xA, payload))
            return True
        if opcode == 0xA:
            return True
        if opcode == 0x0:
            self.frag_buf.extend(payload)
            if not fin:
                return True
            message = bytes(self.frag_buf)
            self.frag_buf.clear()
            self.frag_opcode = None
            return await self._handle_text(message)
        if not fin:
            self.frag_opcode = 0x1
            self.frag_buf = bytearray(payload)
            return True
        return await self._handle_text(payload)

    async def _enqueue_control(self, frame: bytes) -> None:
        async with self.server.lock:
            self.enqueue_control_locked(frame, False)

    async def _fail(self, code: int) -> bool:
        await self._begin_close(code)
        return False

    async def _handle_close(self, payload: bytes) -> bool:
        if len(payload) == 0:
            await self._begin_close(b"")
            return False
        if len(payload) == 1:
            return await self._fail(1002)
        code = int.from_bytes(payload[:2], "big")
        if not valid_close_code(code):
            return await self._fail(1002)
        try:
            payload[2:].decode("utf-8")
        except UnicodeDecodeError:
            return await self._fail(1007)
        await self._begin_close(payload)
        return False

    async def _handle_text(self, payload: bytes) -> bool:
        try:
            text = payload.decode("utf-8")
        except UnicodeDecodeError:
            return await self._fail(1007)
        try:
            message = parse_json_text(text)
        except JSONError:
            return await self._fail(1008)
        return await self._handle_message(message)

    async def _handle_message(self, message: Any) -> bool:
        if not isinstance(message, dict) or len(message) != 1:
            return await self._fail(1008)
        if "sub" in message:
            topic = message["sub"]
            if not is_topic(topic):
                return await self._fail(1008)
            return await self._subscribe(topic)
        if "unsub" in message:
            topic = message["unsub"]
            if not is_topic(topic):
                return await self._fail(1008)
            return await self._unsubscribe(topic)
        return await self._fail(1008)

    async def _subscribe(self, topic: str) -> bool:
        close_needed = False
        async with self.server.lock:
            if self.closing or self.finished:
                return False
            if topic not in self.topics:
                if len(self.topics) >= MAX_TOPICS_PER_CLIENT:
                    close_needed = True
                else:
                    self.topics.add(topic)
                    self.server.subs.setdefault(topic, set()).add(self)
            if not close_needed:
                last = self.server.topics.get(topic, 0)
                self.enqueue_data_locked(
                    text_frame({"sub": topic, "last": last}),
                    0,
                )
                return True
        await self._fail(1008)
        return False

    async def _unsubscribe(self, topic: str) -> bool:
        async with self.server.lock:
            if self.closing or self.finished:
                return False
            if topic in self.topics:
                self.topics.discard(topic)
                subscribers = self.server.subs.get(topic)
                if subscribers is not None:
                    subscribers.discard(self)
                    if not subscribers:
                        del self.server.subs[topic]
            self.enqueue_data_locked(text_frame({"unsub": topic}), 0)
            return True


class App:
    def __init__(self) -> None:
        self.lock: asyncio.Lock = asyncio.Lock()
        self.clients: set[Client] = set()
        self.topics: dict[str, int] = {}
        self.subs: dict[str, set[Client]] = {}
        self.dropped: int = 0
        self.hello: str = secrets.token_hex(16)
        self.stopping: bool = False
        self.tcp_server: asyncio.Server | None = None
        self.heartbeat_task: asyncio.Task[None] | None = None
        self.conn_tasks: set[asyncio.Task[None]] = set()
        self.bg_tasks: set[asyncio.Task[None]] = set()

    async def start(self, port: int) -> None:
        self.tcp_server = await asyncio.start_server(
            self._accept,
            HOST,
            port,
            limit=MAX_HEADER_BYTES,
            backlog=512,
        )
        self.heartbeat_task = asyncio.create_task(self._heartbeat_loop())

    def _accept(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if self.stopping:
            try:
                writer.close()
            except Exception:
                pass
            return
        task = asyncio.create_task(self._handle_connection(reader, writer))
        self.conn_tasks.add(task)
        task.add_done_callback(self._conn_done)

    def _conn_done(self, task: asyncio.Task[None]) -> None:
        self.conn_tasks.discard(task)
        if task.cancelled():
            return
        try:
            task.exception()
        except Exception:
            pass

    def track_task(self, task: asyncio.Task[None]) -> None:
        self.bg_tasks.add(task)
        task.add_done_callback(self._bg_done)

    def _bg_done(self, task: asyncio.Task[None]) -> None:
        self.bg_tasks.discard(task)
        if task.cancelled():
            return
        try:
            task.exception()
        except Exception:
            pass

    async def _handle_connection(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            while True:
                try:
                    request = await asyncio.wait_for(
                        read_request(reader, writer),
                        timeout=HTTP_TIMEOUT,
                    )
                except asyncio.TimeoutError:
                    break
                except ConnectionClosed:
                    break
                except HttpError as exc:
                    await self._send_http(
                        writer,
                        exc.status,
                        {"error": error_text(exc.status)},
                        False,
                    )
                    break

                path = request.path
                if path == "/ws":
                    if request.method != "GET":
                        await self._send_http(
                            writer,
                            405,
                            {"error": "method not allowed"},
                            False,
                            {"Allow": "GET"},
                        )
                        break
                    if not self._valid_upgrade(request):
                        await self._send_http(
                            writer,
                            400,
                            {"error": "bad request"},
                            False,
                        )
                        break
                    await self._serve_websocket(request, reader, writer)
                    return

                status: int
                payload: Any
                extra: dict[str, str] | None = None

                if path == "/publish":
                    if request.method != "POST":
                        status = 405
                        payload = {"error": "method not allowed"}
                        extra = {"Allow": "POST"}
                    else:
                        status, payload = await self._publish_request(request)
                elif path == "/stats":
                    if request.method != "GET":
                        status = 405
                        payload = {"error": "method not allowed"}
                        extra = {"Allow": "GET"}
                    else:
                        status, payload = await self._stats()
                else:
                    status = 404
                    payload = {"error": "not found"}

                keep_alive = request.keep_alive and status == 200
                sent = await self._send_http(
                    writer,
                    status,
                    payload,
                    keep_alive,
                    extra,
                )
                if not sent or not keep_alive:
                    break
        except asyncio.CancelledError:
            raise
        except (ConnectionError, OSError):
            pass
        except Exception:
            pass
        finally:
            await close_writer(writer)

    async def _send_http(
        self,
        writer: asyncio.StreamWriter,
        status: int,
        payload: Any,
        keep_alive: bool,
        extra_headers: dict[str, str] | None = None,
    ) -> bool:
        data = http_response(status, payload, keep_alive, extra_headers)
        try:
            writer.write(data)
            await asyncio.wait_for(writer.drain(), timeout=2.0)
            return True
        except (ConnectionError, OSError, asyncio.TimeoutError):
            return False

    async def _publish_request(self, request: HttpRequest) -> tuple[int, Any]:
        try:
            value = parse_json_bytes(request.body)
        except JSONError:
            return 400, {"error": "bad request"}

        if not isinstance(value, dict) or set(value.keys()) != {"topic", "data"}:
            return 400, {"error": "bad request"}

        topic = value["topic"]
        data = value["data"]
        if not is_topic(topic) or not isinstance(data, str):
            return 400, {"error": "bad request"}
        if len(data) > MAX_DATA_CHARS:
            return 413, {"error": "payload too large"}

        number = await self.publish(topic, data)
        return 200, {"n": number}

    async def publish(self, topic: str, data: str) -> int:
        data_size = len(data.encode("utf-8", "surrogatepass"))
        async with self.lock:
            number = self.topics.get(topic, 0) + 1
            self.topics[topic] = number
            frame = text_frame({"topic": topic, "n": number, "data": data})
            subscribers = self.subs.get(topic)
            if subscribers:
                for client in tuple(subscribers):
                    client.enqueue_data_locked(frame, data_size)
        return number

    async def _stats(self) -> tuple[int, Any]:
        async with self.lock:
            return 200, {"clients": len(self.clients), "dropped": self.dropped}

    def _valid_upgrade(self, request: HttpRequest) -> bool:
        if request.version != "HTTP/1.1":
            return False
        if request.body:
            return False

        upgrade_tokens = {
            token.strip().lower()
            for token in request.headers.get("upgrade", "").split(",")
            if token.strip()
        }
        if "websocket" not in upgrade_tokens:
            return False

        connection_tokens = {
            token.strip().lower()
            for token in request.headers.get("connection", "").split(",")
            if token.strip()
        }
        if "upgrade" not in connection_tokens:
            return False

        key = request.headers.get("sec-websocket-key")
        if key is None:
            return False
        try:
            decoded = base64.b64decode(key, validate=True)
        except (ValueError, binascii.Error):
            return False
        if len(decoded) != 16:
            return False

        if request.headers.get("sec-websocket-version") != "13":
            return False
        return True

    async def _serve_websocket(
        self,
        request: HttpRequest,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        key = request.headers["sec-websocket-key"]
        response = (
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {websocket_accept(key)}\r\n"
            "\r\n"
        ).encode("ascii")

        hello_frame = text_frame({"hello": self.hello})
        try:
            writer.write(response)
            writer.write(hello_frame)
            await asyncio.wait_for(writer.drain(), timeout=2.0)
        except (ConnectionError, OSError, asyncio.TimeoutError):
            await close_writer(writer)
            return

        client = Client(self, reader, writer)
        async with self.lock:
            stopping = self.stopping
            if not stopping:
                self.clients.add(client)

        if stopping:
            try:
                writer.write(make_frame(0x8, (1001).to_bytes(2, "big")))
                await asyncio.wait_for(writer.drain(), timeout=0.3)
            except (ConnectionError, OSError, asyncio.TimeoutError):
                pass
            await close_writer(writer)
            return

        try:
            client.start_writer()
        except Exception:
            await client.finish()
            return
        await client.read_loop()

    async def _heartbeat_loop(self) -> None:
        while not self.stopping:
            try:
                await asyncio.sleep(HEARTBEAT_INTERVAL)
                now = asyncio.get_running_loop().time()
                timed_out: list[Client] = []
                async with self.lock:
                    for client in tuple(self.clients):
                        if client.closing or client.finished:
                            continue
                        if now - client.last_recv > IDLE_TIMEOUT:
                            timed_out.append(client)
                        elif now - client.last_ping >= PING_INTERVAL:
                            client.enqueue_control_locked(PING_FRAME, False)
                            client.last_ping = now
                for client in timed_out:
                    client.request_close(1001)
            except asyncio.CancelledError:
                raise
            except Exception:
                continue

    async def shutdown(self) -> None:
        self.stopping = True

        if self.tcp_server is not None:
            self.tcp_server.close()
            try:
                await asyncio.wait_for(self.tcp_server.wait_closed(), timeout=0.2)
            except Exception:
                pass

        if self.heartbeat_task is not None:
            self.heartbeat_task.cancel()
            try:
                await self.heartbeat_task
            except asyncio.CancelledError:
                pass
            except Exception:
                pass

        async with self.lock:
            clients = list(self.clients)

        close_tasks = [
            client.request_close(1001, wait_timeout=0.5) for client in clients
        ]
        if close_tasks:
            try:
                await asyncio.wait_for(
                    asyncio.gather(*close_tasks, return_exceptions=True),
                    timeout=1.2,
                )
            except asyncio.TimeoutError:
                for task in close_tasks:
                    task.cancel()
                await asyncio.gather(*close_tasks, return_exceptions=True)

        async with self.lock:
            remaining = list(self.clients)
        for client in remaining:
            client.abort()
        if remaining:
            try:
                await asyncio.wait_for(
                    asyncio.gather(
                        *(client.finish() for client in remaining),
                        return_exceptions=True,
                    ),
                    timeout=0.4,
                )
            except asyncio.TimeoutError:
                pass

        for task in list(self.conn_tasks):
            task.cancel()
        if self.conn_tasks:
            try:
                await asyncio.wait_for(
                    asyncio.gather(*list(self.conn_tasks), return_exceptions=True),
                    timeout=0.4,
                )
            except asyncio.TimeoutError:
                pass

        for task in list(self.bg_tasks):
            task.cancel()
        if self.bg_tasks:
            try:
                await asyncio.wait_for(
                    asyncio.gather(*list(self.bg_tasks), return_exceptions=True),
                    timeout=0.2,
                )
            except asyncio.TimeoutError:
                pass


async def async_main() -> None:
    loop = asyncio.get_running_loop()
    stop = asyncio.Event()

    def request_stop() -> None:
        stop.set()

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, request_stop)
        except (NotImplementedError, RuntimeError):
            try:
                signal.signal(sig, lambda *_: loop.call_soon_threadsafe(request_stop))
            except (ValueError, OSError):
                pass

    port_text = os.environ.get("PORT", str(DEFAULT_PORT))
    try:
        port = int(port_text)
    except ValueError:
        port = DEFAULT_PORT

    app = App()
    await app.start(port)
    try:
        await stop.wait()
    finally:
        await app.shutdown()


def main() -> None:
    try:
        asyncio.run(async_main())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
