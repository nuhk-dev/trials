#!/usr/bin/env python3
"""Fan-out: publish messages over WebSocket to many subscribers.

Single port. HTTP JSON API (/publish, /stats) plus WebSocket endpoint
(/ws, RFC 6455). WebSocket framing is delegated to the sans-io
`websockets.server.ServerProtocol`; this module owns HTTP, the
per-client send queues, and all policy (slow-client shedding,
keepalive, shutdown).
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
import signal
import sys
import time
import traceback
import uuid
from collections import deque
from typing import Any

from websockets.datastructures import Headers
from websockets.exceptions import InvalidHandshake
from websockets.frames import Frame, Opcode
from websockets.http11 import Request, Response
from websockets.protocol import State
from websockets.server import ServerProtocol

# ------------------------------------------------------------------ constants

TOPIC_RE = re.compile(r"\A[a-z0-9.-]{1,60}\Z")
MAX_DATA_CHARS = 16384
MAX_MESSAGE_BYTES = 4096          # inbound WS message limit -> close 1009
MAX_TOPICS_PER_CLIENT = 200
SLOW_MAX_MSGS = 1000              # queue depth -> close 1013
SLOW_MAX_BYTES = 1 << 20          # 1 MiB of data bytes
PING_INTERVAL = 2.0               # server pings at least every 3 s
IDLE_TIMEOUT = 10.5               # nothing received (not even pong); the
                                  # check runs on the 2 s keeper tick, so an
                                  # idle client dies by ~12.5 s (< 10 + 3 s)
IDLE_GRACE = 2.0                  # close within 3 s of hitting 10 s
STALL_TIMEOUT = 10.0              # unfinished HTTP request / upgrade
SLOW_CLOSE_GRACE = 1.5            # close frame, then break by 1.5 s (< 2 s)
SHUTDOWN_GRACE = 1.2

# ------------------------------------------------------------------- globals

PROC_ID: str = uuid.uuid4().hex
TOPICS: dict[str, int] = {}
CLIENTS: set["Client"] = set()
DROPPED: int = 0
PUB_LOCK: asyncio.Lock = asyncio.Lock()


def _now() -> float:
    return time.monotonic()


# --------------------------------------------------------------------- HTTP


def _http_respond(
    writer: asyncio.StreamWriter,
    status: int,
    reason: str,
    obj: dict[str, Any] | None = None,
    extra: dict[str, str] | None = None,
) -> None:
    body: bytes = json.dumps(obj).encode("utf-8") if obj is not None else b"{}"
    lines = [
        f"HTTP/1.1 {status} {reason}",
        "Content-Type: application/json",
        f"Content-Length: {len(body)}",
        "Connection: close",
    ]
    if extra:
        lines += [f"{k}: {v}" for k, v in extra.items()]
    writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body)


async def _read_headers(reader: asyncio.StreamReader) -> bytes | None:
    """Read request head, or None on timeout / broken stream."""
    try:
        return await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), STALL_TIMEOUT)
    except (asyncio.TimeoutError, asyncio.IncompleteReadError, ValueError,
            ConnectionError, OSError):
        return None


def _parse_head(head: bytes) -> tuple[str, str, dict[str, str]] | None:
    """Return (method, path, headers) or None if malformed."""
    try:
        text = head.decode("latin-1")
    except UnicodeDecodeError:
        return None
    lines = text.split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) != 3:
        return None
    method, target, _version = parts
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if not line:
            continue
        k, sep, v = line.partition(":")
        if not sep:
            return None
        key = k.strip().lower()
        val = v.strip()
        if key in headers:  # keep-alive style duplicates (e.g. Connection)
            headers[key] = headers[key] + ", " + val
        else:
            headers[key] = val
    path = target.split("?", 1)[0]
    return method, path, headers


async def _handle_publish(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    headers: dict[str, str],
) -> None:
    raw_len = headers.get("content-length")
    if raw_len is None:
        _http_respond(writer, 400, "Bad Request", {"error": "missing body"})
        return
    try:
        length = int(raw_len)
    except ValueError:
        _http_respond(writer, 400, "Bad Request", {"error": "bad content-length"})
        return
    if length < 0:
        _http_respond(writer, 400, "Bad Request", {"error": "bad content-length"})
        return
    if length > 131072:
        _http_respond(writer, 413, "Content Too Large", {"error": "body too large"})
        return
    try:
        body = await asyncio.wait_for(reader.readexactly(length), STALL_TIMEOUT)
    except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError,
            OSError):
        _http_respond(writer, 400, "Bad Request", {"error": "incomplete body"})
        return
    try:
        obj = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        _http_respond(writer, 400, "Bad Request", {"error": "malformed JSON"})
        return
    if not isinstance(obj, dict) or set(obj.keys()) != {"topic", "data"}:
        _http_respond(writer, 400, "Bad Request", {"error": "need {topic, data}"})
        return
    topic = obj["topic"]
    data = obj["data"]
    if not isinstance(topic, str) or not TOPIC_RE.match(topic):
        _http_respond(writer, 400, "Bad Request", {"error": "bad topic"})
        return
    if not isinstance(data, str):
        _http_respond(writer, 400, "Bad Request", {"error": "data must be a string"})
        return
    if len(data) > MAX_DATA_CHARS:
        _http_respond(writer, 413, "Content Too Large", {"error": "data too long"})
        return
    n = await publish(topic, data)
    _http_respond(writer, 200, "OK", {"n": n})


async def handle_conn(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter
) -> None:
    """One accepted TCP connection: parse request head, route, close."""
    head = await _read_headers(reader)
    if head is None:
        writer.close()
        return
    parsed = _parse_head(head)
    if parsed is None:
        _http_respond(writer, 400, "Bad Request", {"error": "malformed request"})
        writer.close()
        return
    method, path, headers = parsed
    if path == "/publish":
        if method != "POST":
            _http_respond(writer, 405, "Method Not Allowed",
                          {"error": "POST required"}, {"Allow": "POST"})
        else:
            await _handle_publish(reader, writer, headers)
    elif path == "/stats":
        if method != "GET":
            _http_respond(writer, 405, "Method Not Allowed",
                          {"error": "GET required"}, {"Allow": "GET"})
        else:
            _http_respond(writer, 200, "OK",
                          {"clients": len(CLIENTS), "dropped": DROPPED})
    elif path == "/ws":
        if method != "GET":
            _http_respond(writer, 405, "Method Not Allowed",
                          {"error": "GET required"}, {"Allow": "GET"})
        elif _valid_upgrade(method, headers):
            await _run_ws(reader, writer, head)
        else:
            _http_respond(writer, 400, "Bad Request",
                          {"error": "not a WebSocket upgrade"})
    else:
        _http_respond(writer, 404, "Not Found", {"error": "unknown path"})
    with contextlib.suppress(Exception):
        await writer.drain()
    writer.close()


def _valid_upgrade(method: str, headers: dict[str, str]) -> bool:
    if method != "GET":
        return False
    if headers.get("upgrade", "").lower() != "websocket":
        return False
    if "upgrade" not in headers.get("connection", "").lower():
        return False
    if headers.get("sec-websocket-version") != "13":
        return False
    key = headers.get("sec-websocket-key")
    if not key:
        return False
    return True


# --------------------------------------------------------------- fan-out core


async def publish(topic: str, data: str) -> int:
    """Number the message and hand it to every current subscriber."""
    async with PUB_LOCK:
        n = TOPICS.get(topic, 0) + 1
        TOPICS[topic] = n
        msg = json.dumps(
            {"topic": topic, "n": n, "data": data}, separators=(",", ":")
        )
        for client in list(CLIENTS):
            if topic in client.subs:
                client.enqueue(msg, len(data))
        return n


# ------------------------------------------------------------- WS connections


class Client:
    """One WebSocket client: queues, subscriptions, per-client send task."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                 proto: ServerProtocol) -> None:
        self.reader = reader
        self.writer = writer
        self.proto = proto
        self.subs: set[str] = set()
        self.outbox: deque[tuple[str, int]] = deque()
        self.wake = asyncio.Event()
        self.pending_n = 0
        self.pending_b = 0
        self.last_inbound = _now()
        self.shedding = False
        self.we_closing = False
        self.stopping = False
        self.sender: asyncio.Task[None] | None = None
        self.keeper: asyncio.Task[None] | None = None
        self.hard: asyncio.TimerHandle | None = None

    # ---- bytes plumbing (all synchronous sections keep frame order) ----

    def _drain_proto(self) -> bytes:
        chunks = self.proto.data_to_send()
        return b"".join(c for c in chunks if c)

    def _write(self, data: bytes) -> None:
        if not data:
            return
        try:
            self.writer.write(data)
        except (ConnectionError, OSError, RuntimeError):
            pass

    def _hard_close(self) -> None:
        try:
            self.writer.transport.abort()
        except Exception:
            pass

    def send_close(self, code: int, reason: str, grace: float = SLOW_CLOSE_GRACE) -> None:
        """Tell the client it is being closed, or break the connection."""
        if self.proto.state is State.OPEN:
            self.we_closing = True
            self.proto.send_close(code, reason)
            self._write(self._drain_proto())
            self.wake.set()
            loop = asyncio.get_running_loop()
            if self.hard is None:
                self.hard = loop.call_later(grace, self._hard_close)
        else:
            self._hard_close()

    # ---- queueing ----

    def enqueue(self, msg_json: str, data_len: int) -> None:
        # Queue while OPEN, and also while CLOSING (e.g. an idle-keepalive
        # close is in flight): these messages are waiting for this client,
        # so they count toward the slow-client limits and must be counted
        # and shed, never silently discarded (rule 3).
        if self.proto.state is State.CLOSED:
            return
        self.outbox.append((msg_json, data_len))
        self.pending_n += 1
        self.pending_b += data_len
        self.wake.set()
        if self.pending_n > SLOW_MAX_MSGS or self.pending_b > SLOW_MAX_BYTES:
            self.shed_slow()

    def shed_slow(self) -> None:
        global DROPPED
        if self.shedding:
            return
        self.shedding = True
        DROPPED += 1
        self.send_close(1013, "slow consumer")

    def graceful_close(self, code: int, reason: str) -> None:
        self.send_close(code, reason, grace=SHUTDOWN_GRACE - 0.3)

    # ---- tasks ----

    async def sender_loop(self) -> None:
        while True:
            while self.outbox:
                if self.proto.state is not State.OPEN:
                    return  # close in flight: freeze the queue, keep its depth
                s, dlen = self.outbox.popleft()
                self.pending_n -= 1
                self.pending_b -= dlen
                self.proto.send_text(s.encode("utf-8"))
                self._write(self._drain_proto())
                try:
                    await self.writer.drain()
                except (ConnectionError, OSError, RuntimeError):
                    return
            if self.stopping:
                return
            self.wake.clear()
            if not self.outbox:
                await self.wake.wait()

    async def keeper_loop(self) -> None:
        """Ping at least every 3 s; close silent clients after 10 s idle."""
        while True:
            await asyncio.sleep(PING_INTERVAL)
            if self.proto.state is not State.OPEN:
                return
            self.proto.send_ping(b"")
            self._write(self._drain_proto())
            if _now() - self.last_inbound > IDLE_TIMEOUT:
                self.send_close(1011, "no response")
                return

    async def reader_loop(self) -> None:
        while True:
            try:
                data = await self.reader.read(65536)
            except (ConnectionError, OSError):
                break
            if not data:
                break
            self.last_inbound = _now()
            self.proto.receive_data(data)
            for ev in self.proto.events_received():
                await self._handle_event(ev)
            self._write(self._drain_proto())
            if self.proto.state is State.CLOSED:
                break
            if self.proto.state is State.CLOSING and not self.we_closing:
                break  # client-initiated close: echo sent, end
            # server-initiated close (idle/slow): keep reading so publishes
            # keep queueing (and can be shed as slow); a silent peer dies
            # via the hard-close timer below.
        try:
            self.proto.receive_eof()
        except Exception:
            pass
        self._write(self._drain_proto())

    async def _handle_event(self, ev: Any) -> None:
        if not isinstance(ev, Frame):
            return
        op = ev.opcode
        if op is Opcode.TEXT:
            if ev.fin:
                await self._on_text(ev.data)
            else:
                self._frag = [ev.data]
        elif op is Opcode.BINARY:
            self.send_close(1003, "binary messages not supported")
        elif op is Opcode.CONT:
            frag = getattr(self, "_frag", None)
            if frag is None:
                return  # protocol error already handled by websockets
            frag.append(ev.data)
            if ev.fin:
                self._frag = None
                await self._on_text(b"".join(frag))
        elif op in (Opcode.PING, Opcode.PONG, Opcode.CLOSE):
            pass  # keepalive / close handshake handled by the protocol layer

    _frag: list[bytes] | None = None

    async def _on_text(self, raw: bytes) -> None:
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            self.send_close(1007, "text frame is not valid UTF-8")
            return
        try:
            obj = json.loads(text)
        except json.JSONDecodeError:
            self.send_close(1008, "malformed message")
            return
        if not isinstance(obj, dict) or len(obj) != 1:
            self.send_close(1008, "malformed message")
            return
        key, val = next(iter(obj.items()))
        if not isinstance(val, str):
            self.send_close(1008, "malformed message")
            return
        if key == "sub":
            if not TOPIC_RE.match(val):
                self.send_close(1008, "bad topic")
                return
            async with PUB_LOCK:
                last = TOPICS.get(val, 0)
                if val not in self.subs:
                    if len(self.subs) >= MAX_TOPICS_PER_CLIENT:
                        self.send_close(1008, "too many subscriptions")
                        return
                    self.subs.add(val)
                self.enqueue(
                    json.dumps({"sub": val, "last": last}, separators=(",", ":")),
                    0,
                )
        elif key == "unsub":
            async with PUB_LOCK:
                self.subs.discard(val)
                self.enqueue(
                    json.dumps({"unsub": val}, separators=(",", ":")), 0
                )
        else:
            self.send_close(1008, "unknown key")

    # ---- cleanup ----

    def cleanup(self) -> None:
        CLIENTS.discard(self)
        self.stopping = True
        self.wake.set()
        if self.sender is not None and not self.sender.done():
            self.sender.cancel()
        if self.keeper is not None and not self.keeper.done():
            self.keeper.cancel()
        if self.hard is not None:
            self.hard.cancel()
        try:
            self.writer.close()
        except Exception:
            pass


async def _run_ws(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, head: bytes
) -> None:
    """Perform the WS handshake via websockets, then run the client."""
    proto = ServerProtocol(max_size=MAX_MESSAGE_BYTES)
    proto.receive_data(head)
    events = proto.events_received()
    request: Request | None = None
    for ev in events:
        if isinstance(ev, Request):
            request = ev
    if request is None:
        _http_respond(writer, 400, "Bad Request", {"error": "bad upgrade"})
        return
    try:
        response = proto.accept(request)
    except InvalidHandshake:
        _http_respond(writer, 400, "Bad Request", {"error": "bad upgrade"})
        return
    proto.send_response(response)
    out = b"".join(c for c in proto.data_to_send() if c)
    if response.status_code != 101:
        writer.write(out)
        return

    client = Client(reader, writer, proto)
    client._write(out)  # flush the 101 response immediately
    async with PUB_LOCK:
        CLIENTS.add(client)
        client.enqueue(
            json.dumps({"hello": PROC_ID}, separators=(",", ":")), 0
        )
    client.sender = asyncio.create_task(client.sender_loop())
    client.keeper = asyncio.create_task(client.keeper_loop())

    def _log_task(task: "asyncio.Task[None]") -> None:
        if task.cancelled():
            return
        exc = task.exception()
        if exc is not None:
            traceback.print_exception(type(exc), exc, exc.__traceback__,
                                      file=sys.stderr)
            sys.stderr.flush()

    client.sender.add_done_callback(_log_task)
    client.keeper.add_done_callback(_log_task)
    try:
        await client.reader_loop()
    finally:
        client.cleanup()


# ------------------------------------------------------------------ lifecycle


async def main() -> None:
    port = int(os.environ.get("PORT", "8000"))
    server = await asyncio.start_server(handle_conn, "127.0.0.1", port)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    print(f"fanout listening on 127.0.0.1:{port}", file=sys.stderr, flush=True)
    await stop.wait()
    for client in list(CLIENTS):
        client.graceful_close(1001, "server shutting down")
    server.close()
    await asyncio.sleep(SHUTDOWN_GRACE)
    os._exit(0)


if __name__ == "__main__":
    asyncio.run(main())
