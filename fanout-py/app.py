#!/usr/bin/env python3
"""Fan-out: a stdlib-only asyncio WebSocket pub/sub service.

Listens on 127.0.0.1:$PORT. HTTP: POST /publish, GET /stats. WS: GET /ws.
Nothing is stored on disk; per-client queues keep slow readers isolated.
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
import struct
import sys
import time
from collections import deque
from typing import Any

HOST = "127.0.0.1"
DEFAULT_PORT = 8080
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
TOPIC_RE = re.compile(r"[a-z0-9.-]{1,60}\Z")

MAX_DATA_CHARS = 16384
MAX_MESSAGE_BYTES = 4096
MAX_TOPICS = 200
SLOW_PENDING_MSGS = 1000
SLOW_PENDING_BYTES = 1 << 20
WRITE_HIGH_WATER = 64 << 10
WRITE_LOW_WATER = 32 << 10
REQUEST_TIMEOUT = 10.0
PING_INTERVAL = 2.5
IDLE_LIMIT = 10.0
DRAIN_TIMEOUT = 0.8
MAX_BODY = 1 << 20

OP_CONT = 0x0
OP_TEXT = 0x1
OP_BINARY = 0x2
OP_CLOSE = 0x8
OP_PING = 0x9
OP_PONG = 0xA
CONTROL_OPS = frozenset({OP_CLOSE, OP_PING, OP_PONG})

REASONS: dict[int, str] = {
    400: "Bad Request",
    404: "Not Found",
    405: "Method Not Allowed",
    413: "Payload Too Large",
}


class HttpError(Exception):
    """HTTP-level rejection carrying a status code."""

    def __init__(self, status: int) -> None:
        super().__init__(str(status))
        self.status = status


def ws_frame(opcode: int, payload: bytes = b"") -> bytes:
    """Build an unmasked server->client frame."""
    ln = len(payload)
    if ln < 126:
        head = bytes([0x80 | opcode, ln])
    elif ln < (1 << 16):
        head = bytes([0x80 | opcode, 126]) + ln.to_bytes(2, "big")
    else:
        head = bytes([0x80 | opcode, 127]) + ln.to_bytes(8, "big")
    return head + payload


def close_frame(code: int) -> bytes:
    return ws_frame(OP_CLOSE, struct.pack(">H", code))


def unmask(data: bytes, mask: bytes) -> bytes:
    n = len(data)
    if n == 0:
        return data
    pad = (-n) % 4
    if pad:
        data = data + bytes(pad)
    m = mask * (len(data) >> 2)
    x = int.from_bytes(data, "big") ^ int.from_bytes(m, "big")
    out = x.to_bytes(len(data), "big")
    return out[:n] if pad else out


class Hub:
    """Process-wide state: topic sequence numbers, live clients, counters."""

    def __init__(self) -> None:
        self.seq: dict[str, int] = {}
        self.clients: set[Client] = set()
        self.dropped: int = 0
        self.epoch: str = secrets.token_hex(16)


HUB = Hub()


class Client:
    __slots__ = (
        "reader", "writer", "out", "pending_msgs", "pending_bytes",
        "has_data", "subs", "last_in", "alive", "closing",
        "rtask", "wtask", "ptask",
    )

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.reader = reader
        self.writer = writer
        self.out: deque[tuple[bytes, int]] = deque()
        self.pending_msgs = 0
        self.pending_bytes = 0
        self.has_data = asyncio.Event()
        self.subs: set[str] = set()
        self.last_in = time.monotonic()
        self.alive = True
        self.closing = False
        self.rtask: asyncio.Task[None] | None = None
        self.wtask: asyncio.Task[None] | None = None
        self.ptask: asyncio.Task[None] | None = None


def enqueue(cl: Client, frame: bytes, data_chars: int = 0) -> None:
    """Append to a client's send queue and enforce the slow-client bound."""
    if not cl.alive or cl.closing:
        return
    cl.out.append((frame, data_chars))
    cl.pending_msgs += 1
    cl.pending_bytes += data_chars
    cl.has_data.set()
    tr = cl.writer.transport
    buffered = tr.get_write_buffer_size() if tr is not None else 0
    if cl.pending_msgs > SLOW_PENDING_MSGS or cl.pending_bytes + buffered > SLOW_PENDING_BYTES:
        asyncio.get_running_loop().create_task(close_client(cl, 1013, slow=True))


async def close_client(cl: Client, code: int, slow: bool = False, quiet: bool = False) -> None:
    """Externally-initiated close: tell the peer if we can, then tear down."""
    if cl.closing:
        return
    cl.closing = True
    cl.alive = False
    cl.has_data.set()
    HUB.clients.discard(cl)
    if slow:
        HUB.dropped += 1
    if not quiet:
        try:
            cl.writer.transport.write(close_frame(code))
            await asyncio.wait_for(cl.writer.drain(), DRAIN_TIMEOUT)
        except Exception:
            pass
    me = asyncio.current_task()
    for t in (cl.rtask, cl.wtask, cl.ptask):
        if t is not None and t is not me:
            t.cancel()
    try:
        cl.writer.close()
    except Exception:
        pass


async def send_close(cl: Client, code: int) -> None:
    """Best-effort close frame for protocol errors (reader-side path)."""
    try:
        cl.writer.transport.write(close_frame(code))
        await asyncio.wait_for(cl.writer.drain(), DRAIN_TIMEOUT)
    except Exception:
        pass


async def writer_loop(cl: Client) -> None:
    """Drain cl.out to the socket, applying backpressure via drain()."""
    try:
        while True:
            while cl.out:
                payload, dsize = cl.out.popleft()
                cl.pending_msgs -= 1
                cl.pending_bytes -= dsize
                cl.writer.transport.write(payload)
            if cl.writer.transport.get_write_buffer_size() > WRITE_HIGH_WATER:
                await cl.writer.drain()
            cl.has_data.clear()
            if not cl.out:
                if not cl.alive:
                    return
                await cl.has_data.wait()
    except asyncio.CancelledError:
        raise
    except Exception:
        if not cl.closing:
            asyncio.get_running_loop().create_task(close_client(cl, 1006, quiet=True))


async def pinger_loop(cl: Client) -> None:
    """Ping at least every 3 s; close after IDLE_LIMIT seconds of silence."""
    try:
        while cl.alive:
            await asyncio.sleep(PING_INTERVAL)
            if not cl.alive:
                return
            try:
                cl.writer.transport.write(ws_frame(OP_PING))
            except Exception:
                return
            if time.monotonic() - cl.last_in > IDLE_LIMIT:
                await close_client(cl, 1000)
                return
    except asyncio.CancelledError:
        raise
    except Exception:
        pass


async def read_frame_head(reader: asyncio.StreamReader) -> tuple[bool, int, int, int, bool, bytes]:
    b0b1 = await reader.readexactly(2)
    b0, b1 = b0b1[0], b0b1[1]
    fin = (b0 >> 7) == 1
    opcode = b0 & 0x0F
    rsv = (b0 >> 4) & 0x07
    masked = (b1 >> 7) == 1
    ln = b1 & 0x7F
    if ln == 126:
        ln = int.from_bytes(await reader.readexactly(2), "big")
    elif ln == 127:
        ln = int.from_bytes(await reader.readexactly(8), "big")
    key = await reader.readexactly(4) if masked else b"\x00\x00\x00\x00"
    return fin, opcode, rsv, ln, masked, key


async def read_payload(cl: Client, ln: int, key: bytes, masked: bool) -> bytes:
    data = await cl.reader.readexactly(ln) if ln else b""
    return unmask(data, key) if masked else data


async def handle_text(cl: Client, text: str) -> bool:
    """Process one client JSON message; False means the client was closed."""
    obj: Any
    try:
        obj = json.loads(text)
    except ValueError:
        await send_close(cl, 1008)
        return False
    if not isinstance(obj, dict) or len(obj) != 1:
        await send_close(cl, 1008)
        return False
    key, val = next(iter(obj.items()))
    if key not in ("sub", "unsub") or not isinstance(val, str) or not TOPIC_RE.match(val):
        await send_close(cl, 1008)
        return False
    if key == "sub":
        if val not in cl.subs:
            if len(cl.subs) >= MAX_TOPICS:
                await send_close(cl, 1008)
                return False
            cl.subs.add(val)
        last = HUB.seq.get(val, 0)
        enqueue(cl, ws_frame(OP_TEXT, json.dumps({"sub": val, "last": last}).encode("utf-8")))
    else:
        cl.subs.discard(val)
        enqueue(cl, ws_frame(OP_TEXT, json.dumps({"unsub": val}).encode("utf-8")))
    return True


async def reader_loop(cl: Client) -> None:
    """Parse RFC 6455 frames from the client until close/error/cancel."""
    reader = cl.reader
    frag_op = 0
    frag = bytearray()
    frag_total = 0
    try:
        while cl.alive:
            fin, opcode, rsv, ln, masked, mkey = await read_frame_head(reader)
            cl.last_in = time.monotonic()
            if rsv or not masked:
                await send_close(cl, 1002)
                return
            if opcode in CONTROL_OPS:
                if not fin or ln > 125:
                    await send_close(cl, 1002)
                    return
                body = await read_payload(cl, ln, mkey, masked)
                if opcode == OP_PING:
                    try:
                        cl.writer.transport.write(ws_frame(OP_PONG, body))
                    except Exception:
                        return
                    if cl.writer.transport.get_write_buffer_size() > 4 << 20:
                        await send_close(cl, 1013)
                        return
                    continue
                if opcode == OP_PONG:
                    continue
                if ln == 1:
                    await send_close(cl, 1002)
                    return
                code = 1000
                if ln >= 2:
                    c = struct.unpack(">H", body[:2])[0]
                    if 1000 <= c <= 4999 and c not in (1005, 1006, 1015):
                        code = c
                await send_close(cl, code)
                return
            if opcode in (OP_TEXT, OP_BINARY) and frag_op:
                await send_close(cl, 1002)  # broken fragmentation
                return
            if opcode == OP_BINARY:
                await send_close(cl, 1003)
                return
            if opcode == OP_TEXT:
                frag_op = OP_TEXT
                frag = bytearray()
                frag_total = 0
            elif opcode == OP_CONT:
                if not frag_op:
                    await send_close(cl, 1002)
                    return
            else:
                await send_close(cl, 1002)  # unknown opcode
                return
            if frag_total + ln > MAX_MESSAGE_BYTES:
                await send_close(cl, 1009)  # over the limit: do not read the rest
                return
            frag += await read_payload(cl, ln, mkey, masked)
            frag_total += ln
            if not fin:
                continue
            frag_op = 0
            frag_total = 0
            try:
                text = bytes(frag).decode("utf-8")
            except UnicodeDecodeError:
                await send_close(cl, 1007)
                return
            frag = bytearray()
            if not await handle_text(cl, text):
                return
    except (asyncio.IncompleteReadError, ConnectionError, TimeoutError):
        return
    except asyncio.CancelledError:
        raise


async def ws_session(cl: Client) -> None:
    """Run one WebSocket connection: reader + writer + pinger tasks."""
    cl.rtask = asyncio.current_task()
    enqueue(cl, ws_frame(OP_TEXT, json.dumps({"hello": HUB.epoch}).encode("utf-8")))
    cl.wtask = asyncio.create_task(writer_loop(cl))
    cl.ptask = asyncio.create_task(pinger_loop(cl))
    try:
        await reader_loop(cl)
    finally:
        cl.closing = True
        cl.alive = False
        cl.has_data.set()
        HUB.clients.discard(cl)
        cl.out.clear()
        cl.pending_msgs = 0
        cl.pending_bytes = 0
        for t in (cl.wtask, cl.ptask):
            if t is not None:
                t.cancel()
        try:
            cl.writer.close()
        except Exception:
            pass


async def respond(writer: asyncio.StreamWriter, status: int, obj: dict[str, Any] | None, close_after: bool) -> None:
    body = b"" if obj is None else json.dumps(obj).encode("utf-8")
    reason = REASONS.get(status, "OK")
    head = (
        f"HTTP/1.1 {status} {reason}\r\n"
        f"Content-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: {'close' if close_after else 'keep-alive'}\r\n\r\n"
    ).encode("latin-1")
    try:
        writer.write(head + body)
        await writer.drain()
    except Exception:
        pass


async def read_head(reader: asyncio.StreamReader) -> tuple[str, str, dict[str, str]] | None:
    """Read one HTTP request line + headers, 10 s per step. None = EOF."""
    try:
        line = await asyncio.wait_for(reader.readuntil(b"\r\n"), REQUEST_TIMEOUT)
    except (asyncio.IncompleteReadError, asyncio.TimeoutError):
        return None
    except asyncio.LimitOverrunError:
        raise HttpError(400)
    parts = line.decode("latin-1").rstrip("\r\n").split(" ")
    if len(parts) != 3 or not parts[0].isalpha() or not parts[1].startswith("/"):
        raise HttpError(400)
    headers: dict[str, str] = {}
    try:
        while True:
            h = await asyncio.wait_for(reader.readuntil(b"\r\n"), REQUEST_TIMEOUT)
            if h == b"\r\n":
                break
            k, sep, v = h.decode("latin-1").partition(":")
            if not sep:
                raise HttpError(400)
            headers[k.strip().lower()] = v.strip()
    except (asyncio.IncompleteReadError, asyncio.TimeoutError):
        return None
    except asyncio.LimitOverrunError:
        raise HttpError(400)
    return parts[0].upper(), parts[1], headers


async def read_body(reader: asyncio.StreamReader, headers: dict[str, str]) -> bytes:
    clh = headers.get("content-length")
    if clh is None:
        raise HttpError(400)
    try:
        n = int(clh)
    except ValueError:
        raise HttpError(400)
    if n < 0:
        raise HttpError(400)
    if n > MAX_BODY:
        raise HttpError(413)
    try:
        return await asyncio.wait_for(reader.readexactly(n), REQUEST_TIMEOUT)
    except asyncio.IncompleteReadError:
        raise HttpError(400)
    except asyncio.TimeoutError:
        raise HttpError(400)


def parse_publish(body: bytes) -> tuple[str, str]:
    try:
        obj: Any = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise HttpError(400)
    if not isinstance(obj, dict) or set(obj) != {"topic", "data"}:
        raise HttpError(400)
    topic, data = obj["topic"], obj["data"]
    if not isinstance(topic, str) or not isinstance(data, str):
        raise HttpError(400)
    if len(data) > MAX_DATA_CHARS:
        raise HttpError(413)
    if not TOPIC_RE.match(topic):
        raise HttpError(400)
    return topic, data


def publish(topic: str, data: str) -> int:
    """Number + fan out atomically (no await between), then return n."""
    n = HUB.seq.get(topic, 0) + 1
    HUB.seq[topic] = n
    frame = ws_frame(OP_TEXT, json.dumps({"topic": topic, "n": n, "data": data}, ensure_ascii=False).encode("utf-8"))
    dsize = len(data)
    for cl in HUB.clients:
        if topic in cl.subs:
            enqueue(cl, frame, dsize)
    return n


def check_upgrade(headers: dict[str, str]) -> str | None:
    """Return the WS key if a valid upgrade, else None."""
    upg = headers.get("upgrade", "")
    if not any(t.strip().lower() == "websocket" for t in upg.split(",")):
        return None
    conn = headers.get("connection", "")
    if not any(t.strip().lower() == "upgrade" for t in conn.split(",")):
        return None
    if headers.get("sec-websocket-version") != "13":
        return None
    key = headers.get("sec-websocket-key", "")
    if not key:
        return None
    return key


async def http_conn(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        try:
            writer.transport.set_write_buffer_limits(high=WRITE_HIGH_WATER, low=WRITE_LOW_WATER)
        except Exception:
            pass
        while True:
            try:
                head = await read_head(reader)
            except HttpError as e:
                await respond(writer, e.status, {"error": "bad request"}, True)
                return
            if head is None:
                return
            method, raw_path, headers = head
            path = raw_path.split("?", 1)[0]
            close_after = headers.get("connection", "").lower() == "close"
            try:
                if path == "/publish":
                    if method != "POST":
                        await respond(writer, 405, {"error": "method not allowed"}, close_after)
                        continue
                    topic, data = parse_publish(await read_body(reader, headers))
                    n = publish(topic, data)
                    await respond(writer, 200, {"n": n}, close_after)
                elif path == "/stats":
                    if method != "GET":
                        await respond(writer, 405, {"error": "method not allowed"}, close_after)
                        continue
                    await respond(writer, 200, {"clients": len(HUB.clients), "dropped": HUB.dropped}, close_after)
                elif path == "/ws":
                    if method != "GET":
                        await respond(writer, 405, {"error": "method not allowed"}, close_after)
                        continue
                    key = check_upgrade(headers)
                    if key is None:
                        await respond(writer, 400, {"error": "not a websocket upgrade"}, close_after)
                        continue
                    accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode("latin-1")).digest()).decode("ascii")
                    writer.write(
                        b"HTTP/1.1 101 Switching Protocols\r\n"
                        b"Upgrade: websocket\r\nConnection: Upgrade\r\n"
                        b"Sec-WebSocket-Accept: " + accept.encode("ascii") + b"\r\n\r\n"
                    )
                    await writer.drain()
                    cl = Client(reader, writer)
                    HUB.clients.add(cl)
                    await ws_session(cl)
                    return
                else:
                    await respond(writer, 404, {"error": "not found"}, close_after)
            except HttpError as e:
                await respond(writer, e.status, {"error": "bad request"}, True)
                return
    except (ConnectionError, asyncio.IncompleteReadError, asyncio.TimeoutError):
        pass
    except asyncio.CancelledError:
        raise
    finally:
        try:
            writer.close()
        except Exception:
            pass


def _hard_exit() -> None:
    os._exit(0)


async def main() -> None:
    port = int(os.environ.get("PORT", str(DEFAULT_PORT)))
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()

    def on_term() -> None:
        if not stop.is_set():
            loop.call_later(2.0, _hard_exit)
        stop.set()

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, on_term)
        except NotImplementedError:
            pass

    server = await asyncio.start_server(http_conn, HOST, port, limit=64 << 10)
    await stop.wait()
    server.close()
    clients = list(HUB.clients)
    HUB.clients.clear()
    for cl in clients:
        try:
            cl.writer.transport.write(close_frame(1001))
        except Exception:
            pass
        cl.alive = False
        cl.has_data.set()
        for t in (cl.rtask, cl.wtask, cl.ptask):
            if t is not None:
                t.cancel()
    await asyncio.sleep(0.15)
    for cl in clients:
        try:
            cl.writer.close()
        except Exception:
            pass


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
    sys.exit(0)
