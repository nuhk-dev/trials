#!/usr/bin/env python3
"""Fan-out: a real-time publish/subscribe service over WebSocket.

Every message is passed to every subscriber, exactly once, in order. A single
slow listener can never delay a publisher or another client, because outgoing
frames are buffered per client and drained in an isolated task. Nothing is kept
on disk; all state lives in memory and is freed when a client disconnects.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import signal
import sys
import uuid
from collections import deque
from typing import Deque, Dict, Optional, Set

HOST: str = "127.0.0.1"
PORT: int = int(os.environ.get("PORT", "8080"))

# A topic is 1..60 chars from [a-z0-9.-]; the \Z anchors the end so the whole
# string must match.
_TOPIC_RE = __import__("re").compile(r"[a-z0-9.-]{1,60}\Z")

_WS_GUID: str = "258EAFA5-E914-47DA-9569-C4146AC00000"

# Process-unique "hello" token, created once at import: identical for the whole
# life of the process and different after every start.
HELLO_TOKEN: str = "fanout-" + __import__("uuid").uuid4().hex

MAX_DATA: int = 16384          # max string length of a published "data"
MAX_WS_TEXT: int = 4096        # max decoded text message size in bytes
MAX_TOPICS: int = 200          # max distinct topics per client
PING_INTERVAL: float = 2.5     # server pings at least this often
IDLE_TIMEOUT: float = 10.0     # close a client silent this long
READ_TICK: float = 0.4         # frame-read timeout: also wakes us to flush output
SLOW_MSGS: int = 1000          # messages buffered -> slow
SLOW_BYTES: int = 1024 * 1024  # bytes buffered -> slow


class Client:
    """One connection and everything the server keeps about it."""

    __slots__ = (
        "reader", "writer", "out", "buf_msgs", "buf_bytes",
        "dropped", "close_code", "last_recv", "last_ping", "close_sent",
        "shutting_down", "ws_task",
    )

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.reader = reader
        self.writer = writer
        self.out: Deque[bytes] = deque()
        self.buf_msgs: int = 0
        self.buf_bytes: int = 0
        self.subs: Dict[str, int] = {}
        self.dropped: bool = False
        self.close_code: int = 1006
        self.last_recv: float = 0.0
        self.last_ping: float = 0.0
        self.close_sent: bool = False
        self.shutting_down: bool = False
        self.ws_task: Optional[asyncio.Task] = None

    def enqueue_data(self, topic: str, n: int, data: str) -> None:
        """Buffer a published message for this client to send verbatim."""
        if self.dropped:
            return
        payload = json.dumps({"topic": topic, "n": n, "data": data},
                             separators=(",", ":")).encode("utf-8")
        self.out.append(payload)
        self.buf_msgs += 1
        self.buf_bytes += len(payload)
        if self.buf_msgs > SLOW_MSGS or self.buf_bytes > SLOW_BYTES:
            self.dropped = True

    def enqueue_ctrl(self, opcode: int, payload: bytes) -> None:
        self.out.append(_frame(opcode, payload))


# topic -> clients currently subscribed
_TOPICS: Dict[str, Set[Client]] = {}
# topic -> next message number to assign
_COUNTERS: Dict[str, int] = {}
# every open client
_CLIENTS: Set[Client] = set()
# clients closed for being slow (reported via /stats)
_DROPPED: int = 0


def _frame(opcode: int, payload: bytes) -> bytes:
    """Encode one server frame: FIN set, no RSV, unmasked (server -> client)."""
    b0 = 0x80 | (opcode & 0x0F)
    n = len(payload)
    if n < 126:
        return bytes([b0, n]) + payload
    if n < 65536:
        return bytes([b0, 126]) + n.to_bytes(2, "big") + payload
    return bytes([b0, 127]) + n.to_bytes(8, "big") + payload


async def _readn(reader: asyncio.StreamReader, n: int) -> bytes:
    """Read exactly n bytes, or raise EOFError on a short/closed read."""
    try:
        return await reader.readexactly(n)
    except asyncio.IncompleteReadError:
        raise EOFError()


class ProtocolError(Exception):
    """A client frame violated the protocol; carries the close code to send."""

    def __init__(self, code: int) -> None:
        super().__init__(f"protocol error {code}")
        self.code = code


async def _read_frame(reader: asyncio.StreamReader) -> tuple:
    """Read and validate one client frame.

    Returns (fin, opcode, payload). Raises ProtocolError(1002/1007/1009) on a
    violation, or EOFError if the connection closed mid-frame.
    """
    header = await _readn(reader, 2)
    b0, b1 = header
    fin = b0 >> 7
    rsv = (b0 >> 4) & 0x07
    opcode = b0 & 0x0F
    if rsv != 0:
        raise ProtocolError(1002)
    if opcode not in (0x0, 0x1, 0x2, 0x8, 0x9, 0xA):
        raise ProtocolError(1002)
    if not (b1 & 0x80):
        raise ProtocolError(1002)  # every client frame must be masked
    length = b1 & 0x7F
    is_control = opcode in (0x8, 0x9, 0xA)
    if length == 126:
        length = int.from_bytes(await _readn(reader, 2), "big")
    elif length == 127:
        length = int.from_bytes(await _readn(reader, 8), "big")
    if is_control:
        if length > 125:
            raise ProtocolError(1002)
        if fin == 0:
            raise ProtocolError(1002)
    elif length > MAX_WS_TEXT:
        raise ProtocolError(1009)
    if length:
        mask = await _readn(reader, 4)
        payload = await _readn(reader, length)
        payload = bytes(payload[i] ^ mask[i & 3] for i in range(length))
    else:
        payload = b""
    return fin, opcode, payload


def _accept(key: str) -> str:
    """RFC 6455 Sec-WebSocket-Accept for a client key."""
    digest = hashlib.sha1((key + _WS_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def _valid_key(key: str) -> bool:
    try:
        raw = base64.b64decode(key, validate=True)
    except (ValueError, TypeError):
        return False
    return len(raw) == 16


async def _serve(client: Client) -> None:
    """Route one TCP connection to HTTP or WebSocket handling."""
    parsed = await _read_http(client.reader)
    if parsed is None:
        _cleanup(client)
        return
    method, target, headers, body = parsed
    path = target.split("?", 1)[0]
    routes = {"/publish": "POST", "/stats": "GET", "/ws": "GET"}
    if path not in routes:
        _http(client, 404)
        _cleanup(client)
        return
    if method != routes[path]:
        _http(client, 405)
        _cleanup(client)
        return

    if path == "/ws":
        if not _valid_upgrade(headers):
            _http(client, 400)
            _cleanup(client)
            return
        if not _valid_key(headers.get("sec-websocket-key", "")):
            _http(client, 400)
            _cleanup(client)
            return
        response = (
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {_accept(headers['sec-websocket-key'])}\r\n\r\n"
        ).encode("ascii")
        client.writer.write(response)
        try:
            await _handle_ws(client)
        except (OSError, asyncio.TimeoutError):
            pass
        return

    if path == "/publish":
        try:
            obj = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            _http(client, 400)
            _cleanup(client)
            return
        if not isinstance(obj, dict):
            _http(client, 400)
            _cleanup(client)
            return
        topic = obj.get("topic")
        data = obj.get("data")
        if not isinstance(topic, str) or not _TOPIC_RE.match(topic):
            _http(client, 400)
            _cleanup(client)
            return
        if not isinstance(data, str):
            _http(client, 400)
            _cleanup(client)
            return
        if len(data) > MAX_DATA:
            _http(client, 413)
            _cleanup(client)
            return
        n = await _publish(topic, data)
        _http(client, 200, json.dumps({"n": n}).encode("ascii"))
        _cleanup(client)
        return

    _http(client, 200, json.dumps(
        {"clients": len(_CLIENTS), "dropped": _DROPPED}).encode("ascii"))
    _cleanup(client)


async def _handle_ws(client: Client) -> None:
    """Run the WebSocket conversation for one connection."""
    global _DROPPED
    client.enqueue_ctrl(0x1, json.dumps({"hello": HELLO_TOKEN}).encode("utf-8"))
    reader = client.reader
    loop = asyncio.get_event_loop()
    client.last_recv = loop.time()
    client.last_ping = loop.time()

    reasm_opcode: Optional[int] = None
    reasm_buf: bytearray = bytearray()

    while True:
        now = loop.time()
        if client.shutting_down or now - client.last_recv >= IDLE_TIMEOUT:
            client.close_code = 1001
            break
        if client.dropped or client.buf_msgs > SLOW_MSGS or client.buf_bytes > SLOW_BYTES:
            client.close_code = 1013
            _DROPPED += 1
            break
        if now - client.last_ping >= PING_INTERVAL:
            client.enqueue_ctrl(0x9, b"hb")
            client.last_ping = now

        # Flush everything buffered for this client, bounded so a slow peer
        # never wedges us. The buffer accounting only resets once the transport
        # has actually accepted the bytes, so a silent peer is still counted as
        # waiting and trips the slow-client limit.
        if client.out:
            chunk = b"".join(client.out)
            client.out.clear()
            try:
                client.writer.write(chunk)
                await asyncio.wait_for(client.writer.drain(), READ_TICK)
                client.buf_msgs = 0
                client.buf_bytes = 0
            except (asyncio.TimeoutError, OSError):
                pass

        try:
            fin, opcode, payload = await asyncio.wait_for(_read_frame(reader), READ_TICK)
        except asyncio.TimeoutError:
            continue
        except (EOFError, OSError):
            client.close_code = 1006
            break
        except ProtocolError as pe:
            client.close_code = pe.code
            break

        client.last_recv = loop.time()

        # Control frames are never fragmented.
        if opcode == 0x9:  # ping -> answer with the same payload
            client.enqueue_ctrl(0xA, payload)
            continue
        if opcode == 0xA:  # pong
            continue
        if opcode == 0x8:  # close -> echo it, then end
            code = 1000 if len(payload) < 2 else int.from_bytes(payload[:2], "big")
            client.close_code = code
            break

        if reasm_opcode is None:
            if opcode == 0x0:
                client.close_code = 1002  # continuation with no open message
                break
            if opcode == 0x2:
                client.close_code = 1003  # binary is not allowed
                break
            reasm_opcode = 0x1
            reasm_buf = bytearray(payload)
            if fin:
                rc = await _dispatch(client, bytes(reasm_buf))
                if rc:
                    client.close_code = rc
                    break
                reasm_opcode = None
        else:
            if opcode == 0x0:
                reasm_buf.extend(payload)
                if len(reasm_buf) > MAX_WS_TEXT:
                    client.close_code = 1009
                    break
                if fin:
                    rc = await _dispatch(client, bytes(reasm_buf))
                    if rc:
                        client.close_code = rc
                        break
                    reasm_opcode = None
                    reasm_buf = bytearray()
            else:
                client.close_code = 1002  # non-continuation inside a fragment
                break

    await _finish(client)


async def _dispatch(client: Client, raw: bytes) -> int:
    """Decode one complete text frame and act on it. Returns a close code."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return 1007
    try:
        obj = json.loads(text)
    except ValueError:
        return 1008
    if not isinstance(obj, dict):
        return 1008
    keys = set(obj)
    if keys == {"sub"}:
        topic = obj["sub"]
        if not isinstance(topic, str) or not _TOPIC_RE.match(topic):
            return 1008
        return await _subscribe(client, topic)
    if keys == {"unsub"}:
        topic = obj["unsub"]
        if not isinstance(topic, str) or not _TOPIC_RE.match(topic):
            return 1008
        await _unsubscribe(client, topic)
        return 0
    return 1008


async def _subscribe(client: Client, topic: str) -> int:
    c = _COUNTERS.get(topic, 0)
    if topic not in client.subs:
        if len(client.subs) >= MAX_TOPICS:
            return 1008
        _TOPICS.setdefault(topic, set()).add(client)
    client.subs[topic] = c  # highest number already handed out
    client.enqueue_ctrl(0x1, json.dumps({"sub": topic, "last": c}).encode("utf-8"))
    return 0


async def _unsubscribe(client: Client, topic: str) -> None:
    if topic in client.subs:
        del client.subs[topic]
        s = _TOPICS.get(topic)
        if s is not None:
            s.discard(client)
            if not s:
                del _TOPICS[topic]
    client.enqueue_ctrl(0x1, json.dumps({"unsub": topic}).encode("utf-8"))


async def _finish(client: Client) -> None:
    """Send a close frame (if not already sent) and then tear down."""
    if not client.close_sent:
        try:
            client.writer.write(_frame(0x8, client.close_code.to_bytes(2, "big")))
            await asyncio.wait_for(client.writer.drain(), 0.3)
        except (OSError, asyncio.TimeoutError):
            pass
        client.close_sent = True
    _cleanup(client)
    _drain_writer(client)


def _cleanup(client: Client) -> None:
    _CLIENTS.discard(client)
    for topic in list(client.subs):
        s = _TOPICS.get(topic)
        if s is not None:
            s.discard(client)
            if not s:
                del _TOPICS[topic]
    client.subs.clear()


def _drain_writer(client: Client) -> None:
    try:
        client.writer.close()
    except OSError:
        pass


async def _publish(topic: str, data: str) -> int:
    """Assign the next number to a topic and fan the message to subscribers."""
    n = _COUNTERS.get(topic, 0) + 1
    _COUNTERS[topic] = n
    subs = _TOPICS.get(topic)
    if subs:
        for client in list(subs):
            client.enqueue_data(topic, n, data)
    return n


def _http_response(status: int, body: bytes) -> bytes:
    reasons = {
        200: "OK", 400: "Bad Request", 404: "Not Found",
        405: "Method Not Allowed", 413: "Payload Too Large",
    }
    reason = reasons.get(status, "OK")
    head = (
        f"HTTP/1.1 {status} {reason}\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: {len}\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).format(len=len(body)).encode("ascii")
    return head + body


def _http(client: Client, status: int, body: bytes = b"{}") -> None:
    try:
        client.writer.write(_http_response(status, body))
        client.writer.close()
    except OSError:
        pass


async def _read_http(reader: asyncio.StreamReader) -> Optional[tuple]:
    """Read the request line and headers; return (method, target, headers, body).

    Returns None if the client stalled for 10s (rule 9) or sent garbage.
    """
    try:
        header = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 10.0)
    except (asyncio.TimeoutError, asyncio.IncompleteReadError):
        return None
    try:
        text = header.decode("utf-8")
    except UnicodeDecodeError:
        return None
    lines = text.split("\r\n")
    parts = lines[0].split()
    if len(parts) != 3 or not parts[2].startswith("HTTP/"):
        return None
    method, target = parts[0], parts[1]
    headers: Dict[str, str] = {}
    for line in lines[1:]:
        if not line:
            continue
        idx = line.find(":")
        if idx <= 0:
            return None
        name = line[:idx].strip().lower()
        headers[name] = line[idx + 1:].strip()
    body = b""
    if method == "POST":
        cl = headers.get("content-length")
        if cl is not None:
            try:
                length = int(cl)
            except ValueError:
                return None
            if length < 0 or length > 1_048_576:
                return None
            try:
                body = await asyncio.wait_for(reader.readexactly(length), 10.0)
            except (asyncio.TimeoutError, asyncio.IncompleteReadError):
                return None
    return method, target, headers, body


def _valid_upgrade(headers: Dict[str, str]) -> bool:
    return (
        headers.get("upgrade", "").lower() == "websocket"
        and "upgrade" in headers.get("connection", "").lower()
        and headers.get("sec-websocket-version", "") == "13"
    )


async def _on_connect(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    client = Client(reader, writer)
    _CLIENTS.add(client)
    client.ws_task = asyncio.current_task()
    try:
        await _serve(client)
    finally:
        _drain_writer(client)


async def _shutdown() -> None:
    """Close every WebSocket with 1001, then stop the listener (SIGTERM)."""
    for client in list(_CLIENTS):
        client.shutting_down = True
        client.close_code = 1001
    tasks = [c.ws_task for c in list(_CLIENTS) if c.ws_task]
    if tasks:
        await asyncio.wait_for(asyncio.gather(*tasks, return_exceptions=True), 1.5)
    for client in list(_CLIENTS):
        _drain_writer(client)


async def main() -> int:
    port = int(os.environ.get("PORT", str(PORT)))
    server = await asyncio.start_server(_on_connect, HOST, port)
    loop = asyncio.get_running_loop()
    stop = asyncio.Event()

    def _on_signal() -> None:
        stop.set()

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, _on_signal)
        except (NotImplementedError, RuntimeError, ValueError):
            pass

    async with server:
        await stop.wait()
        await _shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
