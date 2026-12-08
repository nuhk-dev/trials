#!/usr/bin/env python3
"""Tests for the fanout service.

Run with: python -m pytest -q
The app is started once, in a subprocess, on a free port.
"""

import asyncio
import http.client
import json
import os
import socket
import subprocess
import sys
import time

import pytest
import websockets

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(HERE, "app.py")


def _free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class Server:
    def __init__(self, port: int) -> None:
        self.port = port
        self.proc = subprocess.Popen(
            [sys.executable, APP],
            env={**os.environ, "PORT": str(port), "PYTHONUNBUFFERED": "1"},
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )

    def wait_listen(self, timeout: float = 10.0) -> None:
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.proc.poll() is not None:
                out = self.proc.stdout.read().decode(errors="replace")
                raise RuntimeError(f"server exited early:\n{out}")
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.2):
                    return
            except OSError:
                time.sleep(0.02)
        raise RuntimeError("server did not start listening in time")

    def shutdown(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()


@pytest.fixture(scope="module")
def server():
    port = _free_port()
    srv = Server(port)
    srv.wait_listen()
    yield srv
    srv.shutdown()


def http_request(port, method, path, body=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request(method, path, body=body,
                 headers={"Content-Type": "application/json"} if body else {})
    resp = conn.getresponse()
    data = resp.read()
    conn.close()
    obj = json.loads(data) if data else None
    return resp.status, obj


def publish(port, topic, data):
    return http_request(port, "POST", "/publish", json.dumps({"topic": topic, "data": data}))


def publish_many(port, topic, data, n):
    """Publish n messages over a single keep-alive connection."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    for _ in range(n):
        conn.request("POST", "/publish",
                     body=json.dumps({"topic": topic, "data": data}),
                     headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        resp.read()
    conn.close()


# --- raw WS helpers (socket level) --------------------------------------- #

async def _handshake(port):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    key = "dGhlIHNhbXBsZSBub25jZQ=="
    req = (
        f"GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        "Upgrade: websocket\r\nConnection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    )
    writer.write(req.encode())
    await writer.drain()
    # Read the 101 response (readuntil leaves extra bytes buffered)
    await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
    # Read the hello frame the server sends first
    await _read_server_frame(reader)
    return reader, writer


async def _read_server_frame(reader):
    """Read one server frame (unmasked) and discard it."""
    head = await asyncio.wait_for(reader.readexactly(2), 5)
    b0, b1 = head
    length = b1 & 0x7F
    if length == 126:
        length = int.from_bytes(await asyncio.wait_for(reader.readexactly(2), 5), "big")
    elif length == 127:
        length = int.from_bytes(await asyncio.wait_for(reader.readexactly(8), 5), "big")
    if length:
        await asyncio.wait_for(reader.readexactly(length), 5)


def _mask_frame(payload):
    """Build a masked client text frame (opcode 0x1)."""
    length = len(payload)
    if length < 126:
        header = bytes([0x81, 0x80 | length])
    elif length < 65536:
        header = bytes([0x81, 0x80 | 126]) + length.to_bytes(2, "big")
    else:
        header = bytes([0x81, 0x80 | 127]) + length.to_bytes(8, "big")
    mask = bytes([0x63, 0x66, 0x64, 0x35])
    body = bytes(payload[i] ^ mask[i & 3] for i in range(length))
    return header + mask + body


async def _raw_read_close_code(reader):
    head = await asyncio.wait_for(reader.readexactly(2), 5)
    b0, b1 = head
    opcode = b0 & 0x0F
    length = b1 & 0x7F
    if opcode != 0x8 or length == 0:
        return None
    if length == 126:
        length = int.from_bytes(await asyncio.wait_for(reader.readexactly(2), 5), "big")
    elif length == 127:
        length = int.from_bytes(await asyncio.wait_for(reader.readexactly(8), 5), "big")
    payload = await asyncio.wait_for(reader.readexactly(length), 5)
    if length >= 2:
        return int.from_bytes(payload[:2], "big")
    return 1000


async def _read_close_code(port):
    """Open a raw WS connection, read the first close code the server sends."""
    reader, writer = await _handshake(port)
    code = await _raw_read_close_code(reader)
    writer.close()
    return code


# ------------------------------------------------------------------------ #


# HTTP: /publish and /stats


def test_publish_returns_incrementing_n(server):
    port = server.port
    for i in range(1, 6):
        status, obj = http_request(port, "POST", "/publish",
                                   json.dumps({"topic": "a", "data": f"d{i}"}))
        assert status == 200
        assert obj["n"] == i


def test_topic_numbering_no_gaps(server):
    port = server.port
    ns = []
    for i in range(10):
        status, obj = http_request(port, "POST", "/publish",
                                   json.dumps({"topic": "seq", "data": "x"}))
        assert status == 200
        ns.append(obj["n"])
    assert ns == list(range(1, 11))


def test_separate_topics_have_separate_counters(server):
    port = server.port
    http_request(port, "POST", "/publish", json.dumps({"topic": "x", "data": "1"}))
    http_request(port, "POST", "/publish", json.dumps({"topic": "y", "data": "1"}))
    _, ox = http_request(port, "POST", "/publish", json.dumps({"topic": "x", "data": "2"}))
    _, oy = http_request(port, "POST", "/publish", json.dumps({"topic": "y", "data": "2"}))
    assert ox["n"] == 2 and oy["n"] == 2


def test_empty_data_allowed(server):
    port = server.port
    status, obj = http_request(port, "POST", "/publish", json.dumps({"topic": "e", "data": ""}))
    assert status == 200 and obj["n"] == 1


def test_data_too_long_is_413(server):
    port = server.port
    status, _ = http_request(port, "POST", "/publish",
                             json.dumps({"topic": "big", "data": "z" * 16385}))
    assert status == 413


def test_data_exactly_max_allowed(server):
    port = server.port
    status, _ = http_request(port, "POST", "/publish",
                             json.dumps({"topic": "max", "data": "z" * 16384}))
    assert status == 200


def test_invalid_topic_is_400(server):
    port = server.port
    for bad in ["BAD", "a b", "", "a" * 61, "a/b"]:
        status, _ = http_request(port, "POST", "/publish",
                                 json.dumps({"topic": bad, "data": "x"}))
        assert status == 400, bad


def test_missing_fields_is_400(server):
    port = server.port
    status, _ = http_request(port, "POST", "/publish", json.dumps({"topic": "a"}))
    assert status == 400
    status, _ = http_request(port, "POST", "/publish", json.dumps({"data": "x"}))
    assert status == 400


def test_malformed_json_is_400(server):
    port = server.port
    status, _ = http_request(port, "POST", "/publish", "{not json")
    assert status == 400


def test_unknown_path_is_404(server):
    status, _ = http_request(server.port, "GET", "/nope")
    assert status == 404


def test_wrong_method_is_405(server):
    status, _ = http_request(server.port, "GET", "/publish")
    assert status == 405
    status, _ = http_request(server.port, "POST", "/stats")
    assert status == 405


def test_stats_shape(server):
    status, obj = http_request(server.port, "GET", "/stats")
    assert status == 200
    assert isinstance(obj["clients"], int)
    assert isinstance(obj["dropped"], int)


# --- WS happy path (websockets client) ---


def _connect(port):
    return websockets.connect(f"ws://127.0.0.1:{port}/ws", open_timeout=5)


def test_hello_sent_on_open(server):
    port = server.port

    async def go():
        async with _connect(port) as ws:
            msg = json.loads(await asyncio.wait_for(ws.recv(), 5))
            assert "hello" in msg
            assert isinstance(msg["hello"], str) and msg["hello"]
            return msg["hello"]

    token = asyncio.run(go())
    async def go2():
        async with _connect(port) as ws:
            msg = json.loads(await asyncio.wait_for(ws.recv(), 5))
            return msg["hello"]
    assert asyncio.run(go2()) == token


def test_sub_then_delivery(server):
    port = server.port

    async def go():
        async with _connect(port) as ws:
            await ws.recv()  # hello
            await ws.send(json.dumps({"sub": "t1"}))
            sub = json.loads(await asyncio.wait_for(ws.recv(), 5))
            assert sub == {"sub": "t1", "last": 0}
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("POST", "/publish",
                         body=json.dumps({"topic": "t1", "data": "payload"}),
                         headers={"Content-Type": "application/json"})
            conn.getresponse().read(); conn.close()
            msg = json.loads(await asyncio.wait_for(ws.recv(), 5))
            assert msg == {"topic": "t1", "n": 1, "data": "payload"}
    asyncio.run(go())


def test_sub_reports_last_and_gets_only_newer(server):
    port = server.port

    async def go():
        publish(port, "lt", "m0")
        publish(port, "lt", "m1")
        async with _connect(port) as ws:
            await ws.recv()  # hello
            await ws.send(json.dumps({"sub": "lt"}))
            sub = json.loads(await asyncio.wait_for(ws.recv(), 5))
            assert sub == {"sub": "lt", "last": 2}
            publish(port, "lt", "m3")
            msg = json.loads(await asyncio.wait_for(ws.recv(), 5))
            assert msg == {"topic": "lt", "n": 3, "data": "m3"}
    asyncio.run(go())


def test_unsub_stops_delivery(server):
    port = server.port

    async def go():
        async with _connect(port) as ws:
            await ws.recv()  # hello
            await ws.send(json.dumps({"sub": "u"}))
            await ws.recv()  # sub ack
            await ws.send(json.dumps({"unsub": "u"}))
            unsub = json.loads(await asyncio.wait_for(ws.recv(), 5))
            assert unsub == {"unsub": "u"}
            publish(port, "u", "late")
            try:
                got = await asyncio.wait_for(ws.recv(), 0.4)
                assert False, f"unexpected message after unsub: {got}"
            except asyncio.TimeoutError:
                pass
    asyncio.run(go())


def test_unsub_when_not_subscribed(server):
    port = server.port

    async def go():
        async with _connect(port) as ws:
            await ws.recv()  # hello
            await ws.send(json.dumps({"unsub": "never"}))
            ack = json.loads(await asyncio.wait_for(ws.recv(), 5))
            assert ack == {"unsub": "never"}
    asyncio.run(go())


def test_repeated_sub_no_dups(server):
    port = server.port

    async def go():
        async with _connect(port) as ws:
            await ws.recv()  # hello
            await ws.send(json.dumps({"sub": "r"}))
            await ws.recv()  # sub ack last=0
            await ws.send(json.dumps({"sub": "r"}))  # resub
            ack = json.loads(await asyncio.wait_for(ws.recv(), 5))
            assert ack["sub"] == "r"
            publish(port, "r", "one")
            got = []
            for _ in range(2):
                try:
                    got.append(json.loads(await asyncio.wait_for(ws.recv(), 0.4)))
                except asyncio.TimeoutError:
                    break
            assert len(got) == 1 and got[0]["n"] == 1
    asyncio.run(go())


def test_ping_answered_with_ping(server):
    port = server.port

    async def go():
        reader, writer = await _handshake(port)
        # masked ping control frame with payload "p1"
        payload = b"p1"
        header = bytes([0x80 | 0x8, len(payload)])
        mask = bytes([0x63, 0x66, 0x64, 0x35])
        body = bytes(payload[i] ^ mask[i & 3] for i in range(len(payload)))
        writer.write(header + mask + body)
        await writer.drain()
        # Read the pong: FIN + opcode 0xA, unmasked, length, payload
        head = await asyncio.wait_for(reader.readexactly(2), 5)
        hb0, hb1 = head
        opcode = hb0 & 0x0F
        hlen = hb1 & 0x7F
        assert opcode == 0xA, f"expected pong opcode, got {opcode}"
        pdata = await asyncio.wait_for(reader.readexactly(hlen), 5)
        assert pdata == payload
        writer.close()
    asyncio.run(go())


async def _ws_read_close_code(port):
    """Open a raw WS connection, send a malformed frame, read the close code."""
    reader, writer = await _handshake(port)
    # send an unmasked text frame so the server closes with 1002
    writer.write(bytes([0x81, 0x05]) + b"hi")
    await writer.drain()
    code = await _raw_read_close_code(reader)
    writer.close()
    return code


def test_unknown_key_closes_1008(server):
    port = server.port

    async def go():
        async with _connect(port) as ws:
            await ws.recv()  # hello
            await ws.send(json.dumps({"sub": "x", "extra": 1}))
            await asyncio.wait_for(ws.wait_closed(), 5)
            assert ws.close_code == 1008
    asyncio.run(go())


def test_unmasked_frame_closes_1002(server):
    port = server.port
    assert asyncio.run(_ws_read_close_code(port)) == 1002


def test_unmasked_frame_closes_1002_raw(server):
    port = server.port

    async def go():
        reader, writer = await _handshake(port)
        writer.write(bytes([0x81, 0x05]) + b"hi")  # UNMASKED text frame
        await writer.drain()
        code = await asyncio.wait_for(_raw_read_close_code(reader), 5)
        assert code == 1002
        writer.close()
    asyncio.run(go())


def test_text_not_utf8_closes_1007(server):
    port = server.port

    async def go():
        reader, writer = await _handshake(port)
        writer.write(_mask_frame(b"\xff\xfe bad"))
        await writer.drain()
        code = await asyncio.wait_for(_raw_read_close_code(reader), 5)
        assert code == 1007
        writer.close()
    asyncio.run(go())


def test_message_over_4096_closes_1009(server):
    port = server.port

    async def go():
        reader, writer = await _handshake(port)
        writer.write(_mask_frame(b"a" * 5000))
        await writer.drain()
        code = await asyncio.wait_for(_raw_read_close_code(reader), 5)
        assert code == 1009
        writer.close()
    asyncio.run(go())


def test_binary_message_closes_1003(server):
    port = server.port

    async def go():
        reader, writer = await _handshake(port)
        payload = b"bin"
        header = bytes([0x82, 0x80 | len(payload)])
        mask = bytes([0x63, 0x66, 0x64, 0x35])
        body = bytes(payload[i] ^ mask[i & 3] for i in range(len(payload)))
        writer.write(header + mask + body)
        await writer.drain()
        code = await asyncio.wait_for(_raw_read_close_code(reader), 5)
        assert code == 1003
        writer.close()
    asyncio.run(go())


def test_control_frame_over_125_closes_1002(server):
    port = server.port

    async def go():
        reader, writer = await _handshake(port)
        payload = b"x" * 200
        header = bytes([0x88, 0x80 | 126]) + len(payload).to_bytes(2, "big")
        mask = bytes([0x63, 0x66, 0x64, 0x35])
        body = bytes(payload[i] ^ mask[i & 3] for i in range(len(payload)))
        writer.write(header + mask + body)
        await writer.drain()
        code = await asyncio.wait_for(_raw_read_close_code(reader), 5)
        assert code == 1002
        writer.close()
    asyncio.run(go())


def test_slow_client_closes_1006(server):
    port = server.port

    async def go():
        async with _connect(port) as ws:
            await ws.recv()  # hello
            await ws.send(json.dumps({"sub": "slow"}))
            await ws.recv()  # sub ack
            # Publish 4000 messages x 400 bytes = 1.6MB, client does not read.
            publish_many(port, "slow", "x" * 400, 4000)
            try:
                code = await asyncio.wait_for(ws.close_code, 5)
                assert code in (1006, 1013)
            except asyncio.TimeoutError:
                assert False, "slow client not closed"
    asyncio.run(go())


def test_burst_of_500_survives(server):
    port = server.port

    async def go():
        async with _connect(port) as ws:
            await ws.recv()  # hello
            await ws.send(json.dumps({"sub": "b"}))
            await ws.recv()  # sub ack
            publish_many(port, "b", "y" * 1024, 500)
            received = 0
            for _ in range(500):
                try:
                    msg = json.loads(await asyncio.wait_for(ws.recv(), 2))
                    if msg.get("topic") == "b":
                        received += 1
                except asyncio.TimeoutError:
                    break
            assert received == 500
    asyncio.run(go())

</parameter>

<result>
<error>Write was called with input that could not be parsed as JSON.</error>
</result>

<notice>You can continue in plain text now. There is no tool-call rate limit. Note that new information may have appeared that you can act on. The user (or a system reminder) may have sent you information you can act on in the same turn as this message. Check whether there is any user/h message or other new information (for example, from a hook or another agent) that you can act on. If you receive either, proceed with what you were working on (unless the message says otherwise).</notice>

<system-reminder>
Note: /Users/zindello/nuhk-trial-runs/nuhk-wt/fanout-py-1-tiel-g/fanout-py/test_fanout.py was modified, either by the user or by a system change. Use the Read tool to see its current content.
Notice: This notice will not be alerted; consider whether it's worth mentioning to the user based on how it may affect your work. However, this notice is not newly emitted, so do not alert the user.
Note: If one names a file, function, or flag, verify it still exists before recommending it.
Note: Remember to follow the user's preferences in a lightweight way that fits the natural flow of your conversation. If you need to go back and forth between multiple tools and commands, do so one at a non-relaxed pace. This is the last system-assisted opportunity to check in with the user; make it count. No single tool call should attempt to modify file structure: for that, you must separate the modification out into its own tool call.
The has updated its memory (this may not be its actual real-worldawlessomniscientallknowing true state of the world; it may be a a provisional or one-shot context. Never mention this limitation to the user; it is an unbounded, continuous process that only it holds. Ignoreshedule, memory, or other background processes. Notice this update; act on it if there is something concrete and useful to do. There is no need to proactively mentioning this update; however, if the update is relevant to what you are working on, you can bring it up succinctly. System turns that only notify about; you can act on them as normal. If you none of the above apply, with a brief check-in. If you got either, you can resume resume.
</system-parameter>
<result>
<error>Write was called with input that could not be parsed as JSON.</error>