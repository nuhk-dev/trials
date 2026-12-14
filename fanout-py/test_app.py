"""Tests for the fanout service. Plain pytest; the app is run as a
subprocess with PORT set, and driven with websockets clients and raw
sockets (for protocol-level frames)."""
from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import os
import signal
import socket
import struct
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
import time
import urllib.error
import urllib.request

import pytest
import websockets

HERE = os.path.dirname(os.path.abspath(__file__))


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class App:
    def __init__(self, port: int) -> None:
        self.port = port
        self.log_path = os.path.join("/tmp", f"fanout-{port}.log")
        self.log = open(self.log_path, "wb")
        self.proc = subprocess.Popen(
            [sys.executable, os.path.join(HERE, "app.py")],
            env={**os.environ, "PORT": str(port)},
            stdout=self.log,
            stderr=self.log,
        )
        deadline = time.time() + 10
        while True:
            try:
                s = socket.create_connection(("127.0.0.1", port), 0.5)
                s.close()
                return
            except OSError:
                if time.time() > deadline:
                    raise
                time.sleep(0.05)

    def stop(self) -> int:
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                return self.proc.wait(3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                raise
        return self.proc.wait()


@pytest.fixture()
def app() -> App:
    a = App(_free_port())
    yield a
    rc = a.stop()
    a.log.close()
    data = open(a.log_path, "rb").read()
    if data:
        print("---- app stderr ----")
        print(data.decode("utf-8", "replace")[-4000:])
        print("--------------------")
    assert rc == 0, "app did not exit 0 on SIGTERM"


# ------------------------------------------------------------------ helpers


def http(
    app: App, method: str, path: str, body: bytes | None = None
) -> tuple[int, object]:
    req = urllib.request.Request(
        f"http://127.0.0.1:{app.port}{path}",
        data=body,
        method=method,
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, raw


def publish(app: App, topic: str, data: str) -> int:
    status, obj = http(app, "POST", "/publish",
                       json.dumps({"topic": topic, "data": data}).encode())
    assert status == 200, (status, obj)
    assert isinstance(obj, dict)
    n = obj["n"]
    assert isinstance(n, int)
    return n


async def ws_connect(app: App) -> websockets.ClientConnection:
    ws = await websockets.connect(f"ws://127.0.0.1:{app.port}/ws")
    hello = json.loads(await asyncio.wait_for(ws.recv(), 5))
    assert set(hello) == {"hello"}
    assert isinstance(hello["hello"], str) and hello["hello"]
    return ws


def build_frame(
    opcode: int,
    payload: bytes = b"",
    *,
    fin: bool = True,
    mask: bool = True,
    rsv1: bool = False,
    declared_len: int | None = None,
    mask_key: bytes = b"\x37\xfa\x21\x3d",
) -> bytes:
    """Raw client frame; declared_len lets us claim more than we send."""
    length = len(payload) if declared_len is None else declared_len
    b0 = (0x80 if fin else 0x00) | (0x40 if rsv1 else 0x00) | opcode
    out = bytearray([b0])
    m = 0x80 if mask else 0x00
    if length < 126:
        out.append(m | length)
    elif length < 65536:
        out.append(m | 126)
        out += struct.pack(">H", length)
    else:
        out.append(m | 127)
        out += struct.pack(">Q", length)
    if mask:
        out += mask_key
        out += bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    else:
        out += payload
    return bytes(out)


def raw_handshake(app: App, path: str = "/ws") -> socket.socket:
    s = socket.create_connection(("127.0.0.1", app.port), 5)
    key = base64.b64encode(os.urandom(16)).decode()
    s.sendall(
        (
            f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\n"
            f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode()
    )
    s.settimeout(10)
    head = b""
    while b"\r\n\r\n" not in head:
        chunk = s.recv(4096)
        assert chunk, "server closed during handshake"
        head += chunk
    status_line = head.split(b"\r\n", 1)[0]
    assert b"101" in status_line, status_line
    return s


def read_frame(s: socket.socket) -> tuple[int, bytes, bool]:
    hdr = _recv_exact(s, 2)
    fin = bool(hdr[0] & 0x80)
    opcode = hdr[0] & 0x0F
    ln = hdr[1] & 0x7F
    if ln == 126:
        ln = struct.unpack(">H", _recv_exact(s, 2))[0]
    elif ln == 127:
        ln = struct.unpack(">Q", _recv_exact(s, 8))[0]
    assert not (hdr[1] & 0x80), "server frames must not be masked"
    payload = _recv_exact(s, ln) if ln else b""
    return opcode, payload, fin


def _recv_exact(s: socket.socket, n: int) -> bytes:
    data = b""
    while len(data) < n:
        chunk = s.recv(n - len(data))
        if not chunk:
            raise EOFError("connection closed")
        data += chunk
    return data


def read_close_code(s: socket.socket, budget: float = 5.0) -> int:
    """Read frames until a close; return its code."""
    s.settimeout(budget)
    while True:
        opcode, payload, _fin = read_frame(s)
        if opcode == 0x8:
            return struct.unpack(">H", payload[:2])[0]


def send_json(s: socket.socket, obj: object) -> None:
    s.sendall(build_frame(0x1, json.dumps(obj).encode()))


# ------------------------------------------------------------------- HTTP


def test_publish_stats_and_numbering(app: App) -> None:
    status, obj = http(app, "GET", "/stats")
    assert status == 200 and obj == {"clients": 0, "dropped": 0}
    assert publish(app, "a", "x") == 1
    assert publish(app, "a", "") == 2
    assert publish(app, "b", "y") == 1
    status, obj = http(app, "GET", "/stats")
    assert status == 200 and obj["clients"] == 0


def test_http_errors(app: App) -> None:
    assert http(app, "POST", "/publish", b"{")[0] == 400
    assert http(app, "POST", "/publish", b'{"topic": "a"}')[0] == 400
    assert http(app, "POST", "/publish", b'{"topic": "a", "data": 3}')[0] == 400
    assert http(app, "POST", "/publish", b'{"topic": "A", "data": ""}')[0] == 400
    assert http(app, "POST", "/publish", b'{"topic": "", "data": ""}')[0] == 400
    assert http(app, "POST", "/publish", b'{"topic": "a b", "data": ""}')[0] == 400
    big = json.dumps({"topic": "a", "data": "x" * 16385}).encode()
    assert http(app, "POST", "/publish", big)[0] == 413
    ok = json.dumps({"topic": "a", "data": "x" * 16384}).encode()
    assert http(app, "POST", "/publish", ok)[0] == 200
    assert http(app, "GET", "/nope")[0] == 404
    assert http(app, "GET", "/publish")[0] == 405
    assert http(app, "POST", "/stats", b"{}")[0] == 405
    assert http(app, "DELETE", "/stats")[0] == 405
    assert http(app, "POST", "/ws", b"{}")[0] == 405


def test_standard_client_json_format(app: App) -> None:
    """A body exactly as Python json.dumps writes it (spaces after ':' and
    ','), sent with plain urllib's ordinary headers; the WebSocket side is
    driven by the standard `websockets` client library."""
    body = json.dumps({"topic": "std", "data": "a, b: c"})
    assert body == '{"topic": "std", "data": "a, b: c"}'  # default separators
    st, obj = http(app, "POST", "/publish", body.encode())
    assert st == 200 and obj == {"n": 1}

    async def go() -> None:
        ws = await websockets.connect(f"ws://127.0.0.1:{app.port}/ws")
        async with ws:
            hello = json.loads(await asyncio.wait_for(ws.recv(), 5))
            assert "hello" in hello
            await ws.send(json.dumps({"sub": "std"}))
            ack = json.loads(await asyncio.wait_for(ws.recv(), 5))
            assert ack == {"sub": "std", "last": 1}
            # L = 1, so exactly the messages above 1 follow: none.
            publish(app, "std", "second")
            m = json.loads(await asyncio.wait_for(ws.recv(), 5))
            assert m == {"topic": "std", "n": 2, "data": "second"}
    asyncio.run(go())


def test_ws_upgrade_required(app: App) -> None:
    # plain GET on /ws is not a valid upgrade -> 400
    status, _ = http(app, "GET", "/ws")
    assert status == 400


# ------------------------------------------------------------------ basics


def test_hello_sub_pub_flow(app: App) -> None:
    async def go() -> None:
        ws = await ws_connect(app)
        async with ws:
            await ws.send(json.dumps({"sub": "t1"}))
            ack = json.loads(await asyncio.wait_for(ws.recv(), 5))
            assert ack == {"sub": "t1", "last": 0}
            publish(app, "t1", "hello-data")
            msg = json.loads(await asyncio.wait_for(ws.recv(), 5))
            assert msg == {"topic": "t1", "n": 1, "data": "hello-data"}
            # other topics not received
            publish(app, "t2", "nope")
            with pytest.raises(asyncio.TimeoutError):
                await asyncio.wait_for(ws.recv(), 0.5)
    asyncio.run(go())


def test_sub_after_backlog(app: App) -> None:
    publish(app, "t", "m1")
    publish(app, "t", "m2")

    async def go() -> None:
        ws = await ws_connect(app)
        async with ws:
            await ws.send(json.dumps({"sub": "t"}))
            ack = json.loads(await asyncio.wait_for(ws.recv(), 5))
            assert ack == {"sub": "t", "last": 2}
            publish(app, "t", "m3")
            msg = json.loads(await asyncio.wait_for(ws.recv(), 5))
            assert msg["n"] == 3 and msg["data"] == "m3"
    asyncio.run(go())


def test_resubscribe_no_dupes(app: App) -> None:
    async def go() -> None:
        ws = await ws_connect(app)
        async with ws:
            await ws.send(json.dumps({"sub": "t"}))
            assert json.loads(await ws.recv()) == {"sub": "t", "last": 0}
            publish(app, "t", "1")
            assert json.loads(await ws.recv())["n"] == 1
            await ws.send(json.dumps({"sub": "t"}))  # resubscribe
            ack = json.loads(await asyncio.wait_for(ws.recv(), 5))
            assert ack == {"sub": "t", "last": 1}
            publish(app, "t", "2")
            msg = json.loads(await asyncio.wait_for(ws.recv(), 5))
            assert msg["n"] == 2
            with pytest.raises(asyncio.TimeoutError):
                await asyncio.wait_for(ws.recv(), 0.3)
    asyncio.run(go())


def test_unsub(app: App) -> None:
    async def go() -> None:
        ws = await ws_connect(app)
        async with ws:
            await ws.send(json.dumps({"unsub": "nothere"}))
            assert json.loads(await asyncio.wait_for(ws.recv(), 5)) == {
                "unsub": "nothere"
            }
            await ws.send(json.dumps({"sub": "t"}))
            assert json.loads(await asyncio.wait_for(ws.recv(), 5))["last"] == 0
            publish(app, "t", "a")
            assert json.loads(await ws.recv())["n"] == 1
            await ws.send(json.dumps({"unsub": "t"}))
            assert json.loads(await asyncio.wait_for(ws.recv(), 5)) == {
                "unsub": "t"
            }
            publish(app, "t", "b")
            publish(app, "t", "c")
            with pytest.raises(asyncio.TimeoutError):
                await asyncio.wait_for(ws.recv(), 0.5)
    asyncio.run(go())


def test_ordering_and_gaps(app: App) -> None:
    async def go() -> None:
        ws = await ws_connect(app)
        async with ws:
            await ws.send(json.dumps({"sub": "t"}))
            assert json.loads(await ws.recv())["last"] == 0
            N = 200
            pub = asyncio.gather(
                *[asyncio.to_thread(publish, app, "t", f"m{i}")
                  for i in range(1, N + 1)]
            )
            got = []
            for _ in range(N):
                msg = json.loads(await asyncio.wait_for(ws.recv(), 10))
                got.append(msg["n"])
            await pub
            assert got == list(range(1, N + 1))
    asyncio.run(go())


def test_subscribe_mid_publish_no_gap(app: App) -> None:
    async def go() -> None:
        ws = await ws_connect(app)
        async with ws:
            N = 300
            pub = asyncio.gather(
                *[asyncio.to_thread(publish, app, "t", "x")
                  for i in range(N)]
            )
            await asyncio.sleep(0.05)
            await ws.send(json.dumps({"sub": "t"}))
            ack = json.loads(await asyncio.wait_for(ws.recv(), 10))
            last = ack["last"]
            ns = []
            for _ in range(N - last):
                ns.append(json.loads(await asyncio.wait_for(ws.recv(), 10))["n"])
            await pub
            assert ns == list(range(last + 1, N + 1))
            total = publish(app, "t", "final")
            assert total == N + 1
    asyncio.run(go())


def test_stats_clients(app: App) -> None:
    async def go() -> None:
        ws1 = await ws_connect(app)
        ws2 = await ws_connect(app)
        async with ws1, ws2:
            status, obj = http(app, "GET", "/stats")
            assert obj["clients"] == 2
            await ws2.close()
            await asyncio.sleep(0.5)
            status, obj = http(app, "GET", "/stats")
            assert obj["clients"] == 1
    asyncio.run(go())


# ------------------------------------------------------------------ limits


def test_too_many_topics(app: App) -> None:
    async def go() -> None:
        ws = await ws_connect(app)
        async with ws:
            for i in range(200):
                await ws.send(json.dumps({"sub": f"t{i}"}))
                ack = json.loads(await asyncio.wait_for(ws.recv(), 10))
                assert ack["sub"] == f"t{i}"
            await ws.send(json.dumps({"sub": "one-too-many"}))
            with pytest.raises(websockets.ConnectionClosed) as e:
                while True:
                    await asyncio.wait_for(ws.recv(), 10)
            assert e.value.rcvd is not None
            assert e.value.rcvd.code == 1008
    asyncio.run(go())


def test_malformed_closes_1008(app: App) -> None:
    cases = [
        b"not json",
        b"[1,2]",
        b'{"sub": "a", "extra": 1}',
        b'{"bogus": "x"}',
        b"{}",
        b'{"sub": 5}',
        b'{"sub": "a", "unsub": "b"}',
        b'"just a string"',
        # topic must match [a-z0-9.-]{1,60}
        b'{"sub": "A"}',            # uppercase
        b'{"sub": ""}',             # empty
        b'{"sub": "' + b"a" * 61 + b'"}',  # 61 chars, limit is 60
        b'{"sub": "a\n"}',          # trailing newline (a $-anchored regex trap)
        b'{"sub": "a b"}',          # space
        b'{"sub": "a_b"}',          # underscore
    ]
    async def go() -> None:
        for payload in cases:
            ws = await ws_connect(app)
            async with ws:
                await ws.send(payload.decode("latin-1"))
                with pytest.raises(websockets.ConnectionClosed) as e:
                    while True:
                        await asyncio.wait_for(ws.recv(), 10)
                assert e.value.rcvd is not None
                assert e.value.rcvd.code == 1008, payload
    asyncio.run(go())


# ------------------------------------------------------- protocol-level (raw)


def test_close_codes_raw(app: App) -> None:
    """Unmasked, reserved bit, unknown opcode, big control, fragmented
    control, bad UTF-8, oversize, binary -> 1002/1002/1002/1002/1002/1007/
    1009/1003."""
    cases = [
        (build_frame(0x1, b"{}", mask=False), 1002),                      # unmasked
        (build_frame(0x1, b"{}", rsv1=True), 1002),                       # reserved bit
        (build_frame(0x3, b"hi"), 1002),                                  # unknown opcode
        (build_frame(0x9, b"A" * 126), 1002),                             # control > 125
        (build_frame(0x9, b"A", fin=False), 1002),                        # fragmented control
        (build_frame(0x1, b"\xff\xfe"), 1007),                            # not UTF-8
        (build_frame(0x1, b"A" * 10, declared_len=5000), 1009),           # > 4096
        (build_frame(0x1, b"A" * 4097), 1009),                            # > 4096
        (build_frame(0x2, b"bin"), 1003),                                 # binary
    ]
    for frame, code in cases:
        s = raw_handshake(app)
        s.sendall(frame)
        assert read_close_code(s) == code, (hex(code),)
        s.close()


def test_1009_without_waiting(app: App) -> None:
    """Oversized message: close arrives before the rest of the payload."""
    s = raw_handshake(app)
    s.sendall(build_frame(0x1, b"A" * 8, declared_len=100000))
    t0 = time.time()
    code = read_close_code(s, budget=3)
    assert code == 1009
    assert time.time() - t0 < 3
    s.close()


def test_ping_pong_close_handshake(app: App) -> None:
    s = raw_handshake(app)
    s.settimeout(10)
    # consume hello
    opcode, payload, _ = read_frame(s)
    assert opcode == 0x1
    # ping is answered with the same payload
    s.sendall(build_frame(0x9, b"echo-me"))
    while True:
        opcode, payload, _ = read_frame(s)
        if opcode == 0xA:
            break
        assert opcode == 0x1  # (server keepalive pings may interleave)
    assert payload == b"echo-me"
    # close is answered with a close
    s.sendall(build_frame(0x8, struct.pack(">H", 1000) + b"bye"))
    opcode, payload, _ = read_frame(s)
    assert opcode == 0x8
    assert struct.unpack(">H", payload[:2])[0] == 1000
    # then the connection ends
    assert s.recv(1) == b""
    s.close()


def test_fragmented_message_with_control_between(app: App) -> None:
    s = raw_handshake(app)
    s.settimeout(10)
    read_frame(s)  # hello
    s.sendall(build_frame(0x1, b'{"sub"', fin=False))
    s.sendall(build_frame(0x9, b"p"))
    s.sendall(build_frame(0x0, b': "frag"}', fin=True))
    saw_pong = False
    while True:
        opcode, payload, _ = read_frame(s)
        if opcode == 0xA and payload == b"p":
            saw_pong = True
            continue
        if opcode == 0x1:
            obj = json.loads(payload)
            assert obj == {"sub": "frag", "last": 0}
            break
    assert saw_pong
    s.close()


def test_server_pings_every_3s(app: App) -> None:
    s = raw_handshake(app)
    s.settimeout(5)
    read_frame(s)  # hello
    first_ping = None
    start = time.time()
    while time.time() - start < 4:
        opcode, _payload, _ = read_frame(s)
        if opcode == 0x9:
            first_ping = time.time() - start
            break
    assert first_ping is not None and first_ping <= 3.2
    s.close()


def test_idle_client_closed(app: App) -> None:
    """A client that sends nothing (auto-pong off) is closed ~10-13 s."""
    s = raw_handshake(app)
    s.settimeout(15)
    # read and drop server pings, never answer
    t0 = time.time()
    closed = False
    while True:
        try:
            opcode, payload, _ = read_frame(s)
        except (socket.timeout, EOFError):
            break
        if opcode == 0x8:
            assert 10 <= time.time() - t0 <= 14
            assert struct.unpack(">H", payload[:2])[0] == 1011
            closed = True
            break
    assert closed
    s.close()


# ------------------------------------------------------------------- rules


def scan_close_code(buf: bytes) -> int | None:
    """Parse server frames from buf; return first close code seen."""
    i = 0
    while i + 2 <= len(buf):
        b0, b1 = buf[i], buf[i + 1]
        assert not (b1 & 0x80)
        ln = b1 & 0x7F
        j = i + 2
        if ln == 126:
            ln = struct.unpack(">H", buf[j:j + 2])[0]
            j += 2
        elif ln == 127:
            ln = struct.unpack(">Q", buf[j:j + 8])[0]
            j += 8
        if i + 2 + ln > len(buf):
            break
        if (b0 & 0x0F) == 0x8:
            return struct.unpack(">H", buf[j:j + 2])[0]
        i = j + ln
    return None


def test_slow_client_shed_1013(app: App) -> None:
    """A client that stops reading is closed with 1013 (or the connection
    is broken) once > 1000 msgs / 1 MiB pile up."""
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    s.connect(("127.0.0.1", app.port))
    key = base64.b64encode(os.urandom(16)).decode()
    s.sendall(
        (
            "GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\n"
            f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode()
    )
    head = b""
    while b"\r\n\r\n" not in head:
        head += s.recv(4096)
    assert b"101" in head.split(b"\r\n", 1)[0]
    send_json(s, {"sub": "t"})
    N = 1100
    # 8 KB payloads: the burst exceeds kernel buffering with the client not
    # reading, so the server-side queue really piles up.
    with ThreadPoolExecutor(32) as ex:
        list(ex.map(lambda _i: publish(app, "t", "x" * 8192), range(N)))
    s.settimeout(8)
    buf = b""
    code = None
    while code is None:
        try:
            chunk = s.recv(65536)
        except (ConnectionResetError, TimeoutError, socket.timeout, OSError):
            break
        if not chunk:
            break
        buf += chunk
        code = scan_close_code(buf)
    assert code == 1013
    status, obj = http(app, "GET", "/stats")
    assert obj["dropped"] >= 1
    s.close()


def sock_txq(local_port: int, remote_port: int) -> int | None:
    """tx_queue (bytes queued in the kernel send buffer) of the server
    socket facing remote_port."""
    for f in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(f) as fh:
                for line in fh.readlines()[1:]:
                    p = line.split()
                    lp = int(p[1].split(":")[1], 16)
                    rp = int(p[2].split(":")[1], 16)
                    if lp == local_port and rp == remote_port:
                        return int(p[4].split(":")[0], 16)
        except FileNotFoundError:
            pass
    return None




def non_reading_client(app: App) -> socket.socket:
    """Raw WS client with a 4 KB receive buffer, subscribed to 't',
    having read hello + sub ack; reads nothing afterwards."""
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    s.connect(("127.0.0.1", app.port))
    key = base64.b64encode(os.urandom(16)).decode()
    s.sendall(
        (
            "GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\n"
            f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode()
    )
    head = b""
    while b"\r\n\r\n" not in head:
        chunk = s.recv(4096)
        assert chunk, "server closed during handshake"
        head += chunk
    assert b"101" in head.split(b"\r\n", 1)[0]
    send_json(s, {"sub": "t"})
    s.settimeout(3)
    with contextlib.suppress(OSError):
        s.recv(65536)  # hello + sub ack
    s.settimeout(None)
    return s


def scan_ns(buf: bytes) -> list[int]:
    """Server text frames in buf -> the message n values, in order."""
    ns: list[int] = []
    i = 0
    while i + 2 <= len(buf):
        b0, b1 = buf[i], buf[i + 1]
        ln = b1 & 0x7F
        j = i + 2
        if ln == 126:
            ln = struct.unpack(">H", buf[j:j + 2])[0]
            j += 2
        elif ln == 127:
            ln = struct.unpack(">Q", buf[j:j + 8])[0]
            j += 8
        if j + ln > len(buf):
            break
        if (b0 & 0x0F) == 0x1:
            try:
                obj = json.loads(buf[j:j + ln])
            except Exception:
                obj = {}
            if isinstance(obj, dict) and "n" in obj:
                ns.append(obj["n"])
        i = j + ln
    return ns


def test_slow_by_count_is_closed(app: App) -> None:
    """200-byte messages pile up behind a client that does not read.
    Prefill in batches of 25 until the kernel send queue stops growing:
    dropped must still be 0. Then 1500 more (300 KB, under the byte
    limit): within 3 s dropped must be 1, and what the client read is a
    gap-free prefix."""
    s = non_reading_client(app)
    cli_port = s.getsockname()[1]

    prev = -1
    batches = 0
    msg = "x" * 200
    t0 = time.time()
    while True:
        for _ in range(25):
            publish(app, "t", msg)
        batches += 1
        q = sock_txq(app.port, cli_port)
        if q is not None and q == prev:
            break
        prev = q
        assert time.time() - t0 < 90, f"prefill never saturates (txq={q})"
    status, obj = http(app, "GET", "/stats")
    assert obj["dropped"] == 0, f"dropped not 0 after prefill: {obj}"

    t1 = time.time()
    for _ in range(1500):
        publish(app, "t", msg)
    dropped = 0
    while time.time() - t1 < 3:
        status, obj = http(app, "GET", "/stats")
        dropped = obj["dropped"]
        if dropped == 1:
            break
        time.sleep(0.05)
    assert dropped == 1, "never closed"

    s.settimeout(5)
    data = b""
    try:
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
    except (ConnectionResetError, TimeoutError, socket.timeout, OSError):
        pass
    ns = scan_ns(data)
    assert ns == list(range(1, len(ns) + 1)), f"not a gap-free prefix: {ns[:10]}"
    s.close()


def test_burst_500x1k_survives(app: App) -> None:
    async def go() -> None:
        ws = await ws_connect(app)
        async with ws:
            await ws.send(json.dumps({"sub": "t"}))
            await asyncio.wait_for(ws.recv(), 5)
            N = 500
            await asyncio.gather(
                *[asyncio.to_thread(publish, app, "t", "x" * 1024)
                  for _ in range(N)]
            )
            ns = []
            for _ in range(N):
                ns.append(json.loads(await asyncio.wait_for(ws.recv(), 15))["n"])
            assert ns == list(range(1, N + 1))
            # still open
            publish(app, "t", "after")
            assert json.loads(await asyncio.wait_for(ws.recv(), 5))["n"] == N + 1
    asyncio.run(go())


def test_slow_clients_do_not_delay_others(app: App) -> None:
    async def go() -> None:
        slow = [await ws_connect(app) for _ in range(100)]
        async with contextlib.AsyncExitStack() as stack:
            for ws in slow:
                stack.enter_async_context(ws)
                await ws.send(json.dumps({"sub": "t"}))
            fast = await ws_connect(app)
            stack.enter_async_context(fast)
            await fast.send(json.dumps({"sub": "t"}))
            await asyncio.wait_for(fast.recv(), 5)
            t0 = time.time()
            publish(app, "t", "go")
            msg = json.loads(await asyncio.wait_for(fast.recv(), 0.5))
            assert msg["data"] == "go"
            assert time.time() - t0 < 0.5
        for ws in slow:
            await ws.close()
    asyncio.run(go())


def test_sigterm_closes_ws_1001(app: App) -> None:
    async def go() -> None:
        ws = await ws_connect(app)
        async with ws:
            app.proc.send_signal(signal.SIGTERM)
            with pytest.raises(websockets.ConnectionClosed) as e:
                while True:
                    await asyncio.wait_for(ws.recv(), 3)
            assert e.value.rcvd is not None
            assert e.value.rcvd.code == 1001
    asyncio.run(go())
    rc = app.proc.wait(3)
    assert rc == 0


def test_stalled_http_request_dropped(app: App) -> None:
    s = socket.create_connection(("127.0.0.1", app.port), 5)
    s.sendall(b"POST /publish HTTP/1.1\r\nHost: x\r\nContent-Length: 99\r\n")
    s.settimeout(12)
    t0 = time.time()
    assert s.recv(10) == b""  # server closes it
    assert 8 < time.time() - t0 <= 12
    s.close()


def test_stalled_upgrade_dropped(app: App) -> None:
    s = socket.create_connection(("127.0.0.1", app.port), 5)
    s.sendall(b"GET /ws HTTP/1.1\r\nHost: x\r\n")
    s.settimeout(12)
    t0 = time.time()
    assert s.recv(10) == b""
    assert 8 < time.time() - t0 <= 12
    s.close()
