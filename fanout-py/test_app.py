"""Tests for the fan-out service. Stdlib only: raw socket HTTP + WebSocket client."""

from __future__ import annotations

import base64
import http.client
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from typing import Any

import pytest

APP_DIR = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(APP_DIR, "app.py")


# ---------------------------------------------------------------- helpers

def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def start_server(port: int) -> subprocess.Popen[bytes]:
    env = dict(os.environ)
    env["PORT"] = str(port)
    proc = subprocess.Popen(
        [sys.executable, APP], cwd=APP_DIR, env=env,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError("server exited early with %s" % proc.returncode)
        try:
            s = socket.create_connection(("127.0.0.1", port), 0.5)
            s.close()
            return proc
        except OSError:
            time.sleep(0.05)
    proc.kill()
    raise RuntimeError("server did not start listening")


class WsClosed(Exception):
    def __init__(self, code: int) -> None:
        super().__init__(f"closed {code}")
        self.code = code


OP_CONT, OP_TEXT, OP_BINARY, OP_CLOSE, OP_PING, OP_PONG = 0x0, 0x1, 0x2, 0x8, 0x9, 0xA


class RawWS:
    """Minimal RFC 6455 client over a raw socket."""

    def __init__(self, port: int, path: str = "/ws", handshake: bool = True,
                 rcvbuf: int | None = None) -> None:
        self.sock = socket.socket()
        if rcvbuf is not None:
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
        self.sock.connect(("127.0.0.1", port))
        self.sock.settimeout(10)
        self.handshake_ok = False
        self.resp_status = 0
        if handshake:
            key = base64.b64encode(os.urandom(16)).decode()
            req = (
                f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                f"Upgrade: websocket\r\nConnection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
            ).encode()
            self.send(req)
            head = self._read_until_headers()
            self.resp_status = int(head.split(b" ", 2)[1])
            self.handshake_ok = self.resp_status == 101

    def _read_until_headers(self) -> bytes:
        buf = b""
        while not buf.endswith(b"\r\n\r\n"):
            c = self.sock.recv(1)
            if not c:
                break
            buf += c
        return buf

    def _read(self, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            c = self.sock.recv(n - len(buf))
            if not c:
                raise ConnectionError("connection closed")
            buf += c
        return buf

    def send(self, data: bytes) -> None:
        self.sock.sendall(data)

    @staticmethod
    def _head(fin: bool, opcode: int, ln: int, rsv: int, masked: bool) -> bytes:
        b0 = (0x80 if fin else 0) | (rsv << 4) | opcode
        b1 = (0x80 if masked else 0) | (ln if ln < 126 else (126 if ln < (1 << 16) else 127))
        if ln < 126:
            return bytes([b0, b1])
        if ln < (1 << 16):
            return bytes([b0, b1]) + ln.to_bytes(2, "big")
        return bytes([b0, b1]) + ln.to_bytes(8, "big")

    def frame(self, opcode: int, payload: bytes = b"", fin: bool = True,
              mask: bool = True, rsv: int = 0, key: bytes = b"\x11\x22\x33\x44") -> bytes:
        head = self._head(fin, opcode, len(payload), rsv, mask)
        if mask:
            masked = bytes(p ^ key[i % 4] for i, p in enumerate(payload))
            return head + key + masked
        return head + payload

    def frame_head(self, opcode: int, ln: int, fin: bool = True,
                   key: bytes = b"\x11\x22\x33\x44") -> bytes:
        """Header only (no payload): for testing 1009 'without waiting'."""
        return self._head(fin, opcode, ln, 0, True) + key

    def send_json(self, obj: Any) -> None:
        self.send(self.frame(OP_TEXT, json.dumps(obj).encode()))

    def recv_frame(self, timeout: float = 5.0) -> tuple[bool, int, bytes]:
        self.sock.settimeout(timeout)
        h = self._read(2)
        b0, b1 = h[0], h[1]
        fin = (b0 >> 7) == 1
        opcode = b0 & 0x0F
        ln = b1 & 0x7F
        if ln == 126:
            ln = int.from_bytes(self._read(2), "big")
        elif ln == 127:
            ln = int.from_bytes(self._read(8), "big")
        payload = self._read(ln) if ln else b""
        return fin, opcode, payload

    def pong(self, payload: bytes) -> None:
        self.send(self.frame(OP_PONG, payload))

    def recv_json(self, timeout: float = 5.0) -> Any:
        """Next server text message; transparently answers server pings."""
        end = time.monotonic() + timeout
        while True:
            fin, op, payload = self.recv_frame(max(0.05, end - time.monotonic()))
            if op == OP_PING:
                self.pong(payload)
                continue
            if op == OP_PONG:
                continue
            if op == OP_CLOSE:
                code = struct.unpack(">H", payload[:2])[0] if len(payload) >= 2 else 1005
                raise WsClosed(code)
            if op == OP_TEXT:
                return json.loads(payload.decode("utf-8"))
            raise AssertionError(f"unexpected opcode {op:#x}")

    def wait_close(self, timeout: float = 15.0) -> int:
        """Read frames (ignoring pings) until a close frame; return its code."""
        end = time.monotonic() + timeout
        while True:
            fin, op, payload = self.recv_frame(max(0.05, end - time.monotonic()))
            if op == OP_PING:
                continue
            if op == OP_CLOSE:
                return struct.unpack(">H", payload[:2])[0] if len(payload) >= 2 else 1005

    def close(self) -> None:
        try:
            self.sock.close()
        except Exception:
            pass


def http_req(port: int, method: str, path: str, body: Any = None) -> tuple[int, Any]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        data: bytes | None
        headers: dict[str, str] = {}
        if isinstance(body, (dict, list)):
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        elif isinstance(body, (bytes, str)):
            data = body.encode() if isinstance(body, str) else body
            headers["Content-Type"] = "application/json"
        else:
            data = None
        conn.request(method, path, body=data, headers=headers)
        r = conn.getresponse()
        payload = r.read()
        try:
            return r.status, json.loads(payload)
        except Exception:
            return r.status, None
    finally:
        conn.close()


def publish(port: int, topic: str, data: str) -> int:
    status, obj = http_req(port, "POST", "/publish", {"topic": topic, "data": data})
    assert status == 200, f"publish failed: {status} {obj}"
    return int(obj["n"])


def stats(port: int) -> dict[str, int]:
    status, obj = http_req(port, "GET", "/stats")
    assert status == 200
    return obj


def hello(ws: RawWS) -> str:
    msg = ws.recv_json(timeout=10)
    assert isinstance(msg, dict) and "hello" in msg, f"no hello: {msg}"
    assert isinstance(msg["hello"], str) and msg["hello"]
    return msg["hello"]


# ---------------------------------------------------------------- fixtures

_server: subprocess.Popen[bytes] | None = None
_server_port = 0


def _get_server() -> int:
    global _server, _server_port
    if _server is None:
        _server_port = free_port()
        _server = start_server(_server_port)
    return _server_port


@pytest.fixture(scope="session")
def port() -> int:
    p = _get_server()
    yield p
    if _server is not None:
        try:
            _server.send_signal(signal.SIGTERM)
            _server.wait(timeout=5)
        except Exception:
            _server.kill()


@pytest.fixture()
def ws(port: int):
    c = RawWS(port)
    assert c.handshake_ok
    hello(c)
    yield c
    c.close()


# ---------------------------------------------------------------- HTTP tests

def test_stats_shape(port: int) -> None:
    status, obj = http_req(port, "GET", "/stats")
    assert status == 200
    assert isinstance(obj["clients"], int) and isinstance(obj["dropped"], int)


def test_publish_and_numbering(port: int) -> None:
    t = "num.test"
    assert publish(port, t, "") == 1
    assert publish(port, t, "x") == 2
    other = "num.other"
    assert publish(port, other, "y") == 1
    assert publish(port, t, "z") == 3


def test_publish_413(port: int) -> None:
    status, _ = http_req(port, "POST", "/publish", {"topic": "big", "data": "x" * 16385})
    assert status == 413
    status, _ = http_req(port, "POST", "/publish", {"topic": "big", "data": "x" * 16384})
    assert status == 200


def test_publish_malformed(port: int) -> None:
    assert http_req(port, "POST", "/publish", b"not json")[0] == 400
    assert http_req(port, "POST", "/publish", b"")[0] == 400
    assert http_req(port, "POST", "/publish", [1, 2])[0] == 400
    assert http_req(port, "POST", "/publish", {"topic": "ok", "data": "x", "extra": 1})[0] == 400
    assert http_req(port, "POST", "/publish", {"topic": "ok"})[0] == 400
    assert http_req(port, "POST", "/publish", {"topic": "OK", "data": "x"})[0] == 400
    assert http_req(port, "POST", "/publish", {"topic": "", "data": "x"})[0] == 400
    assert http_req(port, "POST", "/publish", {"topic": "a" * 61, "data": "x"})[0] == 400
    assert http_req(port, "POST", "/publish", {"topic": "a_b", "data": "x"})[0] == 400
    assert http_req(port, "POST", "/publish", {"topic": "ok", "data": 5})[0] == 400


def test_http_404_405(port: int) -> None:
    assert http_req(port, "GET", "/nope")[0] == 404
    assert http_req(port, "POST", "/stats")[0] == 405
    assert http_req(port, "GET", "/publish")[0] == 405
    assert http_req(port, "DELETE", "/nope")[0] == 404
    assert http_req(port, "POST", "/ws")[0] == 405


def test_ws_bad_upgrade_is_400(port: int) -> None:
    assert http_req(port, "GET", "/ws")[0] == 400


# ---------------------------------------------------------------- WS basics

def test_hello_unique_per_process(port: int) -> None:
    a = RawWS(port)
    b = RawWS(port)
    try:
        assert hello(a) == hello(b)
    finally:
        a.close()
        b.close()


def test_sub_delivery_once_in_order(port: int) -> None:
    t = "del.test"
    ws = RawWS(port)
    try:
        hello(ws)
        ws.send_json({"sub": t})
        assert ws.recv_json() == {"sub": t, "last": 0}
        publish(port, t, "a")
        publish(port, t, "b")
        m1 = ws.recv_json()
        m2 = ws.recv_json()
        assert m1 == {"topic": t, "n": 1, "data": "a"}
        assert m2 == {"topic": t, "n": 2, "data": "b"}
    finally:
        ws.close()


def test_sub_after_existing_messages(port: int) -> None:
    t = "late.test"
    publish(port, t, "old1")
    publish(port, t, "old2")
    ws = RawWS(port)
    try:
        hello(ws)
        ws.send_json({"sub": t})
        ack = ws.recv_json()
        assert ack["sub"] == t
        # last equals the highest number published so far; nothing older follows
        assert ack["last"] >= 2
        # now a fresh publish must arrive exactly once
        nn = publish(port, t, "new")
        m = ws.recv_json()
        assert m == {"topic": t, "n": nn, "data": "new"}
    finally:
        ws.close()


def test_resub_no_duplicates(port: int) -> None:
    t = "resub.test"
    ws = RawWS(port)
    try:
        hello(ws)
        ws.send_json({"sub": t})
        assert ws.recv_json()["last"] == stats_last(port, t)
        publish(port, t, "one")
        assert ws.recv_json()["n"] >= 1
        ws.send_json({"sub": t})
        ack = ws.recv_json()
        assert ack["sub"] == t
        # exactly the messages above the acked last follow: send one more
        nn = publish(port, t, "two")
        m = ws.recv_json()
        assert m["n"] == nn and m["data"] == "two"
    finally:
        ws.close()


def stats_last(port: int, topic: str) -> int:
    # subscribe from a throwaway client to learn the current high-water for a topic
    ws = RawWS(port)
    try:
        hello(ws)
        ws.send_json({"sub": topic})
        return int(ws.recv_json()["last"])
    finally:
        ws.close()


def test_unsub_stops(port: int) -> None:
    t = "unsub.test"
    ws = RawWS(port)
    try:
        hello(ws)
        ws.send_json({"sub": t})
        ws.recv_json()
        ws.send_json({"unsub": t})
        assert ws.recv_json() == {"unsub": t}
        ws.send_json({"unsub": "never-subbed"})  # also answered
        assert ws.recv_json() == {"unsub": "never-subbed"}
        publish(port, t, "after")
        ws.send_json({"sub": "ping.probe"})
        assert ws.recv_json()["sub"] == "ping.probe"  # next thing on the wire is the probe ack
    finally:
        ws.close()


def test_200_topics_then_1008(port: int) -> None:
    ws = RawWS(port)
    try:
        hello(ws)
        for i in range(200):
            ws.send_json({"sub": f"t{i}"})
            assert ws.recv_json()["sub"] == f"t{i}"
        ws.send_json({"sub": "t200"})
        assert ws.wait_close(10) == 1008
    finally:
        ws.close()


def test_malformed_json_1008(port: int) -> None:
    ws = RawWS(port)
    try:
        hello(ws)
        ws.send(ws.frame(OP_TEXT, b"{not json"))
        assert ws.wait_close(10) == 1008
    finally:
        ws.close()


def test_unknown_key_1008(port: int) -> None:
    ws = RawWS(port)
    try:
        hello(ws)
        ws.send(ws.frame(OP_TEXT, b'{"sub": "a", "x": 1}'))
        assert ws.wait_close(10) == 1008
    finally:
        ws.close()


# ---------------------------------------------------------------- slow clients

def test_slow_client_closed_1013_others_fine(port: int) -> None:
    t = "slow.test"
    N = 6500
    # tiny receive buffer so the unread client really creates TCP backpressure
    slow = RawWS(port, rcvbuf=4096)
    fast = RawWS(port)
    try:
        hello(slow)
        hello(fast)
        slow.send_json({"sub": t})
        slow.recv_json()
        fast.send_json({"sub": t})
        fast.recv_json()
        slow.sock.settimeout(None)  # stop reading from `slow`

        got_fast: list[int] = []
        done = threading.Event()

        def reader() -> None:
            try:
                while not done.is_set():
                    m = fast.recv_json(timeout=10)
                    if isinstance(m, dict) and m.get("topic") == t:
                        got_fast.append(m["n"])
                        if len(got_fast) >= N:
                            return
            except Exception:
                pass

        th = threading.Thread(target=reader, daemon=True)
        th.start()
        dropped_before = stats(port)["dropped"]
        # 6.5 MB total: exceeds kernel socket buffers, so real backpressure builds
        for i in range(N):
            publish(port, t, "x" * 1024)
        deadline = time.monotonic() + 5.0
        while len(got_fast) < N and time.monotonic() < deadline:
            time.sleep(0.05)
        done.set()
        th.join(timeout=2)
        assert got_fast == list(range(1, N + 1)), "fast client missed messages"
        # the unread slow connection now drains and reveals its close code
        assert slow.wait_close(5) == 1013
        after = stats(port)
        assert after["dropped"] >= dropped_before + 1
    finally:
        slow.close()
        fast.close()
        time.sleep(0.2)


def test_burst_500_survives(port: int) -> None:
    t = "burst.test"
    ws = RawWS(port)
    try:
        hello(ws)
        ws.send_json({"sub": t})
        ws.recv_json()
        dropped_before = stats(port)["dropped"]
        for i in range(500):
            publish(port, t, "y" * 1024)
        for i in range(500):
            m = ws.recv_json(timeout=10)
            assert m["topic"] == t and m["n"] >= 1
        assert stats(port)["dropped"] == dropped_before
        ws.send_json({"sub": "burst.probe"})
        assert ws.recv_json()["sub"] == "burst.probe"
    finally:
        ws.close()


# ---------------------------------------------------------------- protocol

def test_unmasked_frame_1002(port: int) -> None:
    ws = RawWS(port)
    try:
        hello(ws)
        ws.send(ws.frame(OP_TEXT, b'{"sub":"a"}', mask=False))
        assert ws.wait_close(10) == 1002
    finally:
        ws.close()


def test_reserved_bits_1002(port: int) -> None:
    ws = RawWS(port)
    try:
        hello(ws)
        ws.send(ws.frame(OP_TEXT, b'{"sub":"a"}', rsv=1))
        assert ws.wait_close(10) == 1002
    finally:
        ws.close()


def test_unknown_opcode_1002(port: int) -> None:
    ws = RawWS(port)
    try:
        hello(ws)
        ws.send(ws.frame(0x3, b"x"))
        assert ws.wait_close(10) == 1002
    finally:
        ws.close()


def test_control_too_big_or_fragmented_1002(port: int) -> None:
    ws = RawWS(port)
    try:
        hello(ws)
        ws.send(ws.frame(OP_PING, b"z" * 200))
        assert ws.wait_close(10) == 1002
    finally:
        ws.close()
    ws2 = RawWS(port)
    try:
        hello(ws2)
        ws2.send(ws2.frame(OP_PING, b"z", fin=False))
        assert ws2.wait_close(10) == 1002
    finally:
        ws2.close()


def test_binary_1003(port: int) -> None:
    ws = RawWS(port)
    try:
        hello(ws)
        ws.send(ws.frame(OP_BINARY, b"bin"))
        assert ws.wait_close(10) == 1003
    finally:
        ws.close()


def test_bad_utf8_1007(port: int) -> None:
    ws = RawWS(port)
    try:
        hello(ws)
        ws.send(ws.frame(OP_TEXT, b'{"sub": "\xff\xfe"}'))
        assert ws.wait_close(10) == 1007
    finally:
        ws.close()


def test_oversized_1009_without_payload(port: int) -> None:
    ws = RawWS(port)
    try:
        hello(ws)
        # send only the frame header claiming 5000 bytes; server must not wait
        ws.send(ws.frame_head(OP_TEXT, 5000))
        assert ws.wait_close(10) == 1009
    finally:
        ws.close()


def test_ping_pong_echo(port: int) -> None:
    ws = RawWS(port)
    try:
        hello(ws)
        ws.send(ws.frame(OP_PING, b"hi"))
        end = time.monotonic() + 5
        while time.monotonic() < end:
            fin, op, payload = ws.recv_frame(5)
            if op == OP_PING:
                ws.pong(payload)
                continue
            if op == OP_PONG:
                assert payload == b"hi"
                return
        pytest.fail("no pong")
    finally:
        ws.close()


def test_close_echo_and_end(port: int) -> None:
    ws = RawWS(port)
    try:
        hello(ws)
        ws.send(ws.frame(OP_CLOSE, struct.pack(">H", 1000)))
        assert ws.wait_close(10) == 1000
    finally:
        ws.close()


def test_fragmented_with_control_between(port: int) -> None:
    ws = RawWS(port)
    try:
        hello(ws)
        payload = b'{"sub": "frag.test"}'
        ws.send(ws.frame(OP_TEXT, payload[:8], fin=False))
        ws.send(ws.frame(OP_PING, b"p"))
        got_pong = False
        # drain any pong/ping before the ack, then finish the message
        ws.send(ws.frame(OP_CONT, payload[8:], fin=True))
        end = time.monotonic() + 5
        while time.monotonic() < end:
            fin, op, pl = ws.recv_frame(5)
            if op == OP_PING:
                ws.pong(pl)
                continue
            if op == OP_PONG:
                got_pong = True
                continue
            if op == OP_TEXT:
                assert json.loads(pl) == {"sub": "frag.test", "last": 0}
                assert got_pong
                return
        pytest.fail("fragmented message not processed")
    finally:
        ws.close()


def test_broken_fragmentation_1002(port: int) -> None:
    ws = RawWS(port)
    try:
        hello(ws)
        ws.send(ws.frame(OP_CONT, b"x"))  # continuation without start
        assert ws.wait_close(10) == 1002
    finally:
        ws.close()
    ws2 = RawWS(port)
    try:
        hello(ws2)
        ws2.send(ws2.frame(OP_TEXT, b"aa", fin=False))
        ws2.send(ws2.frame(OP_TEXT, b"bb", fin=True))  # new data frame mid-fragment
        assert ws2.wait_close(10) == 1002
    finally:
        ws2.close()


# ---------------------------------------------------------------- SIGTERM

def test_sigterm_closes_1001_exit_0() -> None:
    p1 = free_port()
    proc = start_server(p1)
    ws = RawWS(p1)
    try:
        h = hello(ws)
        proc.send_signal(signal.SIGTERM)
        assert ws.wait_close(3) == 1001
        rc = proc.wait(timeout=3)
        assert rc == 0
    finally:
        ws.close()
        if proc.poll() is None:
            proc.kill()
    # a new process must use a different epoch
    p2 = free_port()
    proc2 = start_server(p2)
    try:
        ws2 = RawWS(p2)
        try:
            assert hello(ws2) != h
        finally:
            ws2.close()
    finally:
        proc2.send_signal(signal.SIGTERM)
        try:
            proc2.wait(timeout=3)
        except Exception:
            proc2.kill()


# ---------------------------------------------------------------- idle ping

def test_idle_client_closed_after_10s(port: int) -> None:
    ws = RawWS(port)
    try:
        hello(ws)
        # do not answer pings: closed within 13 s of last activity
        t0 = time.monotonic()
        code = ws.wait_close(13)
        assert code in (1000, 1001, 1008)
        assert 9.5 <= time.monotonic() - t0 <= 13.0
    finally:
        ws.close()
        time.sleep(0.2)
