"""Replica of the hidden `slow_by_count_is_closed` test, as described:
- non-reading client with SO_RCVBUF 4096 subscribed to topic t
- publish 200-byte messages in batches of 25 until the kernel send queue
  (tx_queue in /proc/net/tcp) stops growing; dropped must be 0
- publish 1500 more 200-byte messages; within 3 s dropped must be 1
- what the client reads must be a gap-free prefix of n=1..
"""
from __future__ import annotations

import base64
import json
import os
import socket
import struct
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(HERE, "..", "fanout-py", "app.py")


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def publish(port: int, topic: str, data: str) -> int:
    body = json.dumps({"topic": topic, "data": data}).encode()
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/publish", data=body,
        headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read())["n"]


def stats(port: int) -> dict:
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/stats", timeout=5) as r:
        return json.loads(r.read())


def sendq(port: int) -> int:
    """Sum tx_queue (kernel send queue bytes) of sockets on local port."""
    total = 0
    with open("/proc/net/tcp") as f:
        next(f)
        for line in f:
            parts = line.split()
            lip, lport = parts[1].split(":")
            if int(lport, 16) == port:
                txrx = parts[3].split(":")
                total += int(txrx[0], 16)
    return total


def build_frame(opcode: int, payload: bytes, mask_key: bytes = b"\x37\xfa\x21\x3d") -> bytes:
    out = bytearray([0x80 | opcode])
    n = len(payload)
    if n < 126:
        out.append(0x80 | n)
    elif n < 65536:
        out.append(0x80 | 126)
        out += struct.pack(">H", n)
    else:
        out.append(0x80 | 127)
        out += struct.pack(">Q", n)
    out += mask_key
    out += bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    return bytes(out)


def main() -> None:
    port = free_port()
    log = open("/tmp/repro-slow.log", "wb")
    proc = subprocess.Popen(
        [sys.executable, APP], env={**os.environ, "PORT": str(port)},
        stdout=log, stderr=log)
    deadline = time.time() + 10
    while True:
        try:
            s = socket.create_connection(("127.0.0.1", port), 0.5)
            s.close()
            break
        except OSError:
            if time.time() > deadline:
                raise
            time.sleep(0.05)

    try:
        # client: small rcvbuf, never reads after handshake
        c = socket.socket()
        c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        c.connect(("127.0.0.1", port))
        key = base64.b64encode(os.urandom(16)).decode()
        c.sendall((
            "GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\n"
            f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n").encode())
        c.settimeout(10)
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = c.recv(4096)
            assert chunk, "closed during handshake"
            head += chunk
        assert b"101" in head.split(b"\r\n", 1)[0]
        c.sendall(build_frame(0x1, json.dumps({"sub": "t"}).encode()))

        # phase 1: 200-byte msgs, batches of 25, until send-Q stops growing
        prev = -1
        still = 0
        published = 0
        t0 = time.time()
        while published < 20000:
            for _ in range(25):
                publish(port, "t", "x" * 200)
                published += 1
            q = sendq(port)
            if q <= prev:
                still += 1
                if still >= 2:
                    break
            else:
                still = 0
            prev = q
        print(f"phase1: published={published} sendQ={sendq(port)} "
              f"t={time.time()-t0:.2f}s")
        d0 = stats(port)["dropped"]
        print(f"phase1 dropped={d0} (want 0)")

        # phase 2: 1500 more, dropped must become 1 within 3 s
        t1 = time.time()
        closed_at = None
        for i in range(1500):
            publish(port, "t", "x" * 200)
            if (i + 1) % 25 == 0 and stats(port)["dropped"] >= 1:
                closed_at = time.time()
                break
        if closed_at is None:
            closed_at = None
            while time.time() - t1 < 3:
                if stats(port)["dropped"] >= 1:
                    closed_at = time.time()
                    break
                time.sleep(0.05)
        d1 = stats(port)
        print(f"phase2 dropped={d1['dropped']} closed_at={closed_at and closed_at - t1:.2f}s "
              f"sendQ={sendq(port)}")

        # client reads: gap-free prefix?
        c.settimeout(3)
        buf = b""
        while True:
            try:
                chunk = c.recv(65536)
            except OSError:
                break
            if not chunk:
                break
            buf += chunk
        # parse WS frames: any bytes that arrived with the 101 head, then buf
        head_rest = head.split(b"\r\n\r\n", 1)[1]
        buf = head_rest + buf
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
            op = b0 & 0x0F
            if op == 0x1:
                try:
                    obj = json.loads(buf[j:j + ln])
                except Exception:
                    obj = None
                if isinstance(obj, dict) and "n" in obj:
                    ns.append(obj["n"])
            elif op == 0x8:
                print("client saw close:", struct.unpack(">H", buf[j:j+2])[0] if ln >= 2 else None)
            i = j + ln
        gapfree = ns == list(range(1, len(ns) + 1))
        print(f"client read {len(ns)} messages, gapfree={gapfree}")
        ok = (d0 == 0 and d1["dropped"] >= 1 and closed_at is not None
              and closed_at - t1 <= 3 and gapfree)
        print("RESULT:", "PASS" if ok else "FAIL")
        c.close()
    finally:
        proc.terminate()
        proc.wait(5)
        log.close()


if __name__ == "__main__":
    main()
