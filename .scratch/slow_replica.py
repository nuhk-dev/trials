"""Replica of hidden test slow_by_count_is_closed.

- non-reading client with 4 KB SO_RCVBUF subscribed to t
- publish 200-byte messages in batches of 25 until the kernel send queue
  (tx_queue from /proc/net/tcp) stops growing; dropped must be 0 then
- publish 1500 more 200-byte messages; within 3 s dropped must be 1
- what the client reads must be a gap-free prefix
"""
import base64
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import time
import urllib.request
import urllib.error

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(HERE, "..", "fanout-py", "app.py")


def http(method, port, path, body=None):
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}", data=body, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def publish(port, topic, data):
    st, obj = http("POST", port, "/publish",
                   json.dumps({"topic": topic, "data": data}).encode())
    assert st == 200, (st, obj)
    return obj["n"]


def stats(port):
    return http("GET", port, "/stats")[1]


def build_frame(opcode, payload, mask_key=b"\x37\xfa\x21\x3d"):
    b0 = 0x80 | opcode
    out = bytearray([b0])
    ln = len(payload)
    if ln < 126:
        out.append(0x80 | ln)
    elif ln < 65536:
        out.append(0x80 | 126)
        out += struct.pack(">H", ln)
    else:
        out.append(0x80 | 127)
        out += struct.pack(">Q", ln)
    out += mask_key
    out += bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    return bytes(out)


def sock_txq(local_port, remote_port):
    """tx_queue of the server socket (bytes in kernel send buffer)."""
    for f in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(f) as fh:
                for line in fh.readlines()[1:]:
                    p = line.split()
                    la, ra = p[1], p[2]
                    lp = int(la.split(":")[1], 16)
                    rp = int(ra.split(":")[1], 16)
                    if lp == local_port and rp == remote_port:
                        return int(p[4], 16)
        except FileNotFoundError:
            pass
    return None


def main():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()

    log = open(os.path.join(HERE, "app.log"), "wb")
    proc = subprocess.Popen(
        [sys.executable, APP],
        env={**os.environ, "PORT": str(port)}, stdout=log, stderr=log)
    deadline = time.time() + 10
    while True:
        try:
            c = socket.create_connection(("127.0.0.1", port), 0.5)
            c.close()
            break
        except OSError:
            if time.time() > deadline:
                raise
            time.sleep(0.05)

    ok = True
    try:
        cli = socket.socket()
        cli.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        cli.connect(("127.0.0.1", port))
        cli_port = cli.getsockname()[1]
        key = base64.b64encode(os.urandom(16)).decode()
        cli.sendall((
            "GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\n"
            f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n").encode())
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = cli.recv(4096)
            assert chunk, "closed during handshake"
            head += chunk
        assert b"101" in head.split(b"\r\n", 1)[0], head
        cli.sendall(build_frame(0x1, json.dumps({"sub": "t"}).encode()))

        # read hello + sub ack, then stop reading
        cli.settimeout(5)
        buf = b""
        while len(buf) < 200:
            buf += cli.recv(4096)

        prev = -1
        batches = 0
        msg = "x" * 200
        t0 = time.time()
        while True:
            for _ in range(25):
                publish(port, "t", msg)
            batches += 1
            q = sock_txq(port, cli_port)
            if q is not None and q == prev:
                break
            prev = q
            if time.time() - t0 > 90:
                print("prefill cap hit, txq =", q)
                break
        d0 = stats(port)["dropped"]
        print(f"prefill: {batches*25} msgs, txq={prev}, dropped={d0}")
        assert d0 == 0, f"dropped not 0 after prefill: {d0}"

        t1 = time.time()
        for _ in range(1500):
            publish(port, "t", msg)
        t_pub = time.time() - t1
        closed = False
        dropped = 0
        while time.time() - t1 < 3:
            dropped = stats(port)["dropped"]
            if dropped == 1:
                closed = True
                break
            time.sleep(0.05)
        print(f"published 1500 in {t_pub:.2f}s; dropped={dropped} "
              f"closed={closed}")
        assert closed, "never closed"

        cli.settimeout(5)
        data = b""
        try:
            while True:
                chunk = cli.recv(65536)
                if not chunk:
                    break
                data += chunk
        except (ConnectionResetError, TimeoutError, socket.timeout, OSError):
            pass
        ns = []
        i = 0
        while i + 2 <= len(data):
            b0, b1 = data[i], data[i + 1]
            ln = b1 & 0x7F
            j = i + 2
            if ln == 126:
                ln = struct.unpack(">H", data[j:j + 2])[0]
                j += 2
            elif ln == 127:
                ln = struct.unpack(">Q", data[j:j + 8])[0]
                j += 8
            if j + ln > len(data):
                break
            if (b0 & 0x0F) == 0x1:
                obj = json.loads(data[j:j + ln])
                if "n" in obj:
                    ns.append(obj["n"])
            i = j + ln
        gaps = [a - b for a, b in zip(ns[1:], ns[:-1]) if a - b != 1]
        print(f"client read {len(ns)} msgs, first={ns[:3]} gaps={gaps[:5]}")
        assert ns == list(range(1, len(ns) + 1)), "not a gap-free prefix"
        print("PASS")
    finally:
        proc.send_signal(signal.SIGTERM)
        proc.wait(3)
        log.close()
        txt = open(os.path.join(HERE, "app.log"), "rb").read().decode()
        if txt.strip():
            print("---- app log ----")
            print(txt[-2000:])
    return ok


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
