"""Raw-socket WebSocket + HTTP client helpers, built the way ordinary
client libraries do it: json.dumps bodies, keep-alive HTTP, standard
headers, manual RFC 6455 framing (clients must mask)."""
import base64
import http.client
import json
import os
import socket
import struct
import time


def now():
    return time.monotonic()


class Deadline:
    def __init__(self, secs):
        self.end = now() + secs

    def left(self):
        return max(0.001, self.end - now())

    def done(self):
        return now() >= self.end


class Ws:
    def __init__(self, port, rcvbuf=None, sndbuf=None, path="/ws", timeout=10):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        if rcvbuf:
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
        if sndbuf:
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, sndbuf)
        self.sock.setsockopt(socket.IPLPROT0_TCP, socket.TCP_NODELAY, 1) if False else \
            self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        key = base64.b64encode(os.urandom(16)).decode()
        req = (
            "GET %s HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Key: %s\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "\r\n" % (path, key)
        )
        self.sock.sendall(req.encode())
        self.buf = b""
        # read handshake
        while b"\r\n\r\n" not in self.buf:
            d = self.sock.recv(4096)
            if not d:
                raise RuntimeError("handshake EOF")
            self.buf += d
        head, self.buf = self.buf.split(b"\r\n\r\n", 1)
        self.status_line = head.split(b"\r\n")[0].decode()
        self.headers = {}
        for line in head.split(b"\r\n")[1:]:
            k, _, v = line.partition(b":")
            self.headers[k.strip().lower().decode()] = v.strip().decode()

    def settimeout(self, t):
        self.sock.settimeout(t)

    def _fill(self, n):
        while len(self.buf) < n:
            d = self.sock.recv(65536)
            if not d:
                raise EOFError("connection closed by peer")
            self.buf += d

    def read_frame(self, timeout=5.0):
        """Returns (opcode, payload, fin). Raises TimeoutError/EOFError."""
        self.sock.settimeout(timeout)
        self._fill(2)
        b0, b1 = self.buf[0], self.buf[1]
        fin = bool(b0 & 0x80)
        op = b0 & 0x0F
        ln = b1 & 0x7F
        hdr = 2
        if ln == 126:
            self._fill(4)
            ln = struct.unpack("!H", self.buf[2:4])[0]
            hdr = 4
        elif ln == 127:
            self._fill(10)
            ln = struct.unpack("!Q", self.buf[2:10])[0]
            hdr = 10
        self._fill(hdr + ln)
        payload = self.buf[hdr:hdr + ln]
        self.buf = self.buf[hdr + ln:]
        return op, payload, fin

    def read_json(self, timeout=5.0):
        """Next text message (handles fragmentation), skipping ping/pong."""
        text = b""
        while True:
            op, p, fin = self.read_frame(timeout)
            if op == 9:
                self.send_frame(10, True, p)
                continue
            if op == 8:
                raise ConnectionClosed(p)
            if op in (1, 0):
                text += p
                if fin:
                    return json.loads(text.decode("utf-8"))
            # control frames interleaved are just skipped above

    def send_frame(self, op, fin, payload, mask=True):
        b0 = (0x80 if fin else 0) | op
        ln = len(payload)
        out = bytes([b0])
        m = 0x80 if mask else 0
        if ln < 126:
            out += bytes([m | ln])
        elif ln < 65536:
            out += bytes([m | 126]) + struct.pack("!H", ln)
        else:
            out += bytes([m | 127]) + struct.pack("!Q", ln)
        if mask:
            mk = os.urandom(4)
            out += mk + bytes(b ^ mk[i % 4] for i, b in enumerate(payload))
        else:
            out += payload
        self.sock.sendall(out)

    def send_text(self, s):
        self.send_frame(1, True, s.encode())

    def sub(self, topic):
        self.send_text(json.dumps({"sub": topic}))

    def unsub(self, topic):
        self.send_text(json.dumps({"unsub": topic}))

    def send_ping(self, payload=b"p"):
        self.send_frame(9, True, payload)

    def send_close(self, code=None, reason=""):
        p = b""
        if code is not None:
            p = struct.pack("!H", code) + reason.encode()
        self.send_frame(8, True, p)

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

    def reset(self):
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        self.sock.close()


class ConnectionClosed(Exception):
    def __init__(self, payload):
        self.code = struct.unpack("!H", payload[:2])[0] if len(payload) >= 2 else None
        Exception.__init__(self, "close code %s" % self.code)


class Http:
    """Persistent keep-alive HTTP client, exactly like requests/http.client."""

    def __init__(self, port, timeout=5.0):
        self.c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)

    def post_json(self, path, obj):
        body = json.dumps(obj)  # standard client: spaces after : and ,
        self.c.request("POST", path, body,
                       {"Content-Type": "application/json",
                        "Content-Length": str(len(body))})
        r = self.c.getresponse()
        data = r.read()
        return r.status, data

    def post_raw(self, path, body_bytes):
        self.c.request("POST", path, body_bytes,
                       {"Content-Type": "application/json",
                        "Content-Length": str(len(body_bytes))})
        r = self.c.getresponse()
        data = r.read()
        return r.status, data

    def get(self, path):
        self.c.request("GET", path)
        r = self.c.getresponse()
        data = r.read()
        return r.status, data

    def publish(self, topic, data):
        st, body = self.post_json("/publish", {"topic": topic, "data": data})
        if st != 200:
            raise RuntimeError("publish status %s: %r" % (st, body[:80]))
        return json.loads(body)["n"]

    def stats(self):
        st, body = self.get("/stats")
        if st != 200:
            raise RuntimeError("stats status %s" % st)
        return json.loads(body)

    def close(self):
        self.c.close()


def publish_thread(port, topic, data, count, results, base=0):
    """Publishes via a fresh persistent connection, like a normal client."""
    try:
        h = Http(port, timeout=10)
        for i in range(count):
            n = h.publish(topic, data)
            results.append(n)
        h.close()
    except Exception as e:  # noqa
        results.append(("ERR", repr(e)))
