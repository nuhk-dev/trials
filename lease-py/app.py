"""Lease service: decides who holds each camera.

Standard library only. State is kept in an append-only JSON-lines log in
$DATA_DIR, fsynced (group commit) before any answer is sent.
"""

from __future__ import annotations

import json
import os
import socket
import socketserver
import sys
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, ClassVar, NoReturn
from urllib.parse import parse_qs, urlsplit

MAX_BODY: int = 64 * 1024
MAX_STR: int = 200
MAX_TTL: int = 86_400_000
LOG_NAME: str = "leases.log"
COMPACT_AFTER: int = 200_000

ROUTES: dict[str, str] = {
    "/acquire": "POST",
    "/renew": "POST",
    "/release": "POST",
    "/lease": "GET",
    "/write": "POST",
}


def now_ms() -> int:
    return time.time_ns() // 1_000_000


def fatal(msg: str) -> NoReturn:
    try:
        sys.stderr.write("fatal: " + msg + "\n")
        sys.stderr.flush()
    finally:
        os._exit(1)


class HttpError(Exception):
    def __init__(self, status: int, msg: str, close: bool = False) -> None:
        super().__init__(msg)
        self.status: int = status
        self.msg: str = msg
        self.close: bool = close


@dataclass
class Cam:
    holder: str | None
    token: int
    expiry: int
    maxtok: int

    def held(self, now: int) -> bool:
        return self.holder is not None and self.expiry > now


class Store:
    def __init__(self, data_dir: str) -> None:
        self.dir: str = data_dir
        self.path: str = os.path.join(data_dir, LOG_NAME)
        self.lock: threading.Lock = threading.Lock()
        self.cv: threading.Condition = threading.Condition()
        self.cams: dict[str, Cam] = {}
        self.fd: int = -1
        self.appended: int = 0
        self.durable: int = 0
        self.syncing: bool = False
        self.since_compact: int = 0

    # ---------- startup ----------

    def load(self) -> None:
        os.makedirs(self.dir, exist_ok=True)
        data = b""
        try:
            with open(self.path, "rb") as f:
                data = f.read()
        except FileNotFoundError:
            data = b""
        maxes: dict[str, int] = {}
        for line in data.split(b"\n"):
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
                c = rec["c"]
                h = rec["h"]
                t = int(rec["t"])
                e = int(rec["e"])
                m = int(rec["m"])
                if not isinstance(c, str) or not (h is None or isinstance(h, str)):
                    continue
            except Exception:
                # Only a torn final line can be unreadable; skip it.
                continue
            m = max(m, t, maxes.get(c, 0))
            maxes[c] = m
            self.cams[c] = Cam(h, t, e, m)
        for c, m in maxes.items():
            self.cams[c].maxtok = m
        with self.lock:
            self._compact_locked()

    # ---------- file handling ----------

    def _fsync_dir(self) -> None:
        dfd = os.open(self.dir, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)

    @staticmethod
    def _line(name: str, cam: Cam) -> bytes:
        rec = {"c": name, "h": cam.holder, "t": cam.token, "e": cam.expiry, "m": cam.maxtok}
        return (json.dumps(rec, separators=(",", ":")) + "\n").encode("ascii")

    @staticmethod
    def _write_all(fd: int, data: bytes) -> None:
        view = memoryview(data)
        while len(view) > 0:
            n = os.write(fd, view)
            view = view[n:]

    def _compact_locked(self) -> None:
        """Rewrite the log as one line per camera. Caller holds self.lock."""
        try:
            if self.fd >= 0:
                os.fsync(self.fd)
            tmp = self.path + ".tmp"
            tfd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
            try:
                buf: list[bytes] = []
                size = 0
                for name, cam in self.cams.items():
                    b = self._line(name, cam)
                    buf.append(b)
                    size += len(b)
                    if size > 1 << 20:
                        self._write_all(tfd, b"".join(buf))
                        buf = []
                        size = 0
                if buf:
                    self._write_all(tfd, b"".join(buf))
                os.fsync(tfd)
            finally:
                os.close(tfd)
            os.replace(tmp, self.path)
            self._fsync_dir()
            if self.fd >= 0:
                os.close(self.fd)
            self.fd = os.open(self.path, os.O_WRONLY | os.O_APPEND)
            self.since_compact = 0
        except OSError as e:
            fatal("compaction failed: " + str(e))

    def _append_locked(self, name: str, cam: Cam) -> int:
        """Write a record for the camera, then install it. Caller holds self.lock."""
        try:
            self._write_all(self.fd, self._line(name, cam))
        except OSError as e:
            fatal("log write failed: " + str(e))
        self.cams[name] = cam
        self.appended += 1
        self.since_compact += 1
        return self.appended

    def wait_durable(self, lsn: int) -> None:
        """Block until every record up to lsn is on disk (group commit)."""
        while True:
            with self.cv:
                while self.durable < lsn and self.syncing:
                    self.cv.wait()
                if self.durable >= lsn:
                    return
                self.syncing = True
            target = 0
            try:
                with self.lock:
                    target = self.appended
                    fd = self.fd
                os.fsync(fd)
                with self.lock:
                    if self.since_compact > COMPACT_AFTER and self.since_compact > 2 * len(self.cams):
                        self._compact_locked()
                        target = self.appended
            except OSError as e:
                fatal("fsync failed: " + str(e))
            finally:
                with self.cv:
                    if target > self.durable:
                        self.durable = target
                    self.syncing = False
                    self.cv.notify_all()

    # ---------- operations ----------

    def acquire(self, camera: str, holder: str, ttl: int) -> tuple[int, dict[str, Any]]:
        with self.lock:
            now = now_ms()
            cur = self.cams.get(camera)
            if cur is not None and cur.held(now):
                lsn = self.appended
                status, body = 409, {"holder": cur.holder}
            else:
                tok = (cur.maxtok if cur is not None else 0) + 1
                lsn = self._append_locked(camera, Cam(holder, tok, now + ttl, tok))
                status, body = 200, {"token": tok}
        self.wait_durable(lsn)
        return status, body

    def renew(self, camera: str, holder: str, token: int, ttl: int) -> tuple[int, dict[str, Any]]:
        with self.lock:
            now = now_ms()
            cur = self.cams.get(camera)
            if cur is not None and cur.held(now) and cur.holder == holder and cur.token == token:
                lsn = self._append_locked(camera, Cam(holder, token, now + ttl, cur.maxtok))
                status, body = 200, {"token": token}
            else:
                lsn = self.appended
                status, body = 409, {"error": "not the current lease"}
        self.wait_durable(lsn)
        return status, body

    def release(self, camera: str, holder: str, token: int) -> tuple[int, dict[str, Any]]:
        with self.lock:
            now = now_ms()
            cur = self.cams.get(camera)
            if cur is not None and cur.held(now) and cur.holder == holder and cur.token == token:
                lsn = self._append_locked(camera, Cam(None, token, 0, cur.maxtok))
                status, body = 200, {}
            else:
                lsn = self.appended
                status, body = 409, {"error": "not the current lease"}
        self.wait_durable(lsn)
        return status, body

    def lease(self, camera: str) -> tuple[int, dict[str, Any]]:
        with self.lock:
            now = now_ms()
            cur = self.cams.get(camera)
            lsn = self.appended
            if cur is not None and cur.held(now):
                status, body = 200, {"holder": cur.holder, "token": cur.token}
            else:
                status, body = 404, {"error": "not held"}
        self.wait_durable(lsn)
        return status, body

    def write(self, camera: str, token: int) -> tuple[int, dict[str, Any]]:
        with self.lock:
            cur = self.cams.get(camera)
            lsn = self.appended
            if cur is not None and cur.maxtok == token:
                status, body = 200, {}
            else:
                status, body = 409, {"error": "stale token"}
        self.wait_durable(lsn)
        return status, body


# ---------- validation ----------


def check_str(v: Any, field: str) -> str:
    if not isinstance(v, str) or len(v) == 0 or len(v) > MAX_STR:
        raise HttpError(400, "bad " + field)
    return v


def check_int(v: Any, field: str, lo: int, hi: int | None) -> int:
    n: int
    if isinstance(v, bool):
        raise HttpError(400, "bad " + field)
    if isinstance(v, int):
        n = v
    elif isinstance(v, float) and v.is_integer():
        n = int(v)
    else:
        raise HttpError(400, "bad " + field)
    if n < lo or (hi is not None and n > hi):
        raise HttpError(400, "bad " + field)
    return n


# ---------- HTTP ----------


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 60
    store: ClassVar[Store]

    def log_message(self, format: str, *args: Any) -> None:
        return

    def __getattr__(self, name: str) -> Any:
        if name.startswith("do_"):
            return self._dispatch
        raise AttributeError(name)

    def _has_body(self) -> bool:
        if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
            return True
        cl = self.headers.get("Content-Length")
        if cl is None:
            return False
        try:
            return int(cl) != 0
        except ValueError:
            return True

    def _send(self, status: int, obj: dict[str, Any], close: bool = False) -> None:
        body = json.dumps(obj).encode("ascii")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if close:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        self.wfile.flush()

    def _read_body(self) -> bytes:
        te = self.headers.get("Transfer-Encoding", "").lower()
        if "chunked" in te:
            chunks: list[bytes] = []
            total = 0
            while True:
                line = self.rfile.readline(1024)
                if not line.endswith(b"\n"):
                    raise HttpError(400, "bad chunk", close=True)
                try:
                    size = int(line.split(b";", 1)[0].strip(), 16)
                except ValueError:
                    raise HttpError(400, "bad chunk", close=True)
                if size < 0:
                    raise HttpError(400, "bad chunk", close=True)
                if size == 0:
                    while True:
                        tl = self.rfile.readline(8192)
                        if tl in (b"\r\n", b"\n", b""):
                            break
                    break
                total += size
                if total > MAX_BODY:
                    raise HttpError(413, "body too large", close=True)
                data = self.rfile.read(size)
                if len(data) != size:
                    raise HttpError(400, "short body", close=True)
                chunks.append(data)
                self.rfile.readline(1024)
            return b"".join(chunks)
        cl = self.headers.get("Content-Length")
        if cl is None:
            return b""
        try:
            n = int(cl.strip())
        except ValueError:
            raise HttpError(400, "bad content-length", close=True)
        if n < 0:
            raise HttpError(400, "bad content-length", close=True)
        if n > MAX_BODY:
            raise HttpError(413, "body too large", close=True)
        if n == 0:
            return b""
        data = self.rfile.read(n)
        if len(data) != n:
            raise HttpError(400, "short body", close=True)
        return data

    def _json_body(self) -> dict[str, Any]:
        raw = self._read_body()
        try:
            obj = json.loads(raw.decode("utf-8"))
        except Exception:
            raise HttpError(400, "invalid json")
        if not isinstance(obj, dict):
            raise HttpError(400, "body must be an object")
        return obj

    def _route(self) -> None:
        parts = urlsplit(self.path)
        path = parts.path
        expected = ROUTES.get(path)
        if expected is None:
            raise HttpError(404, "not found", close=self._has_body())
        if self.command != expected:
            raise HttpError(405, "method not allowed", close=self._has_body())
        store = Handler.store
        result: tuple[int, dict[str, Any]]
        if path == "/lease":
            self._read_body()
            q = parse_qs(parts.query, keep_blank_values=True)
            vals = q.get("camera")
            if vals is None or len(vals) != 1:
                raise HttpError(400, "bad camera")
            camera = check_str(vals[0], "camera")
            result = store.lease(camera)
        else:
            d = self._json_body()
            if path == "/acquire":
                result = store.acquire(
                    check_str(d.get("camera"), "camera"),
                    check_str(d.get("holder"), "holder"),
                    check_int(d.get("ttl_ms"), "ttl_ms", 1, MAX_TTL),
                )
            elif path == "/renew":
                result = store.renew(
                    check_str(d.get("camera"), "camera"),
                    check_str(d.get("holder"), "holder"),
                    check_int(d.get("token"), "token", 1, None),
                    check_int(d.get("ttl_ms"), "ttl_ms", 1, MAX_TTL),
                )
            elif path == "/release":
                result = store.release(
                    check_str(d.get("camera"), "camera"),
                    check_str(d.get("holder"), "holder"),
                    check_int(d.get("token"), "token", 1, None),
                )
            else:
                result = store.write(
                    check_str(d.get("camera"), "camera"),
                    check_int(d.get("token"), "token", 1, None),
                )
        self._send(result[0], result[1])

    def _dispatch(self) -> None:
        try:
            self._route()
        except HttpError as e:
            try:
                self._send(e.status, {"error": e.msg}, close=e.close)
            except OSError:
                self.close_connection = True
        except OSError:
            self.close_connection = True
        except Exception:
            try:
                self._send(500, {"error": "internal error"}, close=True)
            except OSError:
                self.close_connection = True


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 1024

    def server_bind(self) -> None:
        # Skip HTTPServer's getfqdn() lookup, which can be slow.
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = str(host)
        self.server_port = int(port)


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    data_dir = os.environ.get("DATA_DIR", "./data")
    store = Store(data_dir)
    store.load()
    Handler.store = store
    httpd = Server(("127.0.0.1", port), Handler)
    httpd.socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
