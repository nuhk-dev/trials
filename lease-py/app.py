"""Lease service: decides who holds each camera.

Everything lives in $DATA_DIR as an append-only fsync'd log plus a snapshot,
so nothing answered with 200 is ever lost across kill -9 restarts.
"""
from __future__ import annotations

import json
import os
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional
from urllib.parse import parse_qs, urlsplit

MAX_BODY = 64 * 1024
MAX_NAME = 200
MAX_TTL_MS = 86_400_000
POST_PATHS = frozenset({"/acquire", "/renew", "/release", "/write"})
GET_PATHS = frozenset({"/lease"})


def now_ms() -> int:
    """Wall-clock milliseconds; leases end by absolute clock time."""
    return int(time.time() * 1000)


def is_name(v: object) -> bool:
    return isinstance(v, str) and 1 <= len(v) <= MAX_NAME


def is_ttl(v: object) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and 1 <= v <= MAX_TTL_MS


def is_token(v: object) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v >= 1


@dataclass
class Lease:
    holder: str
    token: int
    expires_ms: int


class Store:
    """Thread-safe lease state; every mutation is fsync'd before it returns."""

    def __init__(self, data_dir: Path, compact_at: int = 1000) -> None:
        self.data_dir = data_dir
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.log_path = data_dir / "leases.log"
        self.snap_path = data_dir / "snapshot.json"
        self.compact_at = compact_at
        self.lock = threading.Lock()
        self.leases: dict[str, Lease] = {}
        self.max_issued: dict[str, int] = {}
        self.next_seq = 0
        self.log_f = open(self.log_path, "a", encoding="utf-8")
        self._replay()  # may compact, which fsyncs self.log_f

    # ---- durability -----------------------------------------------------

    def _replay(self) -> None:
        base_seq = 0
        if self.snap_path.exists():
            try:
                snap = json.loads(self.snap_path.read_text(encoding="utf-8"))
                assert isinstance(snap, dict)
                base_seq = int(snap["next_seq"])
                for cam, v in snap["leases"].items():
                    self.leases[cam] = Lease(str(v["holder"]), int(v["token"]), int(v["expires_ms"]))
                self.max_issued.update({str(k): int(v) for k, v in snap["max_issued"].items()})
            except (OSError, ValueError, KeyError, TypeError, AssertionError):
                base_seq = 0
                self.leases.clear()
                self.max_issued.clear()
        applied = 0
        if self.log_path.exists():
            with open(self.log_path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                        assert isinstance(rec, dict)
                        seq = int(rec["seq"])
                    except (ValueError, KeyError, TypeError, AssertionError):
                        # Torn tail from a crash; nothing fsync'd after it, so stop.
                        break
                    if seq < base_seq:
                        continue
                    self._apply(rec)
                    applied += 1
                    if seq + 1 > self.next_seq:
                        self.next_seq = seq + 1
        if applied >= self.compact_at:
            self._compact()

    def _apply(self, rec: dict[str, Any]) -> None:
        op = rec["op"]
        cam = str(rec["camera"])
        if op == "grant":
            token = int(rec["token"])
            self.leases[cam] = Lease(str(rec["holder"]), token, int(rec["expires_ms"]))
            if token > self.max_issued.get(cam, 0):
                self.max_issued[cam] = token
        elif op == "renew":
            cur = self.leases.get(cam)
            if cur is not None and cur.token == int(rec["token"]):
                cur.expires_ms = int(rec["expires_ms"])
        elif op == "release":
            cur = self.leases.get(cam)
            if cur is not None and cur.token == int(rec["token"]):
                del self.leases[cam]

    def _append(self, rec: dict[str, Any]) -> None:
        full = dict(rec)
        full["seq"] = self.next_seq
        self.log_f.write(json.dumps(full) + "\n")
        self.log_f.flush()
        os.fsync(self.log_f.fileno())
        self.next_seq += 1

    def _compact(self) -> None:
        snap = {
            "next_seq": self.next_seq,
            "leases": {
                c: {"holder": l.holder, "token": l.token, "expires_ms": l.expires_ms}
                for c, l in self.leases.items()
            },
            "max_issued": dict(self.max_issued),
        }
        tmp = self.data_dir / "snapshot.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(snap, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.snap_path)  # atomic: snapshot is never torn
        dirfd = os.open(self.data_dir, os.O_RDONLY)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
        # Snapshot durable now; truncating the log can never lose an acked op.
        os.truncate(self.log_path, 0)
        os.fsync(self.log_f.fileno())

    # ---- operations (all mutations fsync before returning) --------------

    def acquire(self, camera: str, holder: str, ttl_ms: int) -> tuple[Optional[int], Optional[str]]:
        with self.lock:
            now = now_ms()
            cur = self.leases.get(camera)
            if cur is not None and cur.expires_ms > now:
                return (None, cur.holder)
            token = self.max_issued.get(camera, 0) + 1
            expires = now + ttl_ms
            self._append(
                {"op": "grant", "camera": camera, "holder": holder, "token": token, "expires_ms": expires}
            )
            self.leases[camera] = Lease(holder, token, expires)
            self.max_issued[camera] = token
            return (token, None)

    def renew(self, camera: str, holder: str, token: int, ttl_ms: int) -> bool:
        with self.lock:
            now = now_ms()
            cur = self.leases.get(camera)
            if cur is None or cur.token != token or cur.holder != holder or cur.expires_ms <= now:
                return False
            expires = now + ttl_ms
            self._append({"op": "renew", "camera": camera, "token": token, "expires_ms": expires})
            cur.expires_ms = expires
            return True

    def release(self, camera: str, holder: str, token: int) -> bool:
        with self.lock:
            now = now_ms()
            cur = self.leases.get(camera)
            if cur is None or cur.token != token or cur.holder != holder or cur.expires_ms <= now:
                return False
            self._append({"op": "release", "camera": camera, "token": token})
            del self.leases[camera]
            return True

    def lease_view(self, camera: str) -> Optional[tuple[str, int]]:
        with self.lock:
            cur = self.leases.get(camera)
            if cur is None or cur.expires_ms <= now_ms():
                return None
            return (cur.holder, cur.token)

    def can_write(self, camera: str, token: int) -> bool:
        with self.lock:
            return self.max_issued.get(camera) == token


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 15.0
    store: Store

    def log_message(self, fmt: str, *args: object) -> None:
        pass

    def _send(self, status: int, body: dict[str, Any], close: bool = False) -> None:
        data = json.dumps(body).encode("utf-8")
        self.close_connection = close
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _route(self) -> None:
        method = self.command
        path = urlsplit(self.path).path
        if path in POST_PATHS or path in GET_PATHS:
            allowed = "GET" if path in GET_PATHS else "POST"
            if method != allowed:
                self._send(405, {"error": "method not allowed"}, close=True)
                return
        else:
            self._send(404, {"error": "not found"}, close=True)
            return
        if method == "GET":
            self._get(path)
        elif method == "POST":
            self._post(path)
        else:  # HEAD/OPTIONS etc on a known path were rejected as 405 above.
            self._send(405, {"error": "method not allowed"}, close=True)

    def _read_body(self) -> Optional[bytes]:
        raw_len = self.headers.get("Content-Length")
        try:
            n = int(str(raw_len))
        except (TypeError, ValueError):
            self._send(400, {"error": "bad content-length"}, close=True)
            return None
        if n < 0:
            self._send(400, {"error": "bad content-length"}, close=True)
            return None
        if n > MAX_BODY:
            self._send(413, {"error": "body too large"}, close=True)
            return None
        data = self.rfile.read(n)
        if len(data) != n:
            self.close_connection = True  # client went away mid-body
            return None
        return data

    def _post(self, path: str) -> None:
        data = self._read_body()
        if data is None:
            return
        try:
            obj = json.loads(data)
        except ValueError:
            self._send(400, {"error": "bad json"}, close=True)
            return
        if not isinstance(obj, dict):
            self._send(400, {"error": "body must be an object"}, close=True)
            return
        try:
            self._dispatch(path, obj)
        except OSError:
            self._send(500, {"error": "storage failure"}, close=True)

    def _dispatch(self, path: str, obj: dict[str, Any]) -> None:
        if path == "/acquire":
            camera, holder, ttl = obj.get("camera"), obj.get("holder"), obj.get("ttl_ms")
            if not (is_name(camera) and is_name(holder) and is_ttl(ttl)):
                self._send(400, {"error": "bad request"}, close=True)
                return
            assert isinstance(camera, str) and isinstance(holder, str) and isinstance(ttl, int)
            token, conflict = self.store.acquire(camera, holder, ttl)
            if token is not None:
                self._send(200, {"token": token})
            else:
                self._send(409, {"holder": conflict})
        elif path == "/renew":
            camera, holder = obj.get("camera"), obj.get("holder")
            token, ttl = obj.get("token"), obj.get("ttl_ms")
            if not (is_name(camera) and is_name(holder) and is_token(token) and is_ttl(ttl)):
                self._send(400, {"error": "bad request"}, close=True)
                return
            assert isinstance(camera, str) and isinstance(holder, str)
            assert isinstance(token, int) and isinstance(ttl, int)
            if self.store.renew(camera, holder, token, ttl):
                self._send(200, {})
            else:
                self._send(409, {})
        elif path == "/release":
            camera, holder, token = obj.get("camera"), obj.get("holder"), obj.get("token")
            if not (is_name(camera) and is_name(holder) and is_token(token)):
                self._send(400, {"error": "bad request"}, close=True)
                return
            assert isinstance(camera, str) and isinstance(holder, str) and isinstance(token, int)
            if self.store.release(camera, holder, token):
                self._send(200, {})
            else:
                self._send(409, {})
        elif path == "/write":
            camera, token = obj.get("camera"), obj.get("token")  # seq may be ignored
            if not (is_name(camera) and is_token(token)):
                self._send(400, {"error": "bad request"}, close=True)
                return
            assert isinstance(camera, str) and isinstance(token, int)
            if self.store.can_write(camera, token):
                self._send(200, {})
            else:
                self._send(409, {})

    def _get(self, path: str) -> None:
        assert path == "/lease"
        params = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
        vals = params.get("camera", [])
        if len(vals) != 1 or not is_name(vals[0]):
            self._send(400, {"error": "bad camera"})
            return
        view = self.store.lease_view(vals[0])
        if view is None:
            self._send(404, {"error": "not held"})
        else:
            self._send(200, {"holder": view[0], "token": view[1]})

    def do_GET(self) -> None: self._route()
    def do_POST(self) -> None: self._route()
    def do_PUT(self) -> None: self._route()
    def do_DELETE(self) -> None: self._route()
    def do_PATCH(self) -> None: self._route()
    def do_HEAD(self) -> None: self._route()
    def do_OPTIONS(self) -> None: self._route()
    def do_TRACE(self) -> None: self._route()


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    data_dir = Path(os.environ.get("DATA_DIR", "data"))
    compact_at = int(os.environ.get("LEASE_COMPACT_THRESHOLD", "1000"))
    store = Store(data_dir, compact_at=compact_at)
    Handler.store = store
    httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    httpd.daemon_threads = True
    httpd.serve_forever()


if __name__ == "__main__":
    main()
