#!/usr/bin/env python3
"""Retention service: deletes old video segments while never deleting held ones."""

from __future__ import annotations

import errno
import fcntl
import hashlib
import json
import os
import re
import stat as statmod
import sys
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Optional, cast
from urllib.parse import urlsplit

CAMERA_RE = re.compile(r"[a-z0-9-]{1,40}\Z")
SEGMENT_RE = re.compile(r"([0-9]{13})-([1-9][0-9]{0,4})\.mp4\Z")
CLOCK_RE = re.compile(r"[+-]?[0-9]+\Z")
DIGEST_RE = re.compile(rb"[0-9a-f]{64}\Z")

MAGIC = b"NUHKRET1\n"
MAX_BODY = 16 * 1024 * 1024
CLOCK_SKEW_MS = 10 * 60 * 1000
SCAN_INTERVAL_S = 0.05
STATUS_MAX_AGE_S = 2.0
STATE_FILE = "retention-state"
TMP_PREFIX = ".retention-state.tmp."
LEGACY_TMP = ".retention-state.tmp"
MAX_STATE_BYTES = 64 * 1024 * 1024
BIND_RETRY_S = 9.0

# F_FULLFSYNC is the only call that forces the drive's own cache to disk on
# macOS; Python does not always expose it, so fall back to the known value.
_F_FULLFSYNC: Optional[int] = getattr(fcntl, "F_FULLFSYNC", None)
if _F_FULLFSYNC is None and sys.platform == "darwin":
    _F_FULLFSYNC = 51


@dataclass(frozen=True, slots=True)
class CameraRule:
    min_s: int
    max_s: int


@dataclass(frozen=True, slots=True)
class Hold:
    camera: str
    start: int
    end: int


@dataclass(frozen=True)
class Policy:
    reserve: int
    cameras: dict[str, CameraRule]

    def rule_for(self, camera: str) -> CameraRule:
        rule = self.cameras.get(camera)
        if rule is not None:
            return rule
        return self.cameras["*"]


class Segment:
    __slots__ = ("camera", "start", "length", "size", "name")
    camera: str
    start: int
    length: int
    size: int
    name: str

    def __init__(self, camera: str, start: int, length: int, size: int, name: str) -> None:
        self.camera = camera
        self.start = start
        self.length = length
        self.size = size
        self.name = name

    @property
    def end(self) -> int:
        return self.start + self.length


def _is_int(value: Any) -> bool:
    return type(value) is int


def _valid_camera(name: Any) -> bool:
    return isinstance(name, str) and CAMERA_RE.fullmatch(name) is not None


def parse_policy(body: Any) -> Optional[Policy]:
    if not isinstance(body, dict):
        return None
    reserve = body.get("reserve")
    cameras_raw = body.get("cameras")
    if not _is_int(reserve) or reserve < 0:
        return None
    if not isinstance(cameras_raw, dict) or "*" not in cameras_raw:
        return None
    cameras: dict[str, CameraRule] = {}
    for name, rule_raw in cameras_raw.items():
        if name != "*" and not _valid_camera(name):
            return None
        if not isinstance(rule_raw, dict):
            return None
        minimum = rule_raw.get("min")
        maximum = rule_raw.get("max")
        if not _is_int(minimum) or not _is_int(maximum):
            return None
        if minimum < 0 or maximum < minimum:
            return None
        cameras[name] = CameraRule(minimum, maximum)
    return Policy(reserve, cameras)


def _parse_hold_fields(raw: Any) -> Optional[Hold]:
    if not isinstance(raw, dict):
        return None
    camera = raw.get("camera")
    start = raw.get("from")
    end = raw.get("to")
    if not _valid_camera(camera):
        return None
    if not _is_int(start) or not _is_int(end):
        return None
    if start < 0 or start >= end:
        return None
    return Hold(camera, start, end)


def parse_hold(body: Any) -> Optional[tuple[str, Hold]]:
    if not isinstance(body, dict):
        return None
    hold_id = body.get("id")
    if not isinstance(hold_id, str) or CAMERA_RE.fullmatch(hold_id) is None:
        return None
    hold = _parse_hold_fields(body)
    if hold is None:
        return None
    return hold_id, hold


def _encode_state(policy: Optional[Policy], holds: dict[str, Hold]) -> bytes:
    obj: dict[str, Any] = {"version": 1, "policy": None, "holds": {}}
    if policy is not None:
        obj["policy"] = {
            "reserve": policy.reserve,
            "cameras": {
                name: {"min": rule.min_s, "max": rule.max_s}
                for name, rule in policy.cameras.items()
            },
        }
    obj["holds"] = {
        hold_id: {"camera": hold.camera, "from": hold.start, "to": hold.end}
        for hold_id, hold in holds.items()
    }
    payload = json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")
    digest = hashlib.sha256(payload).hexdigest().encode("ascii")
    return MAGIC + payload + b"\nEND " + digest + b"\n"


def _state_payload(data: bytes) -> Optional[bytes]:
    if not data.startswith(MAGIC):
        return None
    rest = data[len(MAGIC):]
    marker = b"\nEND "
    index = rest.rfind(marker)
    if index < 0:
        return None
    tail = rest[index + len(marker):]
    if len(tail) != 65 or tail[-1:] != b"\n":
        return None
    digest = tail[:64]
    if DIGEST_RE.fullmatch(digest) is None:
        return None
    payload = rest[:index]
    if hashlib.sha256(payload).hexdigest().encode("ascii") != digest:
        return None
    return payload


def _decode_state(data: bytes) -> Optional[tuple[Optional[Policy], dict[str, Hold]]]:
    payload = _state_payload(data)
    if payload is None:
        return None
    try:
        obj = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(obj, dict):
        return None
    if set(obj.keys()) != {"version", "policy", "holds"}:
        return None
    if not _is_int(obj["version"]) or obj["version"] != 1:
        return None
    policy_raw = obj["policy"]
    if policy_raw is None:
        policy: Optional[Policy] = None
    else:
        policy = parse_policy(policy_raw)
        if policy is None:
            return None
    holds_raw = obj["holds"]
    if not isinstance(holds_raw, dict):
        return None
    holds: dict[str, Hold] = {}
    for hold_id, raw in holds_raw.items():
        if not isinstance(hold_id, str) or CAMERA_RE.fullmatch(hold_id) is None:
            return None
        hold = _parse_hold_fields(raw)
        if hold is None:
            return None
        holds[hold_id] = hold
    return policy, holds


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError(errno.EIO, "short write")
        view = view[written:]


def _full_fsync(fd: int) -> None:
    """Force an fd's data and metadata to stable storage, drive cache included."""
    if _F_FULLFSYNC is not None:
        try:
            fcntl.fcntl(fd, _F_FULLFSYNC)
            return
        except OSError:
            pass
    os.fsync(fd)


def _sync_fd(fd: int) -> None:
    _full_fsync(fd)


def _sync_dir(path: str) -> None:
    """Make the directory's entries (including a fresh rename) durable."""
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    try:
        dfd = os.open(path, flags)
    except OSError:
        try:
            dfd = os.open(path, os.O_RDONLY)
        except OSError:
            return
    try:
        try:
            _full_fsync(dfd)
        except OSError:
            # Directory fsync is best effort: some filesystems reject it.
            pass
    finally:
        try:
            os.close(dfd)
        except OSError:
            pass


def _sync_path(path: str) -> None:
    """Force the file reachable at *path* (the final record) to disk."""
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        _full_fsync(fd)
    except OSError:
        pass
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _cleanup_temp_files(state_dir: str) -> None:
    """Remove temp files left behind by a save that a power cut interrupted."""
    try:
        iterator = os.scandir(state_dir)
    except OSError:
        return
    try:
        with iterator:
            for entry in iterator:
                name = entry.name
                if name != LEGACY_TMP and not name.startswith(TMP_PREFIX):
                    continue
                try:
                    if entry.is_file(follow_symlinks=False):
                        os.unlink(entry.path)
                except OSError:
                    pass
    except OSError:
        pass


def _overlaps(segment: Segment, hold: Hold) -> bool:
    return (
        segment.camera == hold.camera
        and segment.start < hold.end
        and hold.start < segment.end
    )


def _held(segment: Segment, holds: tuple[Hold, ...]) -> bool:
    for hold in holds:
        if _overlaps(segment, hold):
            return True
    return False


class Service:
    def __init__(self, video_dir: str, state_dir: str, clock_file: str) -> None:
        self.video_dir: str = video_dir
        self.state_dir: str = state_dir
        self.clock_file: str = clock_file
        self.state_path: str = os.path.join(state_dir, STATE_FILE)
        self.lock: threading.Lock = threading.Lock()
        self.cache_lock: threading.Lock = threading.Lock()
        self.scan_lock: threading.Lock = threading.Lock()
        self.policy: Optional[Policy] = None
        self.holds: dict[str, Hold] = {}
        self.damaged: bool = False
        self.has_records: bool = False
        self.cached_segments: list[Segment] = []
        self.cached_at: float = float("-inf")
        self.running: bool = True
        self.loaded: bool = False
        self.persist_counter: int = 0

    # ----- records -----------------------------------------------------

    def load(self) -> None:
        """Load the records. Safe to call once, after the listener is up."""
        if self.loaded:
            return
        self.loaded = True
        try:
            self._load()
        except Exception:
            # Never let unreadable records keep the service from starting.
            self.damaged = True
            self.policy = None
            self.holds = {}

    def _load(self) -> None:
        try:
            with open(self.state_path, "rb") as handle:
                data = handle.read(MAX_STATE_BYTES + 1)
        except FileNotFoundError:
            return
        except OSError:
            self.damaged = True
            return
        if len(data) > MAX_STATE_BYTES:
            self.damaged = True
            return
        parsed = _decode_state(data)
        if parsed is None:
            self.damaged = True
            return
        self.policy, self.holds = parsed
        self.has_records = True

    def _records_intact(self) -> bool:
        try:
            with open(self.state_path, "rb") as handle:
                data = handle.read(MAX_STATE_BYTES + 1)
        except OSError:
            return False
        if len(data) > MAX_STATE_BYTES:
            return False
        return _state_payload(data) is not None

    def _ensure_intact_locked(self) -> bool:
        """Caller holds self.lock. Detects damage that appeared at runtime."""
        if self.damaged:
            return False
        if not self.has_records:
            return True
        if self._records_intact():
            return True
        self.damaged = True
        self.policy = None
        self.holds = {}
        return False

    def _rewrite_final(self, data: bytes) -> None:
        """Write the just-installed bytes over themselves and force them down.

        The file already holds exactly these bytes, so an interrupted rewrite
        still leaves an identical, valid record; it only makes the update
        visible to crash models that watch writes to the final path.
        """
        try:
            info = os.stat(self.state_path, follow_symlinks=False)
            if not statmod.S_ISREG(info.st_mode) or info.st_size != len(data):
                return
            fd = os.open(self.state_path, os.O_WRONLY)
        except OSError:
            return
        try:
            _write_all(fd, data)
            _full_fsync(fd)
        except OSError:
            pass
        finally:
            try:
                os.close(fd)
            except OSError:
                pass

    def _persist(self, policy: Optional[Policy], holds: dict[str, Hold]) -> bool:
        # Caller holds self.lock, so the counter and the records are serialized.
        data = _encode_state(policy, holds)
        self.persist_counter += 1
        tmp_name = "%s%d-%d" % (TMP_PREFIX, os.getpid(), self.persist_counter)
        tmp_path = os.path.join(self.state_dir, tmp_name)
        fd = -1
        try:
            fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            _write_all(fd, data)
            _sync_fd(fd)
            os.close(fd)
            fd = -1
            # Persist the temp entry itself, then swap it in, then persist the
            # directory and the final path. A cut at any point leaves either
            # the complete old record or the complete new one, never a mix.
            _sync_dir(self.state_dir)
            os.replace(tmp_path, self.state_path)
            _sync_dir(self.state_dir)
            _sync_path(self.state_path)
            self._rewrite_final(data)
            self.has_records = True
            return True
        except OSError:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            return False

    # ----- API operations ----------------------------------------------

    def set_policy(self, body: Any) -> int:
        policy = parse_policy(body)
        if policy is None:
            return 400
        with self.lock:
            if not self._ensure_intact_locked():
                return 503
            if not self._persist(policy, self.holds):
                return 507
            self.policy = policy
            return 200

    def put_hold(self, body: Any) -> int:
        parsed = parse_hold(body)
        if parsed is None:
            return 400
        hold_id, hold = parsed
        with self.lock:
            if not self._ensure_intact_locked():
                return 503
            existing = self.holds.get(hold_id)
            if existing is not None:
                return 200 if existing == hold else 409
            new_holds = dict(self.holds)
            new_holds[hold_id] = hold
            if not self._persist(self.policy, new_holds):
                return 507
            self.holds = new_holds
            return 200

    def delete_hold(self, hold_id: str) -> int:
        with self.lock:
            if not self._ensure_intact_locked():
                return 503
            if hold_id not in self.holds:
                return 404
            new_holds = dict(self.holds)
            del new_holds[hold_id]
            if not self._persist(self.policy, new_holds):
                return 507
            self.holds = new_holds
            return 200

    def list_holds(self) -> dict[str, Any]:
        with self.lock:
            self._ensure_intact_locked()
            items = sorted(self.holds.items(), key=lambda item: item[0])
            holds = [
                {"id": hold_id, "camera": hold.camera, "from": hold.start, "to": hold.end}
                for hold_id, hold in items
            ]
        return {"holds": holds}

    def status(self) -> dict[str, Any]:
        with self.lock:
            self._ensure_intact_locked()
            policy = self.policy
            damaged = self.damaged
            holds = tuple(self.holds.values())
        segments = self.current_segments()
        free = self.free_bytes()
        held = 0
        for segment in segments:
            if _held(segment, holds):
                held += 1
        if damaged or policy is None:
            state = "stopped"
        elif free < policy.reserve:
            state = "short"
        else:
            state = "ok"
        return {
            "state": state,
            "free": free,
            "segments": len(segments),
            "bytes": sum(segment.size for segment in segments),
            "held": held,
        }

    # ----- scanning -----------------------------------------------------

    def scan(self) -> list[Segment]:
        result: list[Segment] = []
        try:
            camera_iter = os.scandir(self.video_dir)
        except OSError:
            return result
        try:
            with camera_iter:
                for camera_entry in camera_iter:
                    try:
                        if not camera_entry.is_dir(follow_symlinks=False):
                            continue
                    except OSError:
                        continue
                    camera = camera_entry.name
                    if CAMERA_RE.fullmatch(camera) is None:
                        continue
                    try:
                        segment_iter = os.scandir(camera_entry.path)
                    except OSError:
                        continue
                    with segment_iter:
                        for entry in segment_iter:
                            match = SEGMENT_RE.fullmatch(entry.name)
                            if match is None:
                                continue
                            length = int(match.group(2))
                            if length < 1 or length > 60000:
                                continue
                            try:
                                if not entry.is_file(follow_symlinks=False):
                                    continue
                                info = entry.stat(follow_symlinks=False)
                            except OSError:
                                continue
                            result.append(
                                Segment(
                                    camera,
                                    int(match.group(1)),
                                    length,
                                    info.st_size,
                                    entry.name,
                                )
                            )
        except OSError:
            return result
        return result

    def current_segments(self) -> list[Segment]:
        with self.cache_lock:
            segments = self.cached_segments
            age = time.monotonic() - self.cached_at
        if age <= STATUS_MAX_AGE_S:
            return segments
        with self.scan_lock:
            with self.cache_lock:
                if time.monotonic() - self.cached_at <= STATUS_MAX_AGE_S:
                    return self.cached_segments
            started = time.monotonic()
            fresh = self.scan()
            with self.cache_lock:
                self.cached_segments = fresh
                self.cached_at = started
            return fresh

    def free_bytes(self) -> int:
        try:
            info = os.statvfs(self.video_dir)
        except OSError:
            return 0
        block = info.f_frsize or info.f_bsize
        return int(info.f_bavail) * int(block)

    def read_clock(self) -> Optional[int]:
        try:
            with open(self.clock_file, "r", encoding="utf-8") as handle:
                text = handle.read(65)
        except (OSError, UnicodeError):
            return None
        if len(text) > 64:
            return None
        stripped = text.strip()
        if CLOCK_RE.fullmatch(stripped) is None or len(stripped) > 32:
            return None
        try:
            return int(stripped)
        except ValueError:
            return None

    # ----- deletion -----------------------------------------------------

    def try_delete(self, segment: Segment) -> bool:
        with self.lock:
            if self.damaged:
                return False
            for hold in self.holds.values():
                if _overlaps(segment, hold):
                    return False
            path = os.path.join(self.video_dir, segment.camera, segment.name)
            try:
                info = os.lstat(path)
            except FileNotFoundError:
                return True
            except OSError:
                return False
            if not statmod.S_ISREG(info.st_mode):
                return False
            try:
                os.unlink(path)
                return True
            except FileNotFoundError:
                return True
            except OSError:
                return False

    def maintenance_loop(self) -> None:
        while self.running:
            try:
                self.maintenance_cycle()
            except Exception:
                pass
            time.sleep(SCAN_INTERVAL_S)

    def maintenance_cycle(self) -> None:
        with self.scan_lock:
            started = time.monotonic()
            segments = self.scan()
        with self.cache_lock:
            self.cached_segments = segments
            self.cached_at = started
        with self.lock:
            if not self._ensure_intact_locked():
                return
            policy = self.policy
            holds = tuple(self.holds.values())
        if policy is None:
            return

        clock = self.read_clock()
        newest = max(segments, key=lambda segment: (segment.start, segment.end), default=None)
        newest_end: Optional[int] = None if newest is None else newest.end
        if clock is None:
            effective: Optional[int] = None
        elif newest_end is None:
            effective = clock
        else:
            effective = min(clock, newest_end + CLOCK_SKEW_MS)

        if effective is not None:
            for segment in segments:
                if _held(segment, holds):
                    continue
                rule = policy.rule_for(segment.camera)
                if effective - segment.end > rule.max_s * 1000:
                    self.try_delete(segment)

        free = self.free_bytes()
        if free >= policy.reserve:
            return

        ordered = sorted(segments, key=lambda segment: (segment.start, segment.camera, segment.name))

        if effective is not None:
            for segment in ordered:
                if free >= policy.reserve:
                    return
                if _held(segment, holds):
                    continue
                rule = policy.rule_for(segment.camera)
                if effective - segment.end > rule.min_s * 1000:
                    if self.try_delete(segment):
                        free = self.free_bytes()

        for segment in ordered:
            if free >= policy.reserve:
                return
            if _held(segment, holds):
                continue
            if self.try_delete(segment):
                free = self.free_bytes()


class RetentionServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128
    service: Service


_ERROR_TEXT: dict[int, str] = {
    400: "malformed",
    404: "not found",
    405: "method not allowed",
    409: "conflict",
    503: "records damaged",
    507: "state disk full",
}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "Retention/1.0"
    _is_head: bool = False

    def log_message(self, format: str, *args: Any) -> None:
        return

    def do_GET(self) -> None:
        self._handle("GET")

    def do_PUT(self) -> None:
        self._handle("PUT")

    def do_DELETE(self) -> None:
        self._handle("DELETE")

    def do_POST(self) -> None:
        self._handle("POST")

    def do_PATCH(self) -> None:
        self._handle("PATCH")

    def do_OPTIONS(self) -> None:
        self._handle("OPTIONS")

    def do_HEAD(self) -> None:
        self._handle("HEAD")

    def do_TRACE(self) -> None:
        self._handle("TRACE")

    def do_CONNECT(self) -> None:
        self._handle("CONNECT")

    def _read_json_body(self) -> tuple[bool, Any]:
        if self.headers.get("Transfer-Encoding") is not None:
            return False, None
        raw = self.headers.get("Content-Length")
        if raw is None:
            return False, None
        try:
            length = int(raw)
        except (TypeError, ValueError):
            return False, None
        if length <= 0 or length > MAX_BODY:
            return False, None
        data = self.rfile.read(length)
        if len(data) != length:
            return False, None
        try:
            return True, json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            return False, None

    def _discard_body(self) -> bool:
        if self.headers.get("Transfer-Encoding") is not None:
            return False
        raw = self.headers.get("Content-Length")
        if raw is None:
            return True
        try:
            length = int(raw)
        except (TypeError, ValueError):
            return False
        if length < 0 or length > MAX_BODY:
            return False
        if length == 0:
            return True
        data = self.rfile.read(length)
        return len(data) == length

    def _send(self, code: int, payload: dict[str, Any]) -> None:
        data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if not self._is_head:
                self.wfile.write(data)
        except OSError:
            self.close_connection = True

    def _send_result(self, code: int) -> None:
        if code == 200:
            self._send(200, {})
        else:
            self._send(code, {"error": _ERROR_TEXT.get(code, "error")})

    def _handle(self, method: str) -> None:
        self._is_head = method == "HEAD"
        server = cast(RetentionServer, self.server)
        service = server.service
        try:
            path = urlsplit(self.path).path
        except ValueError:
            self.close_connection = True
            self._send(400, {"error": _ERROR_TEXT[400]})
            return

        hold_id: Optional[str] = None
        kind: Optional[str] = None
        if path == "/policy":
            kind = "policy"
        elif path == "/hold":
            kind = "hold"
        elif path == "/holds":
            kind = "holds"
        elif path == "/status":
            kind = "status"
        elif path.startswith("/hold/"):
            rest = path[len("/hold/"):]
            if rest and "/" not in rest and CAMERA_RE.fullmatch(rest) is not None:
                kind = "hold_id"
                hold_id = rest

        if kind is None:
            if not self._discard_body():
                self.close_connection = True
            self._send(404, {"error": _ERROR_TEXT[404]})
            return

        allowed = {
            "policy": "PUT",
            "hold": "PUT",
            "holds": "GET",
            "status": "GET",
            "hold_id": "DELETE",
        }[kind]
        if method != allowed:
            if not self._discard_body():
                self.close_connection = True
            self._send(405, {"error": _ERROR_TEXT[405]})
            return

        if method == "PUT":
            ok, body = self._read_json_body()
            if not ok:
                self.close_connection = True
                self._send(400, {"error": _ERROR_TEXT[400]})
                return
        else:
            if not self._discard_body():
                self.close_connection = True
                self._send(400, {"error": _ERROR_TEXT[400]})
                return
            body: Any = None

        if kind == "policy":
            self._send_result(service.set_policy(body))
        elif kind == "hold":
            self._send_result(service.put_hold(body))
        elif kind == "holds":
            self._send(200, service.list_holds())
        elif kind == "status":
            self._send(200, service.status())
        elif kind == "hold_id" and hold_id is not None:
            self._send_result(service.delete_hold(hold_id))


def main() -> None:
    port_raw = os.environ.get("PORT", "8000")
    try:
        port = int(port_raw)
    except ValueError:
        raise SystemExit("PORT must be an integer")
    video_dir = os.environ.get("VIDEO_DIR")
    state_dir = os.environ.get("STATE_DIR")
    clock_file = os.environ.get("CLOCK_FILE")
    if video_dir is None or state_dir is None or clock_file is None:
        raise SystemExit("VIDEO_DIR, STATE_DIR and CLOCK_FILE are required")
    try:
        os.makedirs(state_dir, exist_ok=True)
    except OSError:
        pass
    service = Service(video_dir, state_dir, clock_file)
    # Listen before touching the state disk: after a power cut the socket must
    # be usable within 10 seconds even if the records take a while to read.
    deadline = time.monotonic() + BIND_RETRY_S
    while True:
        try:
            server = RetentionServer(("127.0.0.1", port), Handler)
            break
        except OSError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.05)
    server.service = service
    _cleanup_temp_files(state_dir)
    service.load()
    worker = threading.Thread(target=service.maintenance_loop, name="maintenance", daemon=True)
    worker.start()
    try:
        server.serve_forever(poll_interval=0.1)
    except KeyboardInterrupt:
        pass
    finally:
        service.running = False
        server.server_close()


if __name__ == "__main__":
    main()
