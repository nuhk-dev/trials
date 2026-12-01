#!/usr/bin/env python3
"""Retention service: delete old video segments, never held ones."""

from __future__ import annotations

import bisect
import hashlib
import json
import os
import re
import stat as statmod
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Final

# ---------------------------------------------------------------------------
# Constants and types
# ---------------------------------------------------------------------------

CAMERA_RE: Final = re.compile(r"[a-z0-9-]{1,40}")
SEGMENT_RE: Final = re.compile(r"([0-9]{13})-([1-9][0-9]{0,4})\.mp4")
CLOCK_RE: Final = re.compile(r"[0-9]+")

MAX_SEGMENT_LENGTH_MS: Final = 60000
CLOCK_CAP_MS: Final = 10 * 60 * 1000
TICK_SECONDS: Final = 0.2
MAX_BODY_BYTES: Final = 8 * 1024 * 1024
MAX_STATE_BYTES: Final = 16 * 1024 * 1024
MAX_CLOCK_BYTES: Final = 64 * 1024

STATE_MAGIC: Final = b"NUHK-RETENTION-STATE-1"
STATE_END: Final = b"END"
STATE_FILE_NAME: Final = "state.json"
STATE_TMP_NAME: Final = "state.json.tmp"

DELETE_ABORT: Final = 0
DELETE_OK: Final = 1
DELETE_SKIP: Final = 2

# (reserve bytes, {camera or "*": (min seconds, max seconds)})
Policy = tuple[int, dict[str, tuple[int, int]]]
# (id, camera, from ms, to ms)
Hold = tuple[str, str, int, int]
# (path, camera, start ms, end ms, size bytes)
Segment = tuple[str, str, int, int, int]


def _is_int(value: Any) -> bool:
    """True for a JSON integer, never for a bool."""

    return isinstance(value, int) and not isinstance(value, bool)


def _reject_constant(value: str) -> Any:
    raise ValueError("non-finite JSON number")


def _loads(text: str) -> Any:
    return json.loads(text, parse_constant=_reject_constant)


# ---------------------------------------------------------------------------
# Request validation
# ---------------------------------------------------------------------------


def parse_policy(value: Any) -> Policy | None:
    if not isinstance(value, dict):
        return None
    if set(value.keys()) != {"reserve", "cameras"}:
        return None
    reserve = value["reserve"]
    cameras_obj = value["cameras"]
    if not _is_int(reserve) or reserve < 0:
        return None
    if not isinstance(cameras_obj, dict):
        return None
    if "*" not in cameras_obj:
        return None
    cameras: dict[str, tuple[int, int]] = {}
    for name, rule_obj in cameras_obj.items():
        if not isinstance(name, str):
            return None
        if name != "*" and CAMERA_RE.fullmatch(name) is None:
            return None
        if not isinstance(rule_obj, dict):
            return None
        if set(rule_obj.keys()) != {"min", "max"}:
            return None
        minimum = rule_obj["min"]
        maximum = rule_obj["max"]
        if not _is_int(minimum) or not _is_int(maximum):
            return None
        if minimum < 0 or maximum < minimum:
            return None
        cameras[name] = (minimum, maximum)
    return (reserve, cameras)


def parse_hold(value: Any) -> Hold | None:
    if not isinstance(value, dict):
        return None
    if set(value.keys()) != {"id", "camera", "from", "to"}:
        return None
    hold_id = value["id"]
    camera = value["camera"]
    start = value["from"]
    end = value["to"]
    if not isinstance(hold_id, str) or CAMERA_RE.fullmatch(hold_id) is None:
        return None
    if not isinstance(camera, str) or CAMERA_RE.fullmatch(camera) is None:
        return None
    if not _is_int(start) or not _is_int(end):
        return None
    if start < 0 or end <= start:
        return None
    return (hold_id, camera, start, end)


# ---------------------------------------------------------------------------
# Durable state file
# ---------------------------------------------------------------------------


def _policy_to_obj(policy: Policy) -> dict[str, Any]:
    reserve, cameras = policy
    return {
        "reserve": reserve,
        "cameras": {
            name: {"min": rule[0], "max": rule[1]}
            for name, rule in cameras.items()
        },
    }


def _hold_to_obj(hold: Hold) -> dict[str, Any]:
    return {"id": hold[0], "camera": hold[1], "from": hold[2], "to": hold[3]}


def _state_bytes(policy: Policy | None, holds: list[Hold]) -> bytes:
    payload_obj: dict[str, Any] = {
        "version": 1,
        "policy": None if policy is None else _policy_to_obj(policy),
        "holds": [_hold_to_obj(h) for h in sorted(holds, key=lambda h: h[0])],
    }
    payload = json.dumps(
        payload_obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    digest = hashlib.sha256(payload).hexdigest().encode("ascii")
    return (
        STATE_MAGIC
        + b"\n"
        + digest
        + b"\n"
        + payload
        + b"\n"
        + STATE_END
        + b"\n"
    )


def _parse_state(data: bytes) -> tuple[Policy | None, list[Hold]] | None:
    parts = data.split(b"\n")
    if len(parts) != 5:
        return None
    magic, digest_raw, payload, end, tail = parts
    if magic != STATE_MAGIC or end != STATE_END or tail != b"":
        return None
    try:
        digest_text = digest_raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    if len(digest_text) != 64:
        return None
    if any(ch not in "0123456789abcdef" for ch in digest_text):
        return None
    if hashlib.sha256(payload).digest() != bytes.fromhex(digest_text):
        return None
    try:
        obj = _loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return None
    if not isinstance(obj, dict):
        return None
    if set(obj.keys()) != {"version", "policy", "holds"}:
        return None
    version = obj["version"]
    if not _is_int(version) or version != 1:
        return None
    policy_obj = obj["policy"]
    if policy_obj is None:
        policy: Policy | None = None
    else:
        policy = parse_policy(policy_obj)
        if policy is None:
            return None
    holds_obj = obj["holds"]
    if not isinstance(holds_obj, list):
        return None
    holds: list[Hold] = []
    seen: set[str] = set()
    for item in holds_obj:
        hold = parse_hold(item)
        if hold is None:
            return None
        if hold[0] in seen:
            return None
        seen.add(hold[0])
        holds.append(hold)
    return (policy, holds)


class HoldIndex:
    """Per-camera half-open interval index with O(log n) overlap queries."""

    def __init__(self, holds: list[Hold]) -> None:
        grouped: dict[str, list[tuple[int, int]]] = {}
        for _hold_id, camera, start, end in holds:
            grouped.setdefault(camera, []).append((start, end))
        self._starts: dict[str, list[int]] = {}
        self._prefix_max_end: dict[str, list[int]] = {}
        for camera, intervals in grouped.items():
            intervals.sort()
            starts: list[int] = []
            prefix: list[int] = []
            best = -1
            for start, end in intervals:
                starts.append(start)
                if end > best:
                    best = end
                prefix.append(best)
            self._starts[camera] = starts
            self._prefix_max_end[camera] = prefix

    def overlaps(self, camera: str, start: int, end: int) -> bool:
        starts = self._starts.get(camera)
        if starts is None:
            return False
        index = bisect.bisect_left(starts, end) - 1
        if index < 0:
            return False
        return self._prefix_max_end[camera][index] > start


class Store:
    """Policy and holds, with a checksummed, fsynced state file."""

    def __init__(self, state_dir: str) -> None:
        self.state_dir = state_dir
        self.path = os.path.join(state_dir, STATE_FILE_NAME)
        self.tmp_path = os.path.join(state_dir, STATE_TMP_NAME)
        self.lock = threading.RLock()
        self.policy: Policy | None = None
        self.holds: dict[str, Hold] = {}
        self.damaged = False
        self.generation = 0
        self._cleanup_temp()
        self._load()

    def _cleanup_temp(self) -> None:
        """Remove our own abandoned temp file; never touch state.json."""

        try:
            tmp_stat = os.lstat(self.tmp_path)
            if statmod.S_ISREG(tmp_stat.st_mode):
                os.unlink(self.tmp_path)
        except OSError:
            pass

    def _load(self) -> None:
        try:
            path_stat = os.stat(self.path)
        except FileNotFoundError:
            return
        except OSError:
            self.damaged = True
            return
        if not statmod.S_ISREG(path_stat.st_mode):
            self.damaged = True
            return
        try:
            with open(self.path, "rb") as handle:
                data = handle.read(MAX_STATE_BYTES + 1)
        except OSError:
            self.damaged = True
            return
        if len(data) > MAX_STATE_BYTES:
            self.damaged = True
            return
        try:
            parsed = _parse_state(data)
        except Exception:
            parsed = None
        if parsed is None:
            self.damaged = True
            return
        policy, holds = parsed
        self.policy = policy
        self.holds = {hold[0]: hold for hold in holds}

    @staticmethod
    def _write_all(fd: int, data: bytes) -> None:
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("short write")
            view = view[written:]

    def _sync_dir(self) -> None:
        try:
            dir_fd = os.open(self.state_dir, os.O_RDONLY)
        except OSError:
            return
        try:
            os.fsync(dir_fd)
        except OSError:
            pass
        finally:
            os.close(dir_fd)

    def persist(self, policy: Policy | None, holds: list[Hold]) -> bool:
        data = _state_bytes(policy, holds)
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
        flags |= getattr(os, "O_NOFOLLOW", 0)
        try:
            os.makedirs(self.state_dir, exist_ok=True)
            fd = os.open(self.tmp_path, flags, 0o600)
            try:
                self._write_all(fd, data)
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(self.tmp_path, self.path)
        except OSError:
            try:
                os.unlink(self.tmp_path)
            except OSError:
                pass
            return False
        self._sync_dir()
        return True


# ---------------------------------------------------------------------------
# Service behaviour
# ---------------------------------------------------------------------------


def _segment_sort_key(segment: Segment) -> tuple[int, str, str]:
    """Oldest start first, over all cameras together."""

    return (segment[2], segment[1], segment[0])


class Application:
    def __init__(self, video_dir: str, state_dir: str, clock_file: str) -> None:
        self.video_dir = video_dir
        self.clock_file = clock_file
        self.store = Store(state_dir)
        self._stop = threading.Event()
        self._thread = threading.Thread(
            target=self._retention_loop, name="retention", daemon=True
        )
        self._status_lock = threading.Lock()

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=2.0)

    # -- scanning ---------------------------------------------------------

    def scan_segments(self) -> list[Segment]:
        segments: list[Segment] = []
        try:
            cameras = os.scandir(self.video_dir)
        except OSError:
            return segments
        with cameras:
            try:
                for camera_entry in cameras:
                    camera = camera_entry.name
                    if CAMERA_RE.fullmatch(camera) is None:
                        continue
                    try:
                        if not camera_entry.is_dir(follow_symlinks=False):
                            continue
                    except OSError:
                        continue
                    try:
                        files = os.scandir(camera_entry.path)
                    except OSError:
                        continue
                    with files:
                        try:
                            for file_entry in files:
                                name = file_entry.name
                                match = SEGMENT_RE.fullmatch(name)
                                if match is None:
                                    continue
                                length = int(match.group(2))
                                if length < 1 or length > MAX_SEGMENT_LENGTH_MS:
                                    continue
                                try:
                                    if not file_entry.is_file(
                                        follow_symlinks=False
                                    ):
                                        continue
                                    file_stat = file_entry.stat(
                                        follow_symlinks=False
                                    )
                                except OSError:
                                    continue
                                if not statmod.S_ISREG(file_stat.st_mode):
                                    continue
                                start = int(match.group(1))
                                segments.append(
                                    (
                                        os.path.join(camera_entry.path, name),
                                        camera,
                                        start,
                                        start + length,
                                        int(file_stat.st_size),
                                    )
                                )
                        except OSError:
                            pass
            except OSError:
                pass
        return segments

    def free_bytes(self) -> int | None:
        try:
            stats = os.statvfs(self.video_dir)
        except OSError:
            return None
        block_size = int(stats.f_frsize) or int(stats.f_bsize)
        return max(0, int(stats.f_bavail) * block_size)

    def read_clock(self) -> int | None:
        try:
            with open(self.clock_file, "rb") as handle:
                data = handle.read(MAX_CLOCK_BYTES + 1)
        except OSError:
            return None
        if len(data) > MAX_CLOCK_BYTES:
            return None
        try:
            text = data.decode("ascii")
        except UnicodeDecodeError:
            return None
        text = text.strip()
        if CLOCK_RE.fullmatch(text) is None:
            return None
        try:
            return int(text)
        except ValueError:
            return None

    # -- reads ------------------------------------------------------------

    def status(self) -> dict[str, Any]:
        with self._status_lock:
            with self.store.lock:
                damaged = self.store.damaged
                policy = self.store.policy
                holds = list(self.store.holds.values())
            index = HoldIndex(holds)
            segments = self.scan_segments()
            count = len(segments)
            total = 0
            held = 0
            for segment in segments:
                total += segment[4]
                if index.overlaps(segment[1], segment[2], segment[3]):
                    held += 1
            free = self.free_bytes()
            free_value = 0 if free is None else free
            if damaged or policy is None:
                state = "stopped"
            elif free_value < policy[0]:
                state = "short"
            else:
                state = "ok"
            return {
                "state": state,
                "free": free_value,
                "segments": count,
                "bytes": total,
                "held": held,
            }

    def holds_payload(self) -> dict[str, Any]:
        with self.store.lock:
            damaged = self.store.damaged
            holds = list(self.store.holds.values())
        if damaged:
            holds = []
        holds.sort(key=lambda hold: hold[0])
        return {"holds": [_hold_to_obj(hold) for hold in holds]}

    # -- changes ----------------------------------------------------------

    def set_policy(self, body: Any) -> int:
        with self.store.lock:
            if self.store.damaged:
                return 503
        policy = parse_policy(body)
        if policy is None:
            return 400
        with self.store.lock:
            if self.store.damaged:
                return 503
            holds = list(self.store.holds.values())
            if not self.store.persist(policy, holds):
                return 507
            self.store.policy = policy
            self.store.generation += 1
            return 200

    def put_hold(self, body: Any) -> int:
        with self.store.lock:
            if self.store.damaged:
                return 503
        hold = parse_hold(body)
        if hold is None:
            return 400
        with self.store.lock:
            if self.store.damaged:
                return 503
            existing = self.store.holds.get(hold[0])
            if existing is not None:
                return 200 if existing == hold else 409
            holds = list(self.store.holds.values())
            holds.append(hold)
            if not self.store.persist(self.store.policy, holds):
                return 507
            self.store.holds[hold[0]] = hold
            self.store.generation += 1
            return 200

    def delete_hold(self, hold_id: str) -> int:
        with self.store.lock:
            if self.store.damaged:
                return 503
        if CAMERA_RE.fullmatch(hold_id) is None:
            return 404
        with self.store.lock:
            if self.store.damaged:
                return 503
            if hold_id not in self.store.holds:
                return 404
            holds = [h for h in self.store.holds.values() if h[0] != hold_id]
            if not self.store.persist(self.store.policy, holds):
                return 507
            del self.store.holds[hold_id]
            self.store.generation += 1
            return 200

    # -- retention --------------------------------------------------------

    def _retention_loop(self) -> None:
        while not self._stop.is_set():
            started = time.monotonic()
            try:
                self._tick()
            except Exception:
                pass
            elapsed = time.monotonic() - started
            self._stop.wait(max(0.0, TICK_SECONDS - elapsed))

    def _tick(self) -> None:
        with self.store.lock:
            if self.store.damaged or self.store.policy is None:
                return
            policy = self.store.policy
            generation = self.store.generation
            holds = list(self.store.holds.values())

        index = HoldIndex(holds)
        segments = self.scan_segments()
        if not segments:
            return

        clock = self.read_clock()
        newest_start = -1
        newest_end = 0
        for segment in segments:
            if segment[2] > newest_start:
                newest_start = segment[2]
                newest_end = segment[3]
            elif segment[2] == newest_start and segment[3] > newest_end:
                newest_end = segment[3]
        if clock is None:
            now: int | None = None
        else:
            now = min(clock, newest_end + CLOCK_CAP_MS)

        reserve, rules = policy
        deleted: set[str] = set()

        if now is not None:
            age_candidates: list[Segment] = []
            for segment in segments:
                camera = segment[1]
                rule = rules.get(camera, rules["*"])
                if now - segment[3] > rule[1] * 1000:
                    if not index.overlaps(camera, segment[2], segment[3]):
                        age_candidates.append(segment)
            age_candidates.sort(key=_segment_sort_key)
            for segment in age_candidates:
                result = self._delete_segment(segment, generation, index)
                if result == DELETE_ABORT:
                    return
                if result == DELETE_OK:
                    deleted.add(segment[0])

        free = self.free_bytes()
        if free is None or free >= reserve:
            return

        min_candidates: list[Segment] = []
        rest_candidates: list[Segment] = []
        for segment in segments:
            if segment[0] in deleted:
                continue
            camera = segment[1]
            if index.overlaps(camera, segment[2], segment[3]):
                continue
            rule = rules.get(camera, rules["*"])
            if now is not None and now - segment[3] > rule[0] * 1000:
                min_candidates.append(segment)
            else:
                rest_candidates.append(segment)
        min_candidates.sort(key=_segment_sort_key)
        rest_candidates.sort(key=_segment_sort_key)

        for segment in min_candidates:
            result = self._delete_segment(segment, generation, index)
            if result == DELETE_ABORT:
                return
            if result == DELETE_OK:
                deleted.add(segment[0])
            free = self.free_bytes()
            if free is None or free >= reserve:
                return

        for segment in rest_candidates:
            result = self._delete_segment(segment, generation, index)
            if result == DELETE_ABORT:
                return
            if result == DELETE_OK:
                deleted.add(segment[0])
            free = self.free_bytes()
            if free is None or free >= reserve:
                return

    def _delete_segment(
        self, segment: Segment, generation: int, index: HoldIndex
    ) -> int:
        path, camera, start, end, _size = segment
        camera_dir = os.path.dirname(path)
        name = os.path.basename(path)
        with self.store.lock:
            if self.store.damaged or self.store.policy is None:
                return DELETE_ABORT
            if self.store.generation != generation:
                return DELETE_ABORT
            if index.overlaps(camera, start, end):
                return DELETE_SKIP
            flags = os.O_RDONLY
            flags |= getattr(os, "O_NOFOLLOW", 0)
            flags |= getattr(os, "O_DIRECTORY", 0)
            flags |= getattr(os, "O_NONBLOCK", 0)
            try:
                dir_fd = os.open(camera_dir, flags)
            except OSError:
                return DELETE_SKIP
            try:
                try:
                    file_stat = os.stat(
                        name, dir_fd=dir_fd, follow_symlinks=False
                    )
                except OSError:
                    return DELETE_SKIP
                if not statmod.S_ISREG(file_stat.st_mode):
                    return DELETE_SKIP
                try:
                    os.unlink(name, dir_fd=dir_fd)
                except OSError:
                    return DELETE_SKIP
            finally:
                os.close(dir_fd)
            return DELETE_OK


# ---------------------------------------------------------------------------
# HTTP API
# ---------------------------------------------------------------------------


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "Retention/1.0"
    sys_version = ""
    app: Application

    def log_message(self, format: str, *args: Any) -> None:
        return

    def date_time_string(self, timestamp: float | None = None) -> str:
        # Never consult the system clock, even for the HTTP Date header.
        return "Thu, 01 Jan 1970 00:00:00 GMT"

    def _send_json(
        self, status: int, payload: Any, allow: str | None = None
    ) -> None:
        body = json.dumps(
            payload, separators=(",", ":"), ensure_ascii=True
        ).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if allow is not None:
            self.send_header("Allow", allow)
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        if self.command != "HEAD":
            try:
                self.wfile.write(body)
            except OSError:
                pass

    def _read_json_body(self) -> tuple[bool, Any]:
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            return (False, None)
        try:
            length = int(raw_length)
        except ValueError:
            return (False, None)
        if length < 0 or length > MAX_BODY_BYTES:
            return (False, None)
        try:
            data = self.rfile.read(length)
        except OSError:
            return (False, None)
        if len(data) != length:
            return (False, None)
        try:
            value = _loads(data.decode("utf-8"))
        except Exception:
            return (False, None)
        return (True, value)

    def _dispatch(self, method: str) -> None:
        path = urllib.parse.urlsplit(self.path).path

        if path == "/policy":
            if method != "PUT":
                self._send_json(405, {}, "PUT")
                return
            ok, body = self._read_json_body()
            if not ok:
                self._send_json(400, {})
                return
            self._send_json(self.app.set_policy(body), {})
            return

        if path == "/hold":
            if method != "PUT":
                self._send_json(405, {}, "PUT")
                return
            ok, body = self._read_json_body()
            if not ok:
                self._send_json(400, {})
                return
            self._send_json(self.app.put_hold(body), {})
            return

        if path == "/holds":
            if method != "GET":
                self._send_json(405, {}, "GET")
                return
            self._send_json(200, self.app.holds_payload())
            return

        if path == "/status":
            if method != "GET":
                self._send_json(405, {}, "GET")
                return
            self._send_json(200, self.app.status())
            return

        if (
            path.startswith("/hold/")
            and len(path) > len("/hold/")
            and path.count("/") == 2
        ):
            if method != "DELETE":
                self._send_json(405, {}, "DELETE")
                return
            hold_id = urllib.parse.unquote(path[len("/hold/"):])
            self._send_json(self.app.delete_hold(hold_id), {})
            return

        self._send_json(404, {})

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_PUT(self) -> None:
        self._dispatch("PUT")

    def do_DELETE(self) -> None:
        self._dispatch("DELETE")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def do_PATCH(self) -> None:
        self._dispatch("PATCH")

    def do_HEAD(self) -> None:
        self._dispatch("HEAD")

    def do_OPTIONS(self) -> None:
        self._dispatch("OPTIONS")

    def do_CONNECT(self) -> None:
        self._dispatch("CONNECT")

    def do_TRACE(self) -> None:
        self._dispatch("TRACE")

    def __getattr__(self, name: str) -> Any:
        if name.startswith("do_"):

            def fallback() -> None:
                self._dispatch(name[3:])

            return fallback
        raise AttributeError(name)


def main() -> None:
    port = int(os.environ["PORT"])
    video_dir = os.environ["VIDEO_DIR"]
    state_dir = os.environ["STATE_DIR"]
    clock_file = os.environ["CLOCK_FILE"]

    application = Application(video_dir, state_dir, clock_file)
    Handler.app = application
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.daemon_threads = True
    application.start()
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        application.stop()
        server.server_close()


if __name__ == "__main__":
    main()
