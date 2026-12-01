#!/usr/bin/env python3
"""Retention service: delete old video segments without ever filling the disk.

The service reads the current time only from ``$CLOCK_FILE``.  It keeps its
policy and holds in a single checksummed file inside ``$STATE_DIR`` and only
deletes files that exactly match the segment naming rules in ``$VIDEO_DIR``.
"""

from __future__ import annotations

import bisect
import errno
import fcntl
import hashlib
import json
import os
import re
import stat
import tempfile
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

CAMERA_RE = re.compile(r"[a-z0-9-]{1,40}")
ID_RE = re.compile(r"[a-z0-9-]{1,40}")
SEGMENT_RE = re.compile(r"([0-9]{13})-([1-9][0-9]{0,4})\.mp4")
CLOCK_RE = re.compile(r"[+-]?[0-9]+")

MAGIC = b"NUKH1\n"
END_MARK = b"\nEND\n"
STATE_VERSION = 1

MAX_SEGMENT_MS = 60000
CLOCK_SLACK_MS = 10 * 60 * 1000
MAX_BODY_BYTES = 8 * 1024 * 1024
MAX_STATE_BYTES = 16 * 1024 * 1024
TICK_SECONDS = 0.2
SNAPSHOT_MAX_AGE = 2.0

_FULL_ERRNOS: set[int] = {errno.ENOSPC}
if hasattr(errno, "EDQUOT"):
    _FULL_ERRNOS.add(errno.EDQUOT)

# Some filesystems (and some virtual ones) refuse fsync on a directory with
# EINVAL/ENOTSUP.  Anything else -- EIO after the power was cut, for instance --
# means the rename may not have reached stable storage and must not be
# answered as success.
_FSYNC_UNSUPPORTED: set[int] = {errno.EINVAL, errno.ENOTSUP}
if hasattr(errno, "EOPNOTSUPP"):
    _FSYNC_UNSUPPORTED.add(errno.EOPNOTSUPP)


def _force_fd(fd: int) -> None:
    """Force a file descriptor's contents to stable storage."""
    os.fsync(fd)
    # On macOS fsync(2) only reaches the drive cache; F_FULLFSYNC is what the
    # brief means by "forced to the disk".  It does not exist on Linux.
    full = getattr(fcntl, "F_FULLFSYNC", None)
    if full is not None:
        try:
            fcntl.fcntl(fd, full)
        except OSError as exc:
            # fsync already succeeded; F_FULLFSYNC is the extra drive-cache
            # flush macOS needs.  Only a real I/O or space failure matters.
            if exc.errno in _FULL_ERRNOS or exc.errno == errno.EIO:
                raise


_ERROR_TEXT: dict[int, str] = {
    400: "bad request",
    404: "not found",
    405: "method not allowed",
    409: "conflict",
    500: "internal error",
    503: "unavailable",
    507: "insufficient storage",
}


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Limits:
    min_s: int
    max_s: int


@dataclass(frozen=True, slots=True)
class Policy:
    reserve: int
    cameras: dict[str, Limits]


@dataclass(frozen=True, slots=True)
class Hold:
    id: str
    camera: str
    frm: int
    to: int


@dataclass(frozen=True, slots=True)
class Segment:
    start: int
    end: int
    size: int
    camera: str
    name: str
    ino: int
    dev: int


@dataclass(frozen=True, slots=True)
class Snapshot:
    taken: float
    segments: tuple[Segment, ...]
    total_bytes: int
    held: int


class StateDiskFull(Exception):
    """Raised when persisting state fails because the state disk is full."""


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


def _is_int(value: object) -> bool:
    return type(value) is int


def parse_policy(value: object) -> Policy | None:
    if not isinstance(value, dict):
        return None
    if set(value.keys()) != {"reserve", "cameras"}:
        return None
    reserve = value["reserve"]
    if not _is_int(reserve) or reserve < 0:
        return None
    cameras_obj = value["cameras"]
    if not isinstance(cameras_obj, dict) or "*" not in cameras_obj:
        return None
    cameras: dict[str, Limits] = {}
    for name, limits_obj in cameras_obj.items():
        if not isinstance(name, str):
            return None
        if name != "*" and CAMERA_RE.fullmatch(name) is None:
            return None
        if not isinstance(limits_obj, dict):
            return None
        if set(limits_obj.keys()) != {"min", "max"}:
            return None
        minimum = limits_obj["min"]
        maximum = limits_obj["max"]
        if not _is_int(minimum) or not _is_int(maximum):
            return None
        if minimum < 0 or maximum < minimum:
            return None
        cameras[name] = Limits(min_s=minimum, max_s=maximum)
    return Policy(reserve=reserve, cameras=cameras)


def parse_hold(value: object) -> Hold | None:
    if not isinstance(value, dict):
        return None
    if set(value.keys()) != {"id", "camera", "from", "to"}:
        return None
    hold_id = value["id"]
    camera = value["camera"]
    frm = value["from"]
    to = value["to"]
    if not isinstance(hold_id, str) or ID_RE.fullmatch(hold_id) is None:
        return None
    if not isinstance(camera, str) or CAMERA_RE.fullmatch(camera) is None:
        return None
    if not _is_int(frm) or not _is_int(to):
        return None
    if frm < 0 or to <= frm:
        return None
    return Hold(id=hold_id, camera=camera, frm=frm, to=to)


# ---------------------------------------------------------------------------
# Durable state encoding
# ---------------------------------------------------------------------------


def encode_state(policy: Policy | None, holds: dict[str, Hold]) -> bytes:
    policy_obj: object = None
    if policy is not None:
        cameras_obj: dict[str, object] = {}
        for name, limits in policy.cameras.items():
            cameras_obj[name] = {"min": limits.min_s, "max": limits.max_s}
        policy_obj = {"reserve": policy.reserve, "cameras": cameras_obj}
    holds_obj: list[object] = []
    for hold_id in sorted(holds):
        hold = holds[hold_id]
        holds_obj.append(
            {
                "id": hold.id,
                "camera": hold.camera,
                "from": hold.frm,
                "to": hold.to,
            }
        )
    state_obj = {"v": STATE_VERSION, "policy": policy_obj, "holds": holds_obj}
    return json.dumps(
        state_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")


def decode_state(data: bytes) -> tuple[Policy | None, dict[str, Hold]] | None:
    """Return the decoded state, or ``None`` if it is damaged in any way."""
    if not data.startswith(MAGIC):
        return None
    rest = data[len(MAGIC) :]

    digest_end = rest.find(b"\n")
    if digest_end != 64:
        return None
    digest = rest[:digest_end]
    rest = rest[digest_end + 1 :]

    length_end = rest.find(b"\n")
    if length_end < 0:
        return None
    length_bytes = rest[:length_end]
    if not length_bytes.isdigit():
        return None
    try:
        length = int(length_bytes)
    except ValueError:
        return None
    if length_bytes != str(length).encode("ascii"):
        return None
    rest = rest[length_end + 1 :]

    if len(rest) < length + len(END_MARK):
        return None
    body = rest[:length]
    tail = rest[length:]
    if tail != END_MARK:
        return None
    if hashlib.sha256(body).hexdigest().encode("ascii") != digest:
        return None

    try:
        state_obj = json.loads(body)
    except (ValueError, RecursionError):
        return None
    if not isinstance(state_obj, dict):
        return None
    if set(state_obj.keys()) != {"v", "policy", "holds"}:
        return None
    version = state_obj["v"]
    if type(version) is not int or version != STATE_VERSION:
        return None

    policy_obj = state_obj["policy"]
    policy: Policy | None
    if policy_obj is None:
        policy = None
    else:
        policy = parse_policy(policy_obj)
        if policy is None:
            return None

    holds_obj = state_obj["holds"]
    if not isinstance(holds_obj, list):
        return None
    holds: dict[str, Hold] = {}
    for item in holds_obj:
        hold = parse_hold(item)
        if hold is None or hold.id in holds:
            return None
        holds[hold.id] = hold
    return policy, holds


# ---------------------------------------------------------------------------
# Holds index
# ---------------------------------------------------------------------------

HoldsIndex = dict[str, tuple[list[int], list[int]]]


def build_holds_index(holds: tuple[Hold, ...]) -> HoldsIndex:
    grouped: dict[str, list[tuple[int, int]]] = {}
    for hold in holds:
        grouped.setdefault(hold.camera, []).append((hold.frm, hold.to))
    index: HoldsIndex = {}
    for camera, spans in grouped.items():
        spans.sort()
        froms = [span[0] for span in spans]
        prefix_max: list[int] = []
        running = -1
        for _, to in spans:
            if to > running:
                running = to
            prefix_max.append(running)
        index[camera] = (froms, prefix_max)
    return index


def is_held(index: HoldsIndex, segment: Segment) -> bool:
    entry = index.get(segment.camera)
    if entry is None:
        return False
    froms, prefix_max = entry
    count = bisect.bisect_left(froms, segment.end)
    return count > 0 and prefix_max[count - 1] > segment.start


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def read_clock(path: str) -> int | None:
    try:
        with open(path, "rb") as handle:
            raw = handle.read(4096)
            more = handle.read(1)
    except OSError:
        return None
    if more:
        # Do not accept a value we may have truncated.
        return None
    try:
        text = raw.decode("ascii").strip()
    except UnicodeDecodeError:
        return None
    if CLOCK_RE.fullmatch(text) is None:
        return None
    try:
        return int(text)
    except ValueError:
        return None


def _segment_sort_key(segment: Segment) -> tuple[int, str, str]:
    return (segment.start, segment.camera, segment.name)


def _limits_for(policy: Policy, camera: str) -> Limits:
    limits = policy.cameras.get(camera)
    if limits is None:
        limits = policy.cameras.get("*")
    if limits is None:
        return Limits(min_s=0, max_s=0)
    return limits


# ---------------------------------------------------------------------------
# Service
# ---------------------------------------------------------------------------


class RetentionService:
    def __init__(self, video_dir: str, state_dir: str, clock_file: str) -> None:
        self.video_dir = video_dir
        self.state_dir = state_dir
        self.clock_file = clock_file
        self.state_path = os.path.join(state_dir, "state")

        self.state_lock = threading.RLock()
        self.tick_lock = threading.Lock()
        self.snapshot_lock = threading.Lock()
        self.wake = threading.Event()
        self.stop_event = threading.Event()

        self.policy: Policy | None = None
        self.holds: dict[str, Hold] = {}
        self.damaged = False
        self.version = 0

        self.snapshot: Snapshot | None = None
        self.worker: threading.Thread | None = None

        try:
            os.makedirs(state_dir, exist_ok=True)
        except OSError:
            pass
        self._fsync_parent_dir()
        self._remove_stale_temps()

        policy, holds, damaged = self._load_state()
        self.policy = policy
        self.holds = holds
        self.damaged = damaged

    # -- startup / lifecycle ------------------------------------------------

    def _remove_stale_temps(self) -> None:
        try:
            with os.scandir(self.state_dir) as entries:
                for entry in entries:
                    if not entry.name.startswith(".state-tmp-"):
                        continue
                    try:
                        if entry.is_file(follow_symlinks=False):
                            os.unlink(entry.path)
                    except OSError:
                        pass
        except OSError:
            pass

    def _load_state(self) -> tuple[Policy | None, dict[str, Hold], bool]:
        try:
            with open(self.state_path, "rb") as handle:
                data = handle.read(MAX_STATE_BYTES + 1)
        except FileNotFoundError:
            return None, {}, False
        except OSError:
            return None, {}, True
        if len(data) > MAX_STATE_BYTES:
            return None, {}, True
        decoded = decode_state(data)
        if decoded is None:
            return None, {}, True
        policy, holds = decoded
        return policy, holds, False

    def start(self) -> None:
        self.wake.set()
        self.worker = threading.Thread(
            target=self._worker_loop, name="retention-worker", daemon=True
        )
        self.worker.start()

    def stop(self) -> None:
        self.stop_event.set()
        self.wake.set()

    def _worker_loop(self) -> None:
        while not self.stop_event.is_set():
            self.wake.wait(TICK_SECONDS)
            self.wake.clear()
            if self.stop_event.is_set():
                break
            try:
                self._run_tick()
            except Exception:
                # The service must keep running; the next tick retries.
                pass

    # -- persistence --------------------------------------------------------

    @staticmethod
    def _sync_fd(fd: int, *, directory: bool) -> None:
        if directory:
            try:
                os.fsync(fd)
            except OSError as exc:
                if exc.errno in _FSYNC_UNSUPPORTED:
                    return
                raise
        else:
            _force_fd(fd)

    def _fsync_state_dir(self) -> None:
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        dir_fd = os.open(self.state_dir, flags)
        try:
            self._sync_fd(dir_fd, directory=True)
        finally:
            os.close(dir_fd)

    def _fsync_state_file(self) -> None:
        """Sync the state file again under its final name.

        The data was already forced through the temporary file before the
        rename; doing it once more is cheap and leaves no doubt that the path
        the next start will open points at durable bytes.
        """
        fd = os.open(self.state_path, os.O_RDONLY)
        try:
            try:
                os.fsync(fd)
            except OSError as exc:
                if exc.errno not in _FSYNC_UNSUPPORTED:
                    raise
        finally:
            try:
                os.close(fd)
            except OSError:
                pass

    def _fsync_parent_dir(self) -> None:
        """Best effort: make a state directory we just created durable."""
        parent = os.path.dirname(os.path.abspath(self.state_dir)) or "/"
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        try:
            dir_fd = os.open(parent, flags)
        except OSError:
            return
        try:
            self._sync_fd(dir_fd, directory=True)
        except OSError:
            pass
        finally:
            try:
                os.close(dir_fd)
            except OSError:
                pass

    def _persist_locked(
        self, policy: Policy | None, holds: dict[str, Hold]
    ) -> None:
        body = encode_state(policy, holds)
        digest = hashlib.sha256(body).hexdigest().encode("ascii")
        header = MAGIC + digest + b"\n" + str(len(body)).encode("ascii") + b"\n"
        data = header + body + END_MARK

        fd = -1
        tmp_path: str | None = None
        renamed = False
        try:
            fd, tmp_path = tempfile.mkstemp(
                prefix=".state-tmp-", dir=self.state_dir
            )
            with os.fdopen(fd, "wb") as handle:
                fd = -1
                handle.write(data)
                handle.flush()
                _force_fd(handle.fileno())
            os.replace(tmp_path, self.state_path)
            tmp_path = None
            renamed = True
            # The rename is only durable once the directory is synced.  A
            # failure here (EIO after the power was cut) must not be reported
            # as an answered change, so it propagates.
            self._fsync_state_file()
            self._fsync_state_dir()
        except OSError as exc:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
            if tmp_path is not None:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
            # Only a failure before the rename can honestly be "the state disk
            # is full and nothing changed"; afterwards the outcome is unknown.
            if exc.errno in _FULL_ERRNOS and not renamed:
                raise StateDiskFull() from exc
            raise

    # -- public API ---------------------------------------------------------

    def set_policy(self, policy: Policy) -> int:
        with self.state_lock:
            if self.damaged:
                return 503
            if self.policy is not None and self.policy == policy:
                return 200
            try:
                self._persist_locked(policy, self.holds)
            except StateDiskFull:
                return 507
            except OSError:
                return 500
            self.policy = policy
            self.version += 1
        self.wake.set()
        return 200

    def put_hold(self, hold: Hold) -> int:
        with self.state_lock:
            if self.damaged:
                return 503
            existing = self.holds.get(hold.id)
            if existing is not None:
                return 200 if existing == hold else 409
            proposed = dict(self.holds)
            proposed[hold.id] = hold
            try:
                self._persist_locked(self.policy, proposed)
            except StateDiskFull:
                return 507
            except OSError:
                return 500
            self.holds = proposed
            self.version += 1
        self.wake.set()
        return 200

    def delete_hold(self, hold_id: str) -> int:
        with self.state_lock:
            if self.damaged:
                return 503
            if ID_RE.fullmatch(hold_id) is None:
                return 404
            if hold_id not in self.holds:
                return 404
            proposed = {
                key: value
                for key, value in self.holds.items()
                if key != hold_id
            }
            try:
                self._persist_locked(self.policy, proposed)
            except StateDiskFull:
                return 507
            except OSError:
                return 500
            self.holds = proposed
            self.version += 1
        self.wake.set()
        return 200

    def get_holds(self) -> list[Hold]:
        with self.state_lock:
            return [self.holds[key] for key in sorted(self.holds)]

    def status(self) -> dict[str, object]:
        snapshot = self._fresh_snapshot()
        free = self._free_bytes()
        free_value = 0 if free is None else free
        with self.state_lock:
            damaged = self.damaged
            policy = self.policy
        if damaged or policy is None:
            state = "stopped"
        elif free_value < policy.reserve:
            state = "short"
        else:
            state = "ok"
        return {
            "state": state,
            "free": free_value,
            "segments": len(snapshot.segments),
            "bytes": snapshot.total_bytes,
            "held": snapshot.held,
        }

    # -- status snapshot ----------------------------------------------------

    def _fresh_snapshot(self) -> Snapshot:
        with self.snapshot_lock:
            snapshot = self.snapshot
        if (
            snapshot is None
            or (time.monotonic() - snapshot.taken) > SNAPSHOT_MAX_AGE
        ):
            try:
                self._run_tick()
            except Exception:
                pass
            with self.snapshot_lock:
                snapshot = self.snapshot
        if snapshot is None:
            return Snapshot(
                taken=time.monotonic(), segments=(), total_bytes=0, held=0
            )
        return snapshot

    def _free_bytes(self) -> int | None:
        try:
            info = os.statvfs(self.video_dir)
        except OSError:
            return None
        block = info.f_frsize or info.f_bsize
        return info.f_bavail * block

    # -- scanning and enforcement -------------------------------------------

    def _run_tick(self) -> None:
        with self.tick_lock:
            segments, total_bytes, held = self._scan()
            snapshot = Snapshot(
                taken=time.monotonic(),
                segments=tuple(segments),
                total_bytes=total_bytes,
                held=held,
            )
            with self.snapshot_lock:
                self.snapshot = snapshot
            self._enforce(segments)

    def _scan(self) -> tuple[list[Segment], int, int]:
        with self.state_lock:
            holds_snapshot = tuple(self.holds.values())
        index = build_holds_index(holds_snapshot)

        segments: list[Segment] = []
        total_bytes = 0
        try:
            with os.scandir(self.video_dir) as camera_entries:
                for camera_entry in camera_entries:
                    camera = camera_entry.name
                    if CAMERA_RE.fullmatch(camera) is None:
                        continue
                    try:
                        if not camera_entry.is_dir(follow_symlinks=False):
                            continue
                    except OSError:
                        continue

                    camera_path = os.path.join(self.video_dir, camera)
                    try:
                        with os.scandir(camera_path) as file_entries:
                            for file_entry in file_entries:
                                match = SEGMENT_RE.fullmatch(file_entry.name)
                                if match is None:
                                    continue
                                length_ms = int(match.group(2))
                                if length_ms > MAX_SEGMENT_MS:
                                    continue
                                start_ms = int(match.group(1))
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
                                if not stat.S_ISREG(file_stat.st_mode):
                                    continue
                                segments.append(
                                    Segment(
                                        start=start_ms,
                                        end=start_ms + length_ms,
                                        size=file_stat.st_size,
                                        camera=camera,
                                        name=file_entry.name,
                                        ino=file_stat.st_ino,
                                        dev=file_stat.st_dev,
                                    )
                                )
                                total_bytes += file_stat.st_size
                    except OSError:
                        continue
        except OSError:
            pass

        held = 0
        if index:
            for segment in segments:
                if is_held(index, segment):
                    held += 1
        return segments, total_bytes, held

    def _enforce(self, segments: list[Segment]) -> None:
        with self.state_lock:
            if self.damaged or self.policy is None:
                return
            policy = self.policy
            version = self.version
            holds_snapshot = tuple(self.holds.values())
        index = build_holds_index(holds_snapshot)

        clock_ms = read_clock(self.clock_file)
        effective_now: int | None
        if clock_ms is None:
            effective_now = None
        elif segments:
            newest_end = max(segment.end for segment in segments)
            effective_now = min(clock_ms, newest_end + CLOCK_SLACK_MS)
        else:
            effective_now = clock_ms

        age_needed = False
        if effective_now is not None:
            for segment in segments:
                limits = _limits_for(policy, segment.camera)
                if segment.end + limits.max_s * 1000 < effective_now:
                    age_needed = True
                    break

        free = self._free_bytes()
        short = free is not None and free < policy.reserve
        if not age_needed and not short:
            return

        segments.sort(key=_segment_sort_key)
        attempted: set[int] = set()

        # Rule 3: anything older than its camera's max goes.  Holds still win.
        if effective_now is not None:
            for position, segment in enumerate(segments):
                limits = _limits_for(policy, segment.camera)
                if segment.end + limits.max_s * 1000 < effective_now:
                    if not self._try_delete(segment, version, index):
                        return
                    attempted.add(position)

        # Rule 2, first pass: only segments older than min.
        free = self._free_bytes()
        if free is None or free >= policy.reserve:
            return
        if effective_now is not None:
            for position, segment in enumerate(segments):
                if position in attempted:
                    continue
                limits = _limits_for(policy, segment.camera)
                if segment.end + limits.min_s * 1000 < effective_now:
                    if not self._try_delete(segment, version, index):
                        return
                    attempted.add(position)
                    free = self._free_bytes()
                    if free is None or free >= policy.reserve:
                        return

        # Rule 2, second pass: the rest, still oldest first.
        for position, segment in enumerate(segments):
            if position in attempted:
                continue
            if not self._try_delete(segment, version, index):
                return
            attempted.add(position)
            free = self._free_bytes()
            if free is None or free >= policy.reserve:
                return

    def _try_delete(
        self, segment: Segment, version: int, index: HoldsIndex
    ) -> bool:
        """Delete one segment; return False when the decision is stale."""
        with self.state_lock:
            if self.version != version or self.damaged or self.policy is None:
                return False
            if is_held(index, segment):
                return True
            path = os.path.join(self.video_dir, segment.camera, segment.name)
            try:
                current = os.lstat(path)
            except OSError:
                return True
            if not stat.S_ISREG(current.st_mode):
                return True
            if current.st_ino != segment.ino or current.st_dev != segment.dev:
                return True
            try:
                os.unlink(path)
            except OSError:
                return True
            return True


# ---------------------------------------------------------------------------
# HTTP layer
# ---------------------------------------------------------------------------

_ROUTE_METHODS: dict[str, frozenset[str]] = {
    "policy": frozenset({"PUT"}),
    "hold": frozenset({"PUT"}),
    "holds": frozenset({"GET"}),
    "status": frozenset({"GET"}),
    "hold_item": frozenset({"DELETE"}),
}


class RequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: AppServer

    def log_message(self, format: str, *args: object) -> None:
        pass

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_PUT(self) -> None:
        self._dispatch("PUT")

    def do_DELETE(self) -> None:
        self._dispatch("DELETE")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def do_HEAD(self) -> None:
        self._dispatch("HEAD")

    def do_PATCH(self) -> None:
        self._dispatch("PATCH")

    def do_OPTIONS(self) -> None:
        self._dispatch("OPTIONS")

    def do_TRACE(self) -> None:
        self._dispatch("TRACE")

    def __getattr__(self, name: str) -> object:
        # The base class would answer an unknown method with 501; the brief
        # wants the same routing (404 for a bad path, 405 for a bad method)
        # no matter which method token was sent.
        if name.startswith("do_"):
            return self._dispatch_unknown
        raise AttributeError(name)

    def _dispatch_unknown(self) -> None:
        self._dispatch(self.command)

    # -- routing ------------------------------------------------------------

    @staticmethod
    def _match_route(path: str) -> tuple[str, str | None] | None:
        if path == "/policy":
            return ("policy", None)
        if path == "/hold":
            return ("hold", None)
        if path == "/holds":
            return ("holds", None)
        if path == "/status":
            return ("status", None)
        prefix = "/hold/"
        if path.startswith(prefix):
            remainder = path[len(prefix) :]
            if remainder and "/" not in remainder:
                return ("hold_item", unquote(remainder))
        return None

    def _dispatch(self, method: str) -> None:
        path = urlsplit(self.path).path
        route = self._match_route(path)
        if route is None:
            self._send_json(404, {"error": _ERROR_TEXT[404]})
            return
        name, argument = route
        allowed = _ROUTE_METHODS[name]
        if method not in allowed:
            self._send_json(
                405,
                {"error": _ERROR_TEXT[405]},
                {"Allow": ", ".join(sorted(allowed))},
            )
            return

        if name == "policy":
            self._handle_put_policy()
        elif name == "hold":
            self._handle_put_hold()
        elif name == "holds":
            self._handle_get_holds()
        elif name == "status":
            self._handle_get_status()
        else:
            self._handle_delete_hold(argument or "")

    # -- request helpers ----------------------------------------------------

    def _read_json(self) -> tuple[bool, object]:
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            return False, None
        raw_length = raw_length.strip()
        if (
            len(raw_length) > 10
            or not raw_length.isascii()
            or not raw_length.isdigit()
        ):
            return False, None
        length = int(raw_length)
        if length > MAX_BODY_BYTES:
            return False, None
        try:
            raw = self.rfile.read(length)
        except OSError:
            return False, None
        if len(raw) != length:
            return False, None
        try:
            return True, json.loads(raw)
        except (ValueError, RecursionError):
            return False, None

    def _send_json(
        self,
        status: int,
        payload: object,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        body = json.dumps(
            payload, separators=(",", ":"), ensure_ascii=True
        ).encode("utf-8")
        try:
            self.send_response_only(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            if extra_headers is not None:
                for key, value in extra_headers.items():
                    self.send_header(key, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
                self.wfile.flush()
        except OSError:
            pass
        finally:
            self.close_connection = True

    def _respond_code(self, code: int) -> None:
        if code == 200:
            self._send_json(200, {})
        else:
            self._send_json(code, {"error": _ERROR_TEXT.get(code, "error")})

    # -- endpoint handlers --------------------------------------------------

    def _handle_put_policy(self) -> None:
        ok, payload = self._read_json()
        if not ok:
            self._send_json(400, {"error": _ERROR_TEXT[400]})
            return
        policy = parse_policy(payload)
        if policy is None:
            self._send_json(400, {"error": _ERROR_TEXT[400]})
            return
        self._respond_code(self.server.service.set_policy(policy))

    def _handle_put_hold(self) -> None:
        ok, payload = self._read_json()
        if not ok:
            self._send_json(400, {"error": _ERROR_TEXT[400]})
            return
        hold = parse_hold(payload)
        if hold is None:
            self._send_json(400, {"error": _ERROR_TEXT[400]})
            return
        self._respond_code(self.server.service.put_hold(hold))

    def _handle_delete_hold(self, hold_id: str) -> None:
        self._respond_code(self.server.service.delete_hold(hold_id))

    def _handle_get_holds(self) -> None:
        holds = self.server.service.get_holds()
        self._send_json(
            200,
            {
                "holds": [
                    {
                        "id": hold.id,
                        "camera": hold.camera,
                        "from": hold.frm,
                        "to": hold.to,
                    }
                    for hold in holds
                ]
            },
        )

    def _handle_get_status(self) -> None:
        self._send_json(200, self.server.service.status())


class AppServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    service: RetentionService

    def __init__(
        self,
        address: tuple[str, int],
        handler: type[BaseHTTPRequestHandler],
        service: RetentionService,
    ) -> None:
        self.service = service
        super().__init__(address, handler)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def main() -> None:
    service = RetentionService(
        video_dir=os.environ["VIDEO_DIR"],
        state_dir=os.environ["STATE_DIR"],
        clock_file=os.environ["CLOCK_FILE"],
    )
    server = AppServer(
        ("127.0.0.1", int(os.environ["PORT"])), RequestHandler, service
    )
    service.start()
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        service.stop()
        server.server_close()


if __name__ == "__main__":
    main()
