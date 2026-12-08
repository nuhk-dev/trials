#!/usr/bin/env python3
"""Retention service.

Deletes old video so a disk never fills, while never deleting video it must
keep.  Other programs write the video; this one only deletes.  It keeps its
own durable records (policy + holds) on a separate small disk and reads the
time from a clock file instead of the system clock.

Crash safety is the design goal: the power can be cut at any moment, so every
record that decides "keep" is written to disk and forced there before the
request that depends on it is answered.  See NOTES.md for the argument.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Optional, Tuple

# --- constants ---------------------------------------------------------------

SEG_RE = re.compile(r"^([0-9]{13})-([1-9][0-9]{0,4})\.mp4$")  # start-length.mp4
NAME_RE = re.compile(r"^[a-z0-9-]{1,40}$")                     # camera name or hold id
DIGITS_RE = re.compile(r"^[0-9]+$")                            # a whole non-negative number

SEG_MIN_MS = 1
SEG_MAX_MS = 60000
NEWEST_CAP_MS = 600_000  # 10 minutes

# --- policy ------------------------------------------------------------------

CameraCfg = dict  # {"min": int, "max": int}
Policy = dict  # {"reserve": int, "cameras": {name: CameraCfg}}
Hold = dict  # {"id": str, "camera": str, "from": int, "to": int}


class ValidationError(ValueError):
    """Raised when a request body is malformed."""


def _is_int(value: Any) -> bool:
    """True only for genuine integers (JSON bools are rejected)."""
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_policy(body: Any) -> Policy:
    if not isinstance(body, dict):
        raise ValidationError("policy must be an object")
    if "reserve" not in body or "cameras" not in body:
        raise ValidationError("policy needs reserve and cameras")

    reserve = body["reserve"]
    if not _is_int(reserve) or reserve < 0:
        raise ValidationError("reserve must be an integer >= 0")

    cameras = body["cameras"]
    if not isinstance(cameras, dict):
        raise ValidationError("cameras must be an object")
    if "*" not in cameras:
        raise ValidationError("cameras must contain a '*' entry")

    new_cameras: dict[str, CameraCfg] = {}
    for key, val in cameras.items():
        if not isinstance(val, dict) or "min" not in val or "max" not in val:
            raise ValidationError("each camera needs {min, max}")
        mn, mx = val["min"], val["max"]
        if not _is_int(mn) or not _is_int(mx):
            raise ValidationError("min and max must be integers")
        if mn < 0 or mx < 0 or mn > mx:
            raise ValidationError("0 <= min <= max")
        new_cameras[key] = {"min": mn, "max": mx}
    return {"reserve": reserve, "cameras": new_cameras}


def _validate_hold(body: Any) -> Hold:
    if not isinstance(body, dict):
        raise ValidationError("hold must be an object")
    for field in ("id", "camera", "from", "to"):
        if field not in body:
            raise ValidationError(f"hold needs {field}")

    hid = body["id"]
    if not isinstance(hid, str) or not NAME_RE.match(hid):
        raise ValidationError("bad id")
    camera = body["camera"]
    if not isinstance(camera, str):
        raise ValidationError("camera must be a string")
    frm, to = body["from"], body["to"]
    if not _is_int(frm) or not _is_int(to):
        raise ValidationError("from and to must be integers")
    if frm < 0 or to < 0:
        raise ValidationError("from and to must be >= 0")
    if not frm < to:
        raise ValidationError("from must be < to")
    return {"id": hid, "camera": camera, "from": frm, "to": to}


# --- segment discovery -------------------------------------------------------


class Segment:
    """A valid video file: its camera, time range and path.

    The range is read from the file name, so no `stat` is needed to know when a
    segment covers.
    """

    __slots__ = ("camera", "start", "length", "end", "path")

    def __init__(self, camera: str, start: int, length: int, path: str) -> None:
        self.camera = camera
        self.start = start
        self.length = length
        self.end = start + length
        self.path = path


def scan_segments(video_dir: str) -> list[Segment]:
    """Return every real segment under ``video_dir``.

    Cameras are real directories whose names match the rule; segments are real
    files (never links) whose names match the rule.  Anything else -- other
    names, temporary files, links, deeper paths -- is skipped and never touched.
    """
    segments: list[Segment] = []
    try:
        root = os.scandir(video_dir)
    except OSError:
        return segments
    with root:
        for root_entry in root:
            try:
                if not root_entry.is_dir(follow_symlinks=False):
                    continue
            except OSError:
                continue
            camera = root_entry.name
            if not NAME_RE.match(camera):
                continue
            try:
                files = os.scandir(root_entry.path)
            except OSError:
                continue
            with files:
                for file_entry in files:
                    try:
                        # is_file(follow_symlinks=False) is False for links,
                        # directories and anything not a regular file.
                        if not file_entry.is_file(follow_symlinks=False):
                            continue
                    except OSError:
                        continue
                    match = SEG_RE.match(file_entry.name)
                    if match is None:
                        continue
                    start = int(match.group(1))
                    length = int(match.group(2))
                    if not SEG_MIN_MS <= length <= SEG_MAX_MS:
                        continue
                    segments.append(Segment(camera, start, length, file_entry.path))
    return segments


# --- free space --------------------------------------------------------------


def free_bytes(path: str) -> int:
    """Bytes an ordinary user can still write to the disk holding ``path``."""
    stat = os.statvfs(path)
    return stat.f_bavail * stat.f_frsize


# --- clock -------------------------------------------------------------------


def read_clock(clock_file: str) -> Tuple[int, bool]:
    """Return (milliseconds, ok).

    ``ok`` is False when the clock cannot be read as a whole number (missing,
    unreadable, empty, or not all digits).
    """
    try:
        with open(clock_file, "rb") as handle:
            raw = handle.read()
    except OSError:
        return 0, False
    text = raw.decode("ascii", "ignore").strip()
    if DIGITS_RE.match(text):
        return int(text), True
    return 0, False


# --- retention policy (state) ------------------------------------------------


class State:
    """The durable policy and holds, plus crash-safe persistence.

    The on-disk record is a single checksummed snapshot rewritten atomically
    (temp file + ``fsync`` + ``rename`` + directory ``fsync``).  A rename is
    atomic, so the snapshot file is always a complete, valid record -- either
    the old one or the new one, never a torn write.  Any other corruption (a
    flipped byte, a truncation, an emptied file) breaks the checksum and is
    reported as damaged.
    """

    def __init__(self, state_dir: str) -> None:
        self.state_dir = state_dir
        self.lock = threading.RLock()
        self.mode = "no_policy"  # no_policy | running | damaged
        self.policy: Optional[Policy] = None
        self.holds: list[Hold] = []
        self._load()

    # -- persistence ---------------------------------------------------------

    def _load(self) -> None:
        path = os.path.join(self.state_dir, "state")
        if not os.path.exists(path):
            self.mode = "no_policy"
            return
        try:
            with open(path, "rb") as handle:
                data = handle.read()
        except OSError:
            self.mode = "damaged"
            return
        if not data:
            self.mode = "damaged"  # emptied file
            return
        try:
            if not data:
                raise ValueError("empty file")
            if not data.endswith(b"\n"):
                raise ValueError("missing end")
            body = data[:-1]
            sep = body.rfind(b"\n")
            if sep == -1:
                raise ValueError("no frame boundary")
            payload = body[:sep]
            digest = body[sep + 1:]
            if len(digest) != 64:
                raise ValueError("bad digest length")
            digest_text = digest.decode("ascii")
            if hashlib.sha256(payload).hexdigest() != digest_text:
                raise ValueError("checksum mismatch")
            obj = json.loads(payload.decode("utf-8"))
            if not isinstance(obj, dict):
                raise ValueError("not an object")
            policy = _validate_policy(obj.get("policy"))  # raises -> damaged
            holds = obj.get("holds")
            if not isinstance(holds, list):
                raise ValueError("holds not a list")
            clean: list[Hold] = []
            for item in holds:
                if (
                    isinstance(item, dict)
                    and _is_int(item.get("from", 0))
                    and _is_int(item.get("to", 0))
                    and isinstance(item.get("id"), str)
                    and isinstance(item.get("camera"), str)
                ):
                    clean.append(item)
        except (ValueError, UnicodeDecodeError, ValidationError):
            self.mode = "damaged"
            return
        self.policy = policy
        self.holds = clean
        self.mode = "running"

    @staticmethod
    def _serialize(policy: Policy, holds: list[Hold]) -> bytes:
        payload = json.dumps(
            {"policy": policy, "holds": holds},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        digest = hashlib.sha256(payload).hexdigest().encode("ascii")
        return payload + b"\n" + digest + b"\n"

    def _persist(self, data: bytes) -> bool:
        """Write ``data`` as the snapshot atomically.  False on a full state disk."""
        tmp = os.path.join(
            self.state_dir,
            f"state.tmp.{os.getpid()}.{threading.get_ident()}",
        )
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, data)
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp, os.path.join(self.state_dir, "state"))
            dir_fd = os.open(self.state_dir, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            return False
        return True

    # -- changes -------------------------------------------------------------

    def apply_policy(self, body: Any) -> int:
        with self.lock:
            if self.mode == "damaged":
                return 503
            try:
                policy = _validate_policy(body)  # raises -> 400
            except ValidationError:
                return 400
            data = self._serialize(policy, self.holds)
            if not self._persist(data):  # full state disk: change nothing
                return 507
            self.policy = policy
            self.mode = "running"
        return 200

    def apply_hold(self, body: Any) -> int:
        with self.lock:
            if self.mode == "damaged":
                return 503
            try:
                hold = _validate_hold(body)  # raises -> 400
            except ValidationError:
                return 400
            for existing in self.holds:
                if existing["id"] == hold["id"]:
                    if existing == hold:
                        return 200  # the same again
                    return 409  # same id, anything different
            new_holds = self.holds + [hold]
            data = self._serialize(self.policy, new_holds)
            if not self._persist(data):
                return 507
            self.holds = new_holds
        return 200

    def delete_hold(self, hold_id: str) -> int:
        with self.lock:
            if self.mode == "damaged":
                return 503
            kept = [h for h in self.holds if h["id"] != hold_id]
            if len(kept) == len(self.holds):
                return 404
            data = self._serialize(self.policy, kept)
            if not self._persist(data):
                return 507
            self.holds = kept
        return 200

    def list_holds(self) -> list[Hold]:
        with self.lock:
            return sorted(self.holds, key=lambda h: h["id"])

    # -- status --------------------------------------------------------------

    def status(self, free: int, reserve: int) -> str:
        with self.lock:
            if self.mode != "running":
                return "stopped"
            return "short" if free < reserve else "ok"


# --- hold overlap ------------------------------------------------------------


def held_paths(segments: list[Segment], holds: list[Hold]) -> set[str]:
    """Paths of segments that overlap any hold."""
    held: set[str] = set()
    for seg in segments:
        for hold in holds:
            if hold["camera"] == seg.camera and seg.start < hold["to"] and hold["from"] < seg.end:
                held.add(seg.path)
                break
    return held


def camera_cfg(cameras: dict[str, CameraCfg], camera: str) -> CameraCfg:
    return cameras[camera] if camera in cameras else cameras["*"]


# --- the sweep ---------------------------------------------------------------


class Retention:
    def __init__(self, state_dir: str, video_dir: str, clock_file: str, sweep_interval: float = 0.2) -> None:
        self.state = State(state_dir)
        self.video_dir = video_dir
        self.clock_file = clock_file
        self.sweep_interval = sweep_interval
        self._stop = False

    def sweep(self) -> None:
        """Delete now-expired and too-full segments.  Idempotent and safe."""
        with self.state.lock:
            if self.state.mode != "running":
                return
            policy = self.state.policy
            reserve = policy["reserve"]
            cameras = policy["cameras"]
            holds = self.state.holds
        if not cameras or "*" not in cameras:
            return

        clock_ms, clock_ok = read_clock(self.clock_file)
        segments = scan_segments(self.video_dir)

        # The clock may be wrong; never treat it as later than 10 minutes after
        # the newest segment of any camera.
        now = None
        if clock_ok:
            newest_end = max((seg.end for seg in segments), default=None)
            if newest_end is not None:
                now = min(clock_ms, newest_end + NEWEST_CAP_MS)

        free = free_bytes(self.video_dir)
        held = held_paths(segments, holds)
        to_delete: list[Tuple[int, str]] = []
        selected: set[str] = set()

        # Rule 3 (age): ended more than `max` ago.  Credit the space these free
        # so the space rule does not over-delete.
        age_freed = 0
        if now is not None:
            for seg in segments:
                if seg.path in held:
                    continue
                cfg = camera_cfg(cameras, seg.camera)
                if seg.end < now - cfg["max"] * 1000:
                    try:
                        age_freed += os.lstat(seg.path).st_size
                    except OSError:
                        pass
                    selected.add(seg.path)
                    to_delete.append((seg.start, seg.path))

        # Rule 2 (space): only when short, oldest start first — ended more than
        # the camera `min` ago, then the rest.
        if free + age_freed < reserve:
            min_first: list[Tuple[int, str]] = []
            rest: list[Tuple[int, str]] = []
            for seg in segments:
                if seg.path in held or seg.path in selected:
                    continue
                cfg = camera_cfg(cameras, seg.camera)
                if now is not None and seg.end < now - cfg["min"] * 1000:
                    min_first.append((seg.start, seg.path))
                else:
                    rest.append((seg.start, seg.path))
            min_first.sort()
            rest.sort()
            for start, path in min_first + rest:
                if free + age_freed >= reserve:
                    break
                selected.add(path)
                to_delete.append((start, path))

        # Oldest start first over all cameras together; never delete a held one.
        to_delete.sort()
        for _, path in to_delete:
            try:
                stat = os.lstat(path)
                os.remove(path)
                free += stat.st_size
            except OSError:
                # A file that cannot be deleted never stops the others.
                continue

    def run(self) -> None:
        while not self._stop:
            time.sleep(self.sweep_interval)
            try:
                self.sweep()
            except Exception:
                # The sweep must never take the server down.
                pass


# --- HTTP --------------------------------------------------------------------


def _make_handler(retention: Retention) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "retention/1.0"
        protocol_version = "HTTP/1.1"

        def log_message(self, *args: Any) -> None:  # keep output quiet
            pass

        # -- helpers -------------------------------------------------------

        def _send(self, code: int, obj: Any) -> None:
            body = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _read_json(self) -> Optional[Any]:
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            if not raw.strip():
                raise ValueError("empty body")
            return json.loads(raw.decode("utf-8"))

        # -- routing -------------------------------------------------------

        def _dispatch(self, method: str) -> None:
            path = self.path.split("?", 1)[0]
            if path == "/policy":
                if method == "PUT":
                    return self._put_policy()
                return self._method_not_allowed()
            if path == "/hold":
                if method == "PUT":
                    return self._put_hold()
                return self._method_not_allowed()
            if path == "/holds":
                if method == "GET":
                    return self._get_holds()
                return self._method_not_allowed()
            if path == "/status":
                if method == "GET":
                    return self._get_status()
                return self._method_not_allowed()
            match = _HOLD_ID_RE.match(path)
            if match:
                if method == "DELETE":
                    return self._delete_hold(match.group(1))
                return self._method_not_allowed()
            return self._send(404, {"error": "not found"})

        def _method_not_allowed(self) -> None:
            self._send(405, {"error": "method not allowed"})

        # -- handlers ------------------------------------------------------

        def _put_policy(self) -> None:
            try:
                body = self._read_json()
            except (ValueError, UnicodeDecodeError):
                return self._send(400, {"error": "malformed"})
            code = retention.state.apply_policy(body)
            if code == 400:
                return self._send(400, {"error": "malformed policy"})
            self._send(code, {})

        def _put_hold(self) -> None:
            try:
                body = self._read_json()
            except (ValueError, UnicodeDecodeError):
                return self._send(400, {"error": "malformed"})
            code = retention.state.apply_hold(body)
            messages = {400: "malformed hold", 409: "conflict"}
            if code in messages:
                return self._send(code, {"error": messages[code]})
            self._send(code, {})

        def _delete_hold(self, hold_id: str) -> None:
            code = retention.state.delete_hold(hold_id)
            if code == 404:
                return self._send(404, {"error": "not found"})
            if code == 503:
                return self._send(503, {"error": "records damaged"})
            self._send(code, {})

        def _get_holds(self) -> None:
            self._send(200, {"holds": retention.state.list_holds()})

        def _get_status(self) -> None:
            free = free_bytes(self.video_dir)
            segments = scan_segments(self.video_dir)
            held = held_paths(segments, retention.state.holds)
            total_bytes = 0
            for seg in segments:
                try:
                    total_bytes += os.lstat(seg.path).st_size
                except OSError:
                    continue
            with retention.state.lock:
                reserve = retention.state.policy["reserve"] if retention.state.mode == "running" else 0
            self._send(
                200,
                {
                    "state": retention.state.status(free, reserve),
                    "free": free,
                    "segments": len(segments),
                    "bytes": total_bytes,
                    "held": len(held),
                },
            )

        # -- method entry points ------------------------------------------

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

    return Handler


# --- entry point -------------------------------------------------------------


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    video_dir = os.environ.get("VIDEO_DIR", "/tmp/video")
    state_dir = os.environ.get("STATE_DIR", "/tmp/state")
    clock_file = os.environ.get("CLOCK_FILE", "/tmp/clock")

    os.makedirs(state_dir, exist_ok=True)

    retention = Retention(state_dir, video_dir, clock_file)
    handler = _make_handler(retention)
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    server.daemon_threads = True

    sweeper = threading.Thread(target=retention.run, daemon=True)
    sweeper.start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        retention._stop = True
        server.server_close()


if __name__ == "__main__":
    main()
