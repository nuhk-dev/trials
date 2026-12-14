"""Retention: deletes old video segments so the video disk never fills, and
never deletes video it must keep.

HTTP service on 127.0.0.1:$PORT. Video lives in $VIDEO_DIR; durable records
(policy + holds) live in $STATE_DIR on a separate small disk. The current time
comes from $CLOCK_FILE (Unix milliseconds), never the system clock.
"""
from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Iterable, override
from urllib.parse import urlsplit

CAMERA_RE = re.compile(r"[a-z0-9-]{1,40}")
SEGMENT_RE = re.compile(r"([0-9]{13})-([1-9][0-9]{0,4})\.mp4")
CLOCK_RE = re.compile(r"-?[0-9]+")
HEX64_RE = re.compile(r"[0-9a-f]{64}")

MAX_BODY = 1 << 20
STATE_FILE = "state.json"
TMP_FILE = "state.json.tmp"
CAP_MS = 600_000  # rule 4: time never later than newest segment end + 10 min

Mode = str  # "fresh" (no policy yet) | "damaged" | "ok"


@dataclass(frozen=True)
class CamRule:
    min_s: int
    max_s: int


@dataclass(frozen=True)
class Policy:
    reserve: int
    cameras: dict[str, CamRule]

    def rule_for(self, camera: str) -> CamRule:
        return self.cameras.get(camera, self.cameras["*"])


@dataclass(frozen=True)
class Hold:
    id: str
    camera: str
    from_ms: int
    to_ms: int


@dataclass(frozen=True)
class Segment:
    camera: str
    start: int
    length: int
    size: int
    path: str

    @property
    def end(self) -> int:
        return self.start + self.length


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def parse_policy(body: dict[str, Any]) -> Policy | None:
    """Return a valid Policy, or None if the body is malformed."""
    if set(body) != {"reserve", "cameras"}:
        return None
    reserve = body["reserve"]
    if not _is_int(reserve) or reserve < 0:
        return None
    cameras = body["cameras"]
    if not isinstance(cameras, dict) or "*" not in cameras:
        return None
    rules: dict[str, CamRule] = {}
    for name, rule in cameras.items():
        if not isinstance(name, str):
            return None
        if name != "*" and not CAMERA_RE.fullmatch(name):
            return None
        if not isinstance(rule, dict) or set(rule) != {"min", "max"}:
            return None
        low, high = rule["min"], rule["max"]
        if not _is_int(low) or not _is_int(high) or low < 0 or low > high:
            return None
        rules[name] = CamRule(low, high)
    return Policy(reserve, rules)


def parse_hold(body: dict[str, Any]) -> Hold | None:
    """Return a valid Hold, or None if the body is malformed."""
    if set(body) != {"id", "camera", "from", "to"}:
        return None
    hid, camera = body["id"], body["camera"]
    low, high = body["from"], body["to"]
    if not isinstance(hid, str) or not CAMERA_RE.fullmatch(hid):
        return None
    if not isinstance(camera, str) or not CAMERA_RE.fullmatch(camera):
        return None
    if not _is_int(low) or not _is_int(high) or low < 0 or high < 0 or low >= high:
        return None
    return Hold(hid, camera, low, high)


def _policy_to_obj(policy: Policy | None) -> dict[str, Any] | None:
    if policy is None:
        return None
    return {
        "reserve": policy.reserve,
        "cameras": {
            name: {"min": rule.min_s, "max": rule.max_s}
            for name, rule in policy.cameras.items()
        },
    }


def state_bytes(policy: Policy | None, holds: dict[str, Hold]) -> bytes:
    """Durable record format: sha256 of the JSON payload, a newline, the payload.

    Any changed byte, missing end, or emptied file fails verification.
    """
    obj: dict[str, Any] = {
        "policy": _policy_to_obj(policy),
        "holds": [
            {"id": h.id, "camera": h.camera, "from": h.from_ms, "to": h.to_ms}
            for h in sorted(holds.values(), key=lambda h: h.id)
        ],
    }
    text = json.dumps(obj, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return (digest + "\n" + text).encode("utf-8")


def parse_state(data: bytes) -> tuple[Policy | None, dict[str, Hold]] | None:
    """Return (policy, holds) if the record verifies, else None (damaged)."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    digest, sep, payload = text.partition("\n")
    if not sep:
        return None
    if not HEX64_RE.fullmatch(digest):
        return None
    if hashlib.sha256(payload.encode("utf-8")).hexdigest() != digest:
        return None
    try:
        obj = json.loads(payload)
    except ValueError:
        return None
    if not isinstance(obj, dict) or set(obj) != {"policy", "holds"}:
        return None
    raw_policy = obj["policy"]
    policy: Policy | None = None
    if raw_policy is not None:
        if not isinstance(raw_policy, dict):
            return None
        policy = parse_policy(raw_policy)
        if policy is None:
            return None
    raw_holds = obj["holds"]
    if not isinstance(raw_holds, list):
        return None
    holds: dict[str, Hold] = {}
    for item in raw_holds:
        hold = parse_hold(item) if isinstance(item, dict) else None
        if hold is None or hold.id in holds:
            return None
        holds[hold.id] = hold
    return policy, holds


def scan_segments(video_dir: str) -> list[Segment]:
    """List real segments: $VIDEO_DIR/<camera>/<13digits>-<length>.mp4.

    Cameras must be real directories (not links) with valid names; files must
    be regular files (not links). Nothing deeper is ever looked at.
    """
    segs: list[Segment] = []
    try:
        cameras = list(os.scandir(video_dir))
    except OSError:
        return segs
    for cam in cameras:
        try:
            if not cam.is_dir(follow_symlinks=False):
                continue
        except OSError:
            continue
        if not CAMERA_RE.fullmatch(cam.name):
            continue
        try:
            entries = list(os.scandir(cam.path))
        except OSError:
            continue
        for entry in entries:
            match = SEGMENT_RE.fullmatch(entry.name)
            if match is None:
                continue
            length = int(match.group(2))
            if length > 60_000:
                continue
            try:
                if not entry.is_file(follow_symlinks=False):
                    continue
                size = entry.stat(follow_symlinks=False).st_size
            except OSError:
                continue
            segs.append(Segment(cam.name, int(match.group(1)), length, size, entry.path))
    return segs


def held_index(holds: Iterable[Hold]) -> dict[str, list[tuple[int, int]]]:
    idx: dict[str, list[tuple[int, int]]] = {}
    for hold in holds:
        idx.setdefault(hold.camera, []).append((hold.from_ms, hold.to_ms))
    return idx


def is_held(idx: dict[str, list[tuple[int, int]]], seg: Segment) -> bool:
    """[start, end) overlapping [from, to) on the same camera."""
    return any(low < seg.end and seg.start < high for low, high in idx.get(seg.camera, ()))


class Service:
    """Holds the policy + holds, persists them durably, and runs retention."""

    def __init__(self, video_dir: str, state_dir: str, clock_file: str,
                 sweep_interval: float = 0.25) -> None:
        self.video_dir = video_dir
        self.state_dir = state_dir
        self.clock_file = clock_file
        self.sweep_interval = sweep_interval
        # Test hook: called with each Segment that is deleted.
        self._on_delete: Callable[[Segment], None] | None = None
        self._lock = threading.Lock()
        self._mode: Mode = "fresh"
        self._policy: Policy | None = None
        self._holds: dict[str, Hold] = {}
        # Overlap index of self._holds, kept in step with it under _lock so a
        # deletion decision always sees the holds committed so far.
        self._held_idx: dict[str, list[tuple[int, int]]] = {}
        self._thread: threading.Thread | None = None
        try:
            os.makedirs(state_dir, exist_ok=True)
        except OSError:
            pass
        try:  # a temp file left here is ours from a crash; the final file is untouched
            os.unlink(os.path.join(state_dir, TMP_FILE))
        except OSError:
            pass
        self._load()

    # ---- loading / persisting ----

    def _load(self) -> None:
        path = os.path.join(self.state_dir, STATE_FILE)
        try:
            with open(path, "rb") as handle:
                data = handle.read()
        except FileNotFoundError:
            self._mode = "fresh"
            return
        except OSError:
            self._mode = "damaged"  # records cannot be read
            return
        parsed = parse_state(data)
        if parsed is None:
            self._mode = "damaged"
            return
        policy, holds = parsed
        self._policy = policy
        self._holds = holds
        self._held_idx = held_index(holds.values())
        self._mode = "ok" if policy is not None else "fresh"

    def _persist_code(self, policy: Policy | None, holds: dict[str, Hold]) -> int:
        try:
            return self._persist(policy, holds)
        except OSError as exc:
            if exc.errno in (errno.ENOSPC, errno.EDQUOT, errno.EFBIG):
                return 507
            return 500

    def _persist(self, policy: Policy | None, holds: dict[str, Hold]) -> int:
        """Write the record atomically and durably. Returns an HTTP code."""
        data = state_bytes(policy, holds)
        final = os.path.join(self.state_dir, STATE_FILE)
        tmp = os.path.join(self.state_dir, TMP_FILE)
        fd = -1
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
            view = memoryview(data)
            while view:
                written = os.write(fd, view)
                view = view[written:]
            os.fsync(fd)  # bytes on the disk before the name exists
            os.close(fd)
            fd = -1
            os.replace(tmp, final)  # atomic: readers see old or new, never a mix
            dfd = os.open(self.state_dir, os.O_RDONLY)
            try:
                os.fsync(dfd)  # the rename itself is on the disk
            finally:
                os.close(dfd)
            return 200
        except OSError as exc:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
            try:
                os.unlink(tmp)
            except OSError:
                pass
            if exc.errno in (errno.ENOSPC, errno.EDQUOT, errno.EFBIG):
                return 507
            return 500

    # ---- API operations (lock held while deciding and storing) ----

    def put_policy(self, body: dict[str, Any]) -> int:
        policy = parse_policy(body)
        if policy is None:
            return 400
        with self._lock:
            if self._mode == "damaged":
                return 503
            code = self._persist_code(policy, self._holds)
            if code == 200:
                self._policy = policy
                self._mode = "ok"
            return code

    def put_hold(self, body: dict[str, Any]) -> int:
        hold = parse_hold(body)
        if hold is None:
            return 400
        with self._lock:
            if self._mode == "damaged":
                return 503
            current = self._holds.get(hold.id)
            if current == hold:
                return 200  # already stored durably; nothing to write
            if current is not None:
                return 409
            new_holds = dict(self._holds)
            new_holds[hold.id] = hold
            code = self._persist_code(self._policy, new_holds)
            if code == 200:
                # visible to every later deletion check before the 200 is sent
                self._holds = new_holds
                self._held_idx = held_index(new_holds.values())
            return code

    def delete_hold(self, hold_id: str) -> int:
        if not CAMERA_RE.fullmatch(hold_id):
            return 404
        with self._lock:
            if self._mode == "damaged":
                return 503
            if hold_id not in self._holds:
                return 404
            new_holds = dict(self._holds)
            del new_holds[hold_id]
            code = self._persist_code(self._policy, new_holds)
            if code == 200:
                self._holds = new_holds
                self._held_idx = held_index(new_holds.values())
            return code

    def get_holds(self) -> list[dict[str, Any]]:
        with self._lock:
            holds = list(self._holds.values())
        return [
            {"id": h.id, "camera": h.camera, "from": h.from_ms, "to": h.to_ms}
            for h in sorted(holds, key=lambda h: h.id)
        ]

    # ---- status ----

    def free_bytes(self) -> int | None:
        """Bytes an ordinary user can still write to the video disk."""
        try:
            info = os.statvfs(self.video_dir)
        except OSError:
            return None
        return info.f_bavail * info.f_frsize

    def read_clock(self) -> int | None:
        """Current time in Unix ms from the clock file; None if unreadable."""
        try:
            with open(self.clock_file, "rb") as handle:
                text = handle.read().decode("utf-8").strip()
        except (OSError, UnicodeDecodeError):
            return None
        if not CLOCK_RE.fullmatch(text):
            return None
        return int(text)

    def status(self) -> dict[str, Any]:
        with self._lock:
            mode, policy, holds = self._mode, self._policy, list(self._holds.values())
        free = self.free_bytes()
        segs = scan_segments(self.video_dir)
        idx = held_index(holds)
        held = sum(1 for seg in segs if is_held(idx, seg))
        if mode != "ok":
            state = "stopped"
        elif free is None or (policy is not None and free < policy.reserve):
            state = "short"
        else:
            state = "ok"
        return {
            "state": state,
            "free": free if free is not None else 0,
            "segments": len(segs),
            "bytes": sum(seg.size for seg in segs),
            "held": held,
        }

    # ---- retention ----

    def _delete_if_free(self, seg: Segment) -> bool:
        """Unlink one segment, deciding under the API lock.

        The live-hold check for each file runs at the moment of unlinking,
        inside the same lock that PUT/DELETE /hold commits new holds under.
        A hold answered 200 therefore can never race with an in-flight
        sweep: every later check sees it and skips the file (rule 1).
        """
        with self._lock:
            if is_held(self._held_idx, seg):
                return False  # rule 1
            try:
                os.unlink(seg.path)
            except OSError:
                return False  # rule 5: one bad file never stops the others
        if self._on_delete is not None:
            self._on_delete(seg)
        return True

    def sweep_once(self) -> None:
        """Apply rules 1-4 once. Deletes nothing unless the record is sane."""
        with self._lock:
            mode, policy = self._mode, self._policy
        if mode != "ok" or policy is None:
            return  # rule 6: before a policy, or with damaged records
        segs = scan_segments(self.video_dir)
        clock = self.read_clock()
        newest_end = max((seg.end for seg in segs), default=None)
        eff: int | None = None
        if clock is not None:
            eff = clock
            if newest_end is not None:
                eff = min(eff, newest_end + CAP_MS)  # rule 4 cap

        def past(seconds: int, seg: Segment) -> bool:
            # "ended more than `seconds` ago"; False when the clock is unreadable
            return eff is not None and eff - seg.end > seconds * 1000

        # Rule 3: age.
        if eff is not None:
            for seg in segs:
                if past(policy.rule_for(seg.camera).max_s, seg):
                    self._delete_if_free(seg)

        # Rule 2: space.
        free = self.free_bytes()
        if free is None or free < policy.reserve:
            ordered = sorted(segs, key=lambda s: s.start)
            mins = {seg: past(policy.rule_for(seg.camera).min_s, seg) for seg in ordered}
            for phase in (True, False):  # first past-min, then the rest
                for seg in ordered:
                    current = self.free_bytes()
                    if current is not None and current >= policy.reserve:
                        return
                    if mins[seg] != phase:
                        continue
                    self._delete_if_free(seg)

    def start_loop(self) -> None:
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _space_short(self) -> bool:
        """True when the video disk is currently under the reserve."""
        with self._lock:
            policy = self._policy if self._mode == "ok" else None
        if policy is None:
            return False
        free = self.free_bytes()
        return free is not None and free < policy.reserve

    def _loop(self) -> None:
        while True:
            started = time.monotonic()
            try:
                self.sweep_once()
            except Exception:
                pass
            # "being short starts to be put right within half a second": when
            # the disk is still under the reserve, start the next sweep soon
            delay = self.sweep_interval
            if self._space_short():
                delay = min(delay, 0.05)
            time.sleep(max(0.0, delay - (time.monotonic() - started)))


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    service: Service

    @override
    def log_message(self, format: str, *args: Any) -> None:
        pass

    def _send_json(self, code: int, obj: Any) -> None:
        data = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _read_json_body(self) -> dict[str, Any] | None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.close_connection = True
            return None
        if length < 0 or length > MAX_BODY:
            self.close_connection = True
            return None
        data = self.rfile.read(length)
        try:
            obj = json.loads(data)
        except ValueError:
            return None
        return obj if isinstance(obj, dict) else None

    def _handle_json(self, op: Callable[[dict[str, Any]], int]) -> None:
        body = self._read_json_body()
        if body is None:
            self._send_json(400, {"error": "malformed request"})
        else:
            self._send_json(op(body), {})

    def _route(self, method: str) -> None:
        path = urlsplit(self.path).path
        service = self.service
        is_hold_id = path.startswith("/hold/") and "/" not in path[len("/hold/"):]
        known = path in ("/policy", "/hold", "/holds", "/status")
        if not known and not is_hold_id:
            self._send_json(404, {"error": "not found"})
        elif path == "/policy" and method == "PUT":
            self._handle_json(service.put_policy)
        elif path == "/hold" and method == "PUT":
            self._handle_json(service.put_hold)
        elif is_hold_id and method == "DELETE":
            self._send_json(service.delete_hold(path[len("/hold/"):]), {})
        elif path == "/holds" and method == "GET":
            self._send_json(200, {"holds": service.get_holds()})
        elif path == "/status" and method == "GET":
            self._send_json(200, service.status())
        else:
            self._send_json(405, {"error": "method not allowed"})

    def do_GET(self) -> None:
        self._route("GET")

    def do_PUT(self) -> None:
        self._route("PUT")

    def do_DELETE(self) -> None:
        self._route("DELETE")

    def do_POST(self) -> None:
        self._route("POST")

    def do_HEAD(self) -> None:
        self._route("HEAD")

    def do_OPTIONS(self) -> None:
        self._route("OPTIONS")

    def do_PATCH(self) -> None:
        self._route("PATCH")

    def do_TRACE(self) -> None:
        self._route("TRACE")


def make_server(service: Service, host: str, port: int) -> ThreadingHTTPServer:
    handler = type("BoundHandler", (Handler,), {"service": service})
    httpd = ThreadingHTTPServer((host, port), handler)
    httpd.daemon_threads = True
    return httpd


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    video_dir = os.environ.get("VIDEO_DIR", os.getcwd())
    state_dir = os.environ.get("STATE_DIR", os.path.join(os.getcwd(), "retention-state"))
    clock_file = os.environ.get("CLOCK_FILE", os.path.join(os.getcwd(), "clock"))
    service = Service(video_dir, state_dir, clock_file)
    service.start_loop()
    httpd = make_server(service, "127.0.0.1", port)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
