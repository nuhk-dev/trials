#!/usr/bin/env python3
"""Retention service: deletes old video segments so the video disk never fills,
and never deletes video that must be kept."""

import hashlib
import itertools
import json
import os
import re
import stat
import sys
import threading
import time
import traceback
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, ClassVar, TypeGuard

NAME_RE = re.compile(r"[a-z0-9-]{1,40}")
SEG_RE = re.compile(r"([0-9]{13})-([1-9][0-9]{0,4})\.mp4")
CLOCK_RE = re.compile(r"[0-9]{1,30}")
HEADER_RE = re.compile(rb"NUHK-RETENTION 1 ([0-9]{1,12}) ([0-9a-f]{64})")
RECORDS = "records"
RECORDS_TMP = "records.tmp"
CLOCK_CAP_MS = 600_000
MAX_LENGTH_MS = 60_000
MAX_BODY = 16 * 1024 * 1024

DELETE_GONE = -1
DELETE_KEPT = -2

Segment = tuple[int, int, str, int]  # (start, end, camera, size)
JsonObj = dict[str, Any]


class BadRequest(Exception):
    pass


def is_int(v: object) -> TypeGuard[int]:
    return isinstance(v, int) and not isinstance(v, bool)


def _reject_constant(_: str) -> Any:
    raise ValueError("non-finite number")


def parse_json(data: bytes) -> object:
    try:
        return json.loads(data.decode("utf-8"), parse_constant=_reject_constant)
    except (UnicodeDecodeError, ValueError, RecursionError) as e:
        raise BadRequest(str(e)) from e


@dataclass(frozen=True, slots=True)
class Policy:
    reserve: int
    cameras: dict[str, tuple[int, int]]  # camera -> (min seconds, max seconds)

    def limits(self, camera: str) -> tuple[int, int]:
        lim = self.cameras.get(camera)
        if lim is None:
            lim = self.cameras["*"]
        return lim

    def to_json(self) -> JsonObj:
        return {
            "reserve": self.reserve,
            "cameras": {k: {"min": v[0], "max": v[1]} for k, v in self.cameras.items()},
        }


@dataclass(frozen=True, slots=True)
class Hold:
    id: str
    camera: str
    start: int
    end: int

    def to_json(self) -> JsonObj:
        return {"id": self.id, "camera": self.camera, "from": self.start, "to": self.end}


def parse_policy(obj: object) -> Policy:
    if not isinstance(obj, dict):
        raise BadRequest("policy must be an object")
    reserve = obj.get("reserve")
    cameras = obj.get("cameras")
    if not is_int(reserve) or reserve < 0:
        raise BadRequest("bad reserve")
    if not isinstance(cameras, dict) or "*" not in cameras:
        raise BadRequest("bad cameras")
    out: dict[str, tuple[int, int]] = {}
    for name, lim in cameras.items():
        if not isinstance(name, str) or (name != "*" and NAME_RE.fullmatch(name) is None):
            raise BadRequest("bad camera name")
        if not isinstance(lim, dict):
            raise BadRequest("bad camera limits")
        mn = lim.get("min")
        mx = lim.get("max")
        if not is_int(mn) or not is_int(mx) or mn < 0 or mn > mx:
            raise BadRequest("bad min/max")
        out[name] = (mn, mx)
    return Policy(reserve, out)


def parse_hold(obj: object) -> Hold:
    if not isinstance(obj, dict):
        raise BadRequest("hold must be an object")
    hid = obj.get("id")
    cam = obj.get("camera")
    frm = obj.get("from")
    to = obj.get("to")
    if not isinstance(hid, str) or NAME_RE.fullmatch(hid) is None:
        raise BadRequest("bad id")
    if not isinstance(cam, str) or NAME_RE.fullmatch(cam) is None:
        raise BadRequest("bad camera")
    if not is_int(frm) or not is_int(to) or frm < 0 or to < 0 or frm >= to:
        raise BadRequest("bad from/to")
    return Hold(hid, cam, frm, to)


def encode_records(policy: Policy | None, holds: dict[str, Hold]) -> bytes:
    doc: JsonObj = {
        "version": 1,
        "policy": None if policy is None else policy.to_json(),
        "holds": [holds[k].to_json() for k in sorted(holds)],
    }
    body = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
    header = b"NUHK-RETENTION 1 %d %s\n" % (len(body), hashlib.sha256(body).hexdigest().encode("ascii"))
    return header + body


def decode_records(data: bytes) -> tuple[Policy | None, dict[str, Hold]]:
    """Raises on any damage at all."""
    nl = data.find(b"\n")
    if nl < 0:
        raise ValueError("no header")
    m = HEADER_RE.fullmatch(data[:nl])
    if m is None:
        raise ValueError("bad header")
    body = data[nl + 1:]
    if len(body) != int(m.group(1)):
        raise ValueError("bad length")
    if hashlib.sha256(body).hexdigest().encode("ascii") != m.group(2):
        raise ValueError("bad checksum")
    doc = json.loads(body.decode("utf-8"), parse_constant=_reject_constant)
    if not isinstance(doc, dict) or doc.get("version") != 1:
        raise ValueError("bad version")
    if "policy" not in doc or "holds" not in doc:
        raise ValueError("missing fields")
    pol_obj = doc["policy"]
    policy = None if pol_obj is None else parse_policy(pol_obj)
    holds_obj = doc["holds"]
    if not isinstance(holds_obj, list):
        raise ValueError("bad holds")
    holds: dict[str, Hold] = {}
    for h in holds_obj:
        hold = parse_hold(h)
        if hold.id in holds:
            raise ValueError("duplicate hold")
        holds[hold.id] = hold
    return policy, holds


def index_holds(holds: dict[str, Hold]) -> dict[str, list[tuple[int, int]]]:
    out: dict[str, list[tuple[int, int]]] = {}
    for h in holds.values():
        out.setdefault(h.camera, []).append((h.start, h.end))
    return out


def overlaps(index: dict[str, list[tuple[int, int]]], cam: str, start: int, end: int) -> bool:
    for f, t in index.get(cam, ()):
        if f < end and start < t:
            return True
    return False


@dataclass(frozen=True, slots=True)
class Snapshot:
    generation: int
    segs: list[Segment]  # sorted by start (then end, camera)
    total_bytes: int
    held: int
    newest_end: int | None


class Service:
    def __init__(self, video_dir: str, state_dir: str, clock_file: str) -> None:
        self.video_dir = video_dir
        self.state_dir = state_dir
        self.clock_file = clock_file
        # `lock` guards policy, holds, hold_index, damaged and every unlink. It is
        # only ever held briefly: never across a write to the state disk, so a
        # slow or stalled save never blocks deleting, /status or /holds.
        self.lock = threading.Lock()
        # `save_lock` serialises changes and the records file. Order: save_lock, then lock.
        self.save_lock = threading.Lock()
        self.policy: Policy | None = None
        self.holds: dict[str, Hold] = {}
        self.hold_index: dict[str, list[tuple[int, int]]] = {}
        self.damaged = False
        self.snapshot: Snapshot | None = None
        self.generation = 0
        self.scan_now = threading.Event()
        # Deleter-thread only.
        self.gone: set[tuple[int, int, str]] = set()
        self.gone_gen = -1

    # ---------- records ----------

    def load(self) -> None:
        try:
            os.makedirs(self.state_dir, exist_ok=True)
        except OSError:
            pass
        path = os.path.join(self.state_dir, RECORDS)
        try:
            with open(path, "rb") as f:
                data = f.read()
        except FileNotFoundError:
            return
        except OSError:
            self.damaged = True
            return
        try:
            policy, holds = decode_records(data)
        except Exception:
            self.damaged = True
            return
        self.policy = policy
        self.holds = holds
        self.hold_index = index_holds(holds)

    def persist(self, policy: Policy | None, holds: dict[str, Hold]) -> bool:
        """Durably replace the records. Must be called with self.save_lock held
        (and not self.lock)."""
        data = encode_records(policy, holds)
        tmp = os.path.join(self.state_dir, RECORDS_TMP)
        path = os.path.join(self.state_dir, RECORDS)
        # A leftover temporary file from a cut save is never trusted or reused.
        try:
            os.unlink(tmp)
        except OSError:
            pass
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
            try:
                view = memoryview(data)
                while view:
                    n = os.write(fd, view)
                    if n <= 0:
                        raise OSError("short write")
                    view = view[n:]
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp, path)
        except OSError:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            return False
        try:
            dfd = os.open(self.state_dir, os.O_RDONLY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        except OSError:
            pass
        return True

    # ---------- API ----------

    def put_policy(self, obj: object) -> tuple[int, JsonObj]:
        policy = parse_policy(obj)
        with self.save_lock:
            with self.lock:
                if self.damaged:
                    return 503, {"error": "records damaged"}
                holds = self.holds
            # policy and holds only change under save_lock, so they are stable here.
            if not self.persist(policy, holds):
                return 507, {"error": "state disk full"}
            with self.lock:
                self.policy = policy
        self.scan_now.set()
        return 200, {}

    def put_hold(self, obj: object) -> tuple[int, JsonObj]:
        hold = parse_hold(obj)
        with self.save_lock:
            with self.lock:
                if self.damaged:
                    return 503, {"error": "records damaged"}
                existing = self.holds.get(hold.id)
                if existing is not None:
                    if existing == hold:
                        return 200, {}
                    return 409, {"error": "hold id exists with different values"}
                policy = self.policy
                new_holds = dict(self.holds)
                new_holds[hold.id] = hold
                # Protect what the new hold covers while it is being saved.
                self.hold_index = index_holds(new_holds)
            ok = self.persist(policy, new_holds)
            with self.lock:
                if ok:
                    self.holds = new_holds
                else:
                    self.hold_index = index_holds(self.holds)
        if not ok:
            return 507, {"error": "state disk full"}
        return 200, {}

    def delete_hold(self, hid: str) -> tuple[int, JsonObj]:
        with self.save_lock:
            with self.lock:
                if self.damaged:
                    return 503, {"error": "records damaged"}
                if hid not in self.holds:
                    return 404, {"error": "no such hold"}
                policy = self.policy
                new_holds = dict(self.holds)
                del new_holds[hid]
            # The hold keeps protecting its segments until the removal is on disk.
            if not self.persist(policy, new_holds):
                return 507, {"error": "state disk full"}
            with self.lock:
                self.holds = new_holds
                self.hold_index = index_holds(new_holds)
        return 200, {}

    def list_holds(self) -> tuple[int, JsonObj]:
        with self.lock:
            holds = self.holds
        return 200, {"holds": [holds[k].to_json() for k in sorted(holds)]}

    def status(self) -> tuple[int, JsonObj]:
        free = self.free_bytes()
        free_v = 0 if free is None else free
        with self.lock:
            policy = self.policy
            stopped = self.damaged or policy is None
        snap = self.snapshot
        if stopped or policy is None:
            state = "stopped"
        elif free_v < policy.reserve:
            state = "short"
        else:
            state = "ok"
        return 200, {
            "state": state,
            "free": free_v,
            "segments": 0 if snap is None else len(snap.segs),
            "bytes": 0 if snap is None else snap.total_bytes,
            "held": 0 if snap is None else snap.held,
        }

    # ---------- environment ----------

    def free_bytes(self) -> int | None:
        try:
            st = os.statvfs(self.video_dir)
        except OSError:
            return None
        return st.f_bavail * st.f_frsize

    def read_clock(self) -> int | None:
        try:
            with open(self.clock_file, "rb") as f:
                raw = f.read(4096)
        except OSError:
            return None
        if len(raw) >= 4096:
            return None
        try:
            text = raw.decode("ascii").strip()
        except UnicodeDecodeError:
            return None
        if CLOCK_RE.fullmatch(text) is None:
            return None
        return int(text)

    # ---------- scanning ----------

    def scan(self) -> list[Segment]:
        segs: list[Segment] = []
        cams: list[str] = []
        try:
            with os.scandir(self.video_dir) as it:
                for e in it:
                    try:
                        if NAME_RE.fullmatch(e.name) is not None and e.is_dir(follow_symlinks=False):
                            cams.append(e.name)
                    except OSError:
                        continue
        except OSError:
            return segs
        for cam in cams:
            try:
                dfd = os.open(os.path.join(self.video_dir, cam),
                              os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            except OSError:
                continue
            try:
                with os.scandir(dfd) as it:
                    for e in it:
                        m = SEG_RE.fullmatch(e.name)
                        if m is None:
                            continue
                        length = int(m.group(2))
                        if length > MAX_LENGTH_MS:
                            continue
                        try:
                            if not e.is_file(follow_symlinks=False):
                                continue
                            st = e.stat(follow_symlinks=False)
                        except OSError:
                            continue
                        if not stat.S_ISREG(st.st_mode):
                            continue
                        start = int(m.group(1))
                        segs.append((start, start + length, cam, st.st_size))
            except OSError:
                pass
            finally:
                os.close(dfd)
        segs.sort()
        return segs

    def publish(self, segs: list[Segment]) -> None:
        with self.lock:
            index = self.hold_index
        total = 0
        held = 0
        newest: int | None = None
        for start, end, cam, size in segs:
            total += size
            if newest is None or end > newest:
                newest = end
            if index and overlaps(index, cam, start, end):
                held += 1
        self.generation += 1
        self.snapshot = Snapshot(self.generation, segs, total, held, newest)

    def scanner_loop(self) -> None:
        while True:
            t0 = time.monotonic()
            try:
                self.publish(self.scan())
            except Exception:
                traceback.print_exc()
            elapsed = time.monotonic() - t0
            # A short minimum gap so a forced rescan cannot hog the CPU.
            time.sleep(0.25)
            self.scan_now.wait(timeout=max(0.0, 0.75 - elapsed))
            self.scan_now.clear()

    # ---------- deleting ----------

    def try_delete(self, cam: str, start: int, end: int) -> int:
        """Returns bytes freed (>= 0), DELETE_GONE or DELETE_KEPT."""
        name = f"{start}-{end - start}.mp4"
        with self.lock:
            if self.damaged or self.policy is None:
                return DELETE_KEPT
            if overlaps(self.hold_index, cam, start, end):
                return DELETE_KEPT
            try:
                dfd = os.open(os.path.join(self.video_dir, cam),
                              os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            except FileNotFoundError:
                return DELETE_GONE
            except OSError:
                return DELETE_KEPT
            try:
                st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
                if not stat.S_ISREG(st.st_mode):
                    return DELETE_GONE  # no longer a segment; never touch it
                os.unlink(name, dir_fd=dfd)
                return st.st_size
            except FileNotFoundError:
                return DELETE_GONE
            except OSError:
                return DELETE_KEPT
            finally:
                os.close(dfd)

    def space_pass(self, policy: Policy, snap: Snapshot, now_eff: int | None, free: int) -> None:
        reserve = policy.reserve
        first: list[Segment] = []
        rest: list[Segment] = []
        gone = self.gone
        for seg in snap.segs:
            if (seg[0], seg[1], seg[2]) in gone:
                continue
            if now_eff is not None and now_eff - seg[1] > policy.limits(seg[2])[0] * 1000:
                first.append(seg)
            else:
                rest.append(seg)
        deleted = 0
        for start, end, cam, _ in itertools.chain(first, rest):
            key = (start, end, cam)
            if key in gone:
                continue
            r = self.try_delete(cam, start, end)
            if r == DELETE_GONE:
                gone.add(key)
            elif r >= 0:
                gone.add(key)
                deleted += r
                cur = self.free_bytes()
                est = free + deleted
                now_free = est if cur is None else max(cur, est)
                if now_free >= reserve:
                    return
        # Ran out of known candidates while still short: look again soon.
        self.scan_now.set()

    def age_pass(self, policy: Policy, snap: Snapshot, now_eff: int) -> None:
        gone = self.gone
        for start, end, cam, _ in snap.segs:
            if now_eff - end <= policy.limits(cam)[1] * 1000:
                continue
            key = (start, end, cam)
            if key in gone:
                continue
            r = self.try_delete(cam, start, end)
            if r == DELETE_GONE or r >= 0:
                gone.add(key)

    def deleter_round(self, do_age: bool) -> None:
        with self.lock:
            policy = self.policy
            stopped = self.damaged
        if stopped or policy is None:
            return
        snap = self.snapshot
        if snap is None:
            return
        if snap.generation != self.gone_gen:
            self.gone.clear()
            self.gone_gen = snap.generation
        now = self.read_clock()
        now_eff: int | None = None
        if now is not None:
            now_eff = now if snap.newest_end is None else min(now, snap.newest_end + CLOCK_CAP_MS)
        free = self.free_bytes()
        if free is not None and free < policy.reserve:
            self.space_pass(policy, snap, now_eff, free)
        if do_age and now_eff is not None:
            self.age_pass(policy, snap, now_eff)

    def deleter_loop(self) -> None:
        last_age = 0.0
        while True:
            try:
                t = time.monotonic()
                do_age = t - last_age >= 0.5
                if do_age:
                    last_age = t
                self.deleter_round(do_age)
            except Exception:
                traceback.print_exc()
            time.sleep(0.1)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "retention"
    sys_version = ""
    service: ClassVar[Service]

    def log_message(self, format: str, *args: Any) -> None:
        return

    def do_GET(self) -> None:
        self.handle_any("GET")

    def do_PUT(self) -> None:
        self.handle_any("PUT")

    def do_DELETE(self) -> None:
        self.handle_any("DELETE")

    def do_POST(self) -> None:
        self.handle_any("POST")

    def do_PATCH(self) -> None:
        self.handle_any("PATCH")

    def do_HEAD(self) -> None:
        self.handle_any("HEAD")

    def do_OPTIONS(self) -> None:
        self.handle_any("OPTIONS")

    def read_body(self) -> bytes:
        te = self.headers.get("Transfer-Encoding")
        if te is not None and "chunked" in te.lower():
            parts: list[bytes] = []
            total = 0
            while True:
                line = self.rfile.readline(1024)
                if not line:
                    raise BadRequest("truncated chunk")
                try:
                    size = int(line.split(b";", 1)[0].strip(), 16)
                except ValueError as e:
                    raise BadRequest("bad chunk") from e
                if size < 0:
                    raise BadRequest("bad chunk")
                if size == 0:
                    while True:
                        trailer = self.rfile.readline(8192)
                        if trailer in (b"\r\n", b"\n", b""):
                            break
                    break
                total += size
                if total > MAX_BODY:
                    raise BadRequest("body too large")
                chunk = self.rfile.read(size)
                if len(chunk) != size:
                    raise BadRequest("truncated chunk")
                parts.append(chunk)
                self.rfile.readline(1024)
            return b"".join(parts)
        cl = self.headers.get("Content-Length")
        if cl is None:
            return b""
        try:
            n = int(cl.strip())
        except ValueError as e:
            raise BadRequest("bad content-length") from e
        if n < 0 or n > MAX_BODY:
            raise BadRequest("bad content-length")
        data = self.rfile.read(n) if n else b""
        if len(data) != n:
            raise BadRequest("truncated body")
        return data

    def handle_any(self, method: str) -> None:
        try:
            body = self.read_body()
        except BadRequest:
            self.close_connection = True
            self.send_json(400, {"error": "malformed body"}, method != "HEAD")
            return
        except OSError:
            self.close_connection = True
            return
        try:
            code, payload = self.dispatch(method, body)
        except BadRequest as e:
            code, payload = 400, {"error": f"malformed: {e}"}
        except Exception:
            traceback.print_exc()
            code, payload = 500, {"error": "internal error"}
        self.send_json(code, payload, method != "HEAD")

    def dispatch(self, method: str, body: bytes) -> tuple[int, JsonObj]:
        path = self.path.split("?", 1)[0]
        svc = self.service
        if path == "/policy":
            if method != "PUT":
                return 405, {"error": "method not allowed"}
            return svc.put_policy(parse_json(body))
        if path == "/hold":
            if method != "PUT":
                return 405, {"error": "method not allowed"}
            return svc.put_hold(parse_json(body))
        if path == "/holds":
            if method != "GET":
                return 405, {"error": "method not allowed"}
            return svc.list_holds()
        if path == "/status":
            if method != "GET":
                return 405, {"error": "method not allowed"}
            return svc.status()
        if path.startswith("/hold/"):
            hid = path[len("/hold/"):]
            if hid == "" or "/" in hid:
                return 404, {"error": "not found"}
            if method != "DELETE":
                return 405, {"error": "method not allowed"}
            if NAME_RE.fullmatch(hid) is None:
                return 404, {"error": "no such hold"}
            return svc.delete_hold(hid)
        return 404, {"error": "not found"}

    def send_json(self, code: int, payload: JsonObj, with_body: bool = True) -> None:
        data = json.dumps(payload).encode("utf-8")
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            if self.close_connection:
                self.send_header("Connection", "close")
            self.end_headers()
            if with_body:
                self.wfile.write(data)
            self.wfile.flush()
        except OSError:
            self.close_connection = True


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    video_dir = os.environ["VIDEO_DIR"]
    state_dir = os.environ["STATE_DIR"]
    clock_file = os.environ["CLOCK_FILE"]

    svc = Service(video_dir, state_dir, clock_file)
    svc.load()
    Handler.service = svc
    server = Server(("127.0.0.1", port), Handler)
    threading.Thread(target=svc.scanner_loop, name="scanner", daemon=True).start()
    threading.Thread(target=svc.deleter_loop, name="deleter", daemon=True).start()
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        sys.exit(0)


if __name__ == "__main__":
    main()
