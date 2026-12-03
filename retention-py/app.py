"""Retention service: deletes old video so the video disk never fills,
and never deletes video that is under a hold."""

from __future__ import annotations

import bisect
import hashlib
import json
import os
import re
import stat
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, cast

CAMERA_RE = re.compile(r"[a-z0-9-]{1,40}")
SEG_RE = re.compile(r"([0-9]{13})-([1-9][0-9]{0,4})\.mp4")
CLOCK_RE = re.compile(r"[0-9]+")
DIGITS_RE = re.compile(r"[0-9]+")
HEX64_RE = re.compile(rb"[0-9a-f]{64}")

MAGIC = b"NUHKRET1"
CLOCK_SLACK_MS = 10 * 60 * 1000
MAX_BODY = 8 * 1024 * 1024
SCAN_INTERVAL = 1.0
SPACE_INTERVAL = 0.1

HoldT = tuple[str, int, int]  # camera, from, to
IndexT = dict[str, tuple[list[int], list[int]]]


class BadRequest(Exception):
    pass


# ---------------------------------------------------------------- model


class Policy:
    __slots__ = ("reserve", "cameras", "default")

    def __init__(self, reserve: int, cameras: dict[str, tuple[int, int]]) -> None:
        self.reserve: int = reserve
        self.cameras: dict[str, tuple[int, int]] = cameras  # seconds
        self.default: tuple[int, int] = cameras["*"]

    def limits_ms(self, camera: str) -> tuple[int, int]:
        mn, mx = self.cameras.get(camera, self.default)
        return mn * 1000, mx * 1000

    def to_json(self) -> dict[str, Any]:
        return {
            "reserve": self.reserve,
            "cameras": {k: {"min": v[0], "max": v[1]} for k, v in self.cameras.items()},
        }


class Seg:
    __slots__ = ("camera", "name", "start", "end", "size", "alloc", "gone")

    def __init__(self, camera: str, name: str, start: int, end: int, size: int, alloc: int) -> None:
        self.camera: str = camera
        self.name: str = name
        self.start: int = start
        self.end: int = end
        self.size: int = size
        self.alloc: int = alloc
        self.gone: bool = False


def is_int(v: object) -> bool:
    return type(v) is int


def parse_policy(obj: object) -> Policy:
    if not isinstance(obj, dict):
        raise BadRequest("policy must be an object")
    reserve = obj.get("reserve")
    cameras = obj.get("cameras")
    if not is_int(reserve) or cast(int, reserve) < 0:
        raise BadRequest("reserve")
    if not isinstance(cameras, dict) or "*" not in cameras:
        raise BadRequest("cameras")
    out: dict[str, tuple[int, int]] = {}
    for k, v in cameras.items():
        if not isinstance(k, str) or (k != "*" and not CAMERA_RE.fullmatch(k)):
            raise BadRequest("camera name")
        if not isinstance(v, dict):
            raise BadRequest("camera limits")
        mn = v.get("min")
        mx = v.get("max")
        if not is_int(mn) or not is_int(mx):
            raise BadRequest("min/max")
        mni = cast(int, mn)
        mxi = cast(int, mx)
        if not (0 <= mni <= mxi):
            raise BadRequest("min/max range")
        out[k] = (mni, mxi)
    return Policy(cast(int, reserve), out)


def parse_hold(obj: object) -> tuple[str, HoldT]:
    if not isinstance(obj, dict):
        raise BadRequest("hold must be an object")
    hid = obj.get("id")
    cam = obj.get("camera")
    frm = obj.get("from")
    to = obj.get("to")
    if not isinstance(hid, str) or not CAMERA_RE.fullmatch(hid):
        raise BadRequest("id")
    if not isinstance(cam, str) or not CAMERA_RE.fullmatch(cam):
        raise BadRequest("camera")
    if not is_int(frm) or not is_int(to):
        raise BadRequest("from/to")
    f = cast(int, frm)
    t = cast(int, to)
    if f < 0 or t < 0 or not f < t:
        raise BadRequest("from/to range")
    return hid, (cam, f, t)


def build_index(holds: dict[str, HoldT], extra: dict[str, HoldT] | None = None) -> IndexT:
    """Per camera, merged disjoint sorted intervals of all holds
    (plus holds whose save is still in progress)."""
    per: dict[str, list[tuple[int, int]]] = {}
    items: list[HoldT] = list(holds.values())
    if extra:
        items.extend(extra.values())
    for cam, f, t in items:
        per.setdefault(cam, []).append((f, t))
    out: IndexT = {}
    for cam, ivs in per.items():
        ivs.sort()
        froms: list[int] = []
        tos: list[int] = []
        for f, t in ivs:
            if froms and f <= tos[-1]:
                if t > tos[-1]:
                    tos[-1] = t
            else:
                froms.append(f)
                tos.append(t)
        out[cam] = (froms, tos)
    return out


def is_held(index: IndexT, camera: str, start: int, end: int) -> bool:
    e = index.get(camera)
    if e is None:
        return False
    froms, tos = e
    i = bisect.bisect_right(tos, start)
    return i < len(froms) and froms[i] < end


def make_doc(policy: Policy | None, holds: dict[str, HoldT]) -> dict[str, Any]:
    return {
        "version": 1,
        "policy": policy.to_json() if policy is not None else None,
        "holds": [
            {"id": i, "camera": c, "from": f, "to": t}
            for i, (c, f, t) in sorted(holds.items())
        ],
    }


def read_doc(obj: object) -> tuple[Policy | None, dict[str, HoldT]]:
    if not isinstance(obj, dict) or obj.get("version") != 1:
        raise ValueError("bad doc")
    if "policy" not in obj or "holds" not in obj:
        raise ValueError("bad doc")
    p = obj["policy"]
    policy = None if p is None else parse_policy(p)
    hl = obj["holds"]
    if not isinstance(hl, list):
        raise ValueError("bad holds")
    holds: dict[str, HoldT] = {}
    for h in hl:
        hid, hv = parse_hold(h)
        if hid in holds:
            raise ValueError("duplicate hold")
        holds[hid] = hv
    return policy, holds


def _reject_constant(name: str) -> Any:
    raise ValueError("constant not allowed: " + name)


def parse_json(data: bytes) -> Any:
    return json.loads(data.decode("utf-8"), parse_constant=_reject_constant)


# ---------------------------------------------------------------- records


class Store:
    """One record file with a length and SHA-256 header; replaced atomically."""

    def __init__(self, state_dir: str) -> None:
        self.dir = state_dir
        self.path = os.path.join(state_dir, "retention.rec")
        self.tmp = os.path.join(state_dir, "retention.rec.tmp")
        self.expected: bytes | None = None

    @staticmethod
    def encode(doc: dict[str, Any]) -> bytes:
        body = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
        digest = hashlib.sha256(body).hexdigest().encode("ascii")
        return MAGIC + b" " + str(len(body)).encode("ascii") + b" " + digest + b"\n" + body

    @staticmethod
    def decode(data: bytes) -> object:
        nl = data.find(b"\n")
        if nl < 0:
            raise ValueError("no header")
        header = data[:nl]
        body = data[nl + 1:]
        parts = header.split(b" ")
        if len(parts) != 3 or parts[0] != MAGIC:
            raise ValueError("bad header")
        ln = parts[1].decode("ascii")
        if not DIGITS_RE.fullmatch(ln) or str(int(ln)) != ln or int(ln) != len(body):
            raise ValueError("bad length")
        if not HEX64_RE.fullmatch(parts[2]):
            raise ValueError("bad digest")
        if hashlib.sha256(body).hexdigest().encode("ascii") != parts[2]:
            raise ValueError("digest mismatch")
        return parse_json(body)

    def load(self) -> tuple[str, Policy | None, dict[str, HoldT]]:
        """Returns ("fresh"|"ok"|"damaged", policy, holds)."""
        try:
            with open(self.path, "rb") as f:
                data = f.read()
        except FileNotFoundError:
            try:
                os.listdir(self.dir)
            except OSError:
                return "damaged", None, {}
            return "fresh", None, {}
        except OSError:
            return "damaged", None, {}
        try:
            policy, holds = read_doc(self.decode(data))
        except Exception:
            return "damaged", None, {}
        self.expected = data
        return "ok", policy, holds

    def save(self, doc: dict[str, Any]) -> None:
        data = self.encode(doc)
        try:
            fd = os.open(self.tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                view = memoryview(data)
                while view:
                    n = os.write(fd, view)
                    view = view[n:]
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(self.tmp, self.path)
        except BaseException:
            try:
                os.unlink(self.tmp)
            except OSError:
                pass
            raise
        self.expected = data
        try:
            dfd = os.open(self.dir, os.O_RDONLY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        except OSError:
            pass

    def verify(self) -> bool:
        if self.expected is None:
            return True
        try:
            with open(self.path, "rb") as f:
                data = f.read()
        except OSError:
            return False
        return data == self.expected


# ---------------------------------------------------------------- service


class App:
    def __init__(self, video_dir: str, state_dir: str, clock_file: str) -> None:
        self.video_dir = video_dir
        self.clock_file = clock_file
        self.store = Store(state_dir)
        self.lock = threading.Lock()
        # Serialises changes to the records. Held across disk writes, which
        # may be slow; the main lock is only held for in-memory work so that
        # deleting and /status never wait on the state disk.
        self.save_lock = threading.Lock()
        self.policy: Policy | None = None
        self.holds: dict[str, HoldT] = {}
        self.pending: dict[str, HoldT] = {}
        self.index: IndexT = {}
        self.damaged = False
        self.segs: list[Seg] = []
        self.scan_started: float = float("-inf")
        self.short_since: float | None = None
        self.gen = 0
        self.newest_end: int | None = None
        self.stat_segments = 0
        self.stat_bytes = 0
        self.stat_held = 0
        self.exhausted_gen = -1
        self.scan_event = threading.Event()

    def load(self) -> None:
        kind, policy, holds = self.store.load()
        with self.lock:
            if kind == "damaged":
                self.damaged = True
                self.policy = None
                self.holds = {}
            else:
                self.policy = policy
                self.holds = holds
            self.index = build_index(self.holds)

    # -- environment

    def read_clock(self) -> int | None:
        try:
            with open(self.clock_file, "rb") as f:
                raw = f.read(4096)
            text = raw.decode("ascii").strip()
        except (OSError, UnicodeDecodeError):
            return None
        if not CLOCK_RE.fullmatch(text):
            return None
        try:
            return int(text)
        except ValueError:
            return None

    def get_free(self) -> int | None:
        try:
            st = os.statvfs(self.video_dir)
        except OSError:
            return None
        return st.f_bavail * st.f_frsize

    def effective_now(self, newest_end: int | None) -> int | None:
        now = self.read_clock()
        if now is None:
            return None
        if newest_end is not None:
            now = min(now, newest_end + CLOCK_SLACK_MS)
        return now

    # -- scanning

    def scan(self) -> list[Seg]:
        segs: list[Seg] = []
        try:
            top = os.scandir(self.video_dir)
        except OSError:
            return segs
        with top:
            for e in top:
                cam = e.name
                if not CAMERA_RE.fullmatch(cam):
                    continue
                try:
                    if not e.is_dir(follow_symlinks=False):
                        continue
                except OSError:
                    continue
                try:
                    dfd = os.open(os.path.join(self.video_dir, cam),
                                  os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                except OSError:
                    continue
                try:
                    with os.scandir(dfd) as it:
                        for f in it:
                            m = SEG_RE.fullmatch(f.name)
                            if m is None:
                                continue
                            length = int(m.group(2))
                            if length > 60000:
                                continue
                            try:
                                st = f.stat(follow_symlinks=False)
                            except OSError:
                                continue
                            if not stat.S_ISREG(st.st_mode):
                                continue
                            start = int(m.group(1))
                            segs.append(Seg(cam, f.name, start, start + length,
                                            st.st_size, st.st_blocks * 512))
                except OSError:
                    pass
                finally:
                    os.close(dfd)
        segs.sort(key=lambda s: (s.start, s.end, s.camera, s.name))
        return segs

    def publish(self, segs: list[Seg], started: float) -> None:
        with self.lock:
            if started < self.scan_started:
                return  # a newer listing is already published
            index = self.index
        held = 0
        total = 0
        newest: Seg | None = None
        for s in segs:
            total += s.size
            if is_held(index, s.camera, s.start, s.end):
                held += 1
            if newest is None or s.start > newest.start or (
                    s.start == newest.start and s.end > newest.end):
                newest = s
        with self.lock:
            if started < self.scan_started:
                return
            self.segs = segs
            self.scan_started = started
            self.gen += 1
            self.stat_segments = len(segs)
            self.stat_bytes = total
            self.stat_held = held
            self.newest_end = newest.end if newest is not None else None

    # -- deleting

    def unlink_segment(self, seg: Seg) -> bool:
        try:
            dfd = os.open(os.path.join(self.video_dir, seg.camera),
                          os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except OSError:
            return False
        try:
            st = os.stat(seg.name, dir_fd=dfd, follow_symlinks=False)
            if not stat.S_ISREG(st.st_mode):
                return False
            os.unlink(seg.name, dir_fd=dfd)
            return True
        except OSError:
            return False
        finally:
            os.close(dfd)

    def delete_seg(self, seg: Seg, gen: int) -> bool:
        with self.lock:
            if self.damaged or self.policy is None or seg.gone:
                return False
            if is_held(self.index, seg.camera, seg.start, seg.end):
                return False
            ok = self.unlink_segment(seg)
            # Whether it worked or not, do not retry it from this listing;
            # the next scan brings back anything that still exists.
            seg.gone = True
            if ok and gen == self.gen:
                self.stat_segments -= 1
                self.stat_bytes -= seg.size
            return ok

    def snapshot(self) -> tuple[Policy | None, bool, list[Seg], int, int | None, float]:
        with self.lock:
            active = self.policy is not None and not self.damaged
            return (self.policy, active, self.segs, self.gen, self.newest_end,
                    self.scan_started)

    def age_pass(self) -> None:
        policy, active, segs, gen, newest, _ = self.snapshot()
        if not active or policy is None:
            return
        now = self.effective_now(newest)
        if now is None:
            return
        for seg in segs:
            if seg.gone:
                continue
            _, mx = policy.limits_ms(seg.camera)
            if now - seg.end > mx:
                self.delete_seg(seg, gen)

    def run_phase(self, policy: Policy, segs: list[Seg], gen: int,
                  now: int | None, free: int) -> tuple[bool, bool]:
        """Deletes oldest first from `segs`. With `now` set, only segments
        past their min (phase 1); with `now` None, any (phase 2).
        Returns (reserve reached, deleted anything)."""
        reserve = policy.reserve
        estimate = free
        deleted = False
        for seg in segs:
            if seg.gone:
                continue
            if now is not None:
                mn, _ = policy.limits_ms(seg.camera)
                if not (now - seg.end > mn):
                    continue
            if self.delete_seg(seg, gen):
                deleted = True
                estimate += seg.alloc
                if estimate >= reserve:
                    return True, True
                cur = self.get_free()
                if cur is not None and cur >= reserve:
                    return True, True
        return False, deleted

    def space_pass(self) -> None:
        policy, active, segs, gen, newest, started = self.snapshot()
        if not active or policy is None:
            self.short_since = None
            return
        free = self.get_free()
        if free is None or free >= policy.reserve:
            self.short_since = None
            return
        short_since = self.short_since
        if short_since is None:
            short_since = time.monotonic()
            self.short_since = short_since
        # Phase 1: segments past their min. Skipped if the clock is unreadable
        # (then every segment counts as inside its min).
        now = self.effective_now(newest)
        if now is not None:
            done, deleted = self.run_phase(policy, segs, gen, now, free)
            if done or deleted:
                # Let the next pass look again with a fresh free count before
                # ever touching segments inside their min.
                return
        # No segment past its min is left in this listing. Before deleting
        # anything inside its min, make sure the listing was taken after the
        # shortage began, so no segment past its min can be missing from it.
        if started < short_since:
            t0 = time.monotonic()
            self.publish(self.scan(), t0)
            policy, active, segs, gen, newest, started = self.snapshot()
            if not active or policy is None:
                return
            free = self.get_free()
            if free is None or free >= policy.reserve:
                return
            now = self.effective_now(newest)
            if now is not None:
                done, deleted = self.run_phase(policy, segs, gen, now, free)
                if done or deleted:
                    return
        # Phase 2: the rest, oldest first.
        done, _ = self.run_phase(policy, segs, gen, None, free)
        if done:
            return
        # Ran out of known candidates while still short: ask for a rescan.
        if self.exhausted_gen != gen:
            self.exhausted_gen = gen
            self.scan_event.set()

    def check_records(self) -> None:
        # Never compare while a save is replacing the file.
        if not self.save_lock.acquire(blocking=False):
            return
        try:
            with self.lock:
                if self.damaged:
                    return
            if not self.store.verify():
                with self.lock:
                    self.damaged = True
        finally:
            self.save_lock.release()

    # -- loops

    def scan_loop(self) -> None:
        while True:
            t0 = time.monotonic()
            try:
                self.check_records()
                t0 = time.monotonic()
                self.publish(self.scan(), t0)
                self.age_pass()
            except Exception:
                pass
            elapsed = time.monotonic() - t0
            self.scan_event.wait(max(0.05, SCAN_INTERVAL - elapsed))
            self.scan_event.clear()

    def space_loop(self) -> None:
        while True:
            try:
                self.space_pass()
            except Exception:
                pass
            time.sleep(SPACE_INTERVAL)

    def start(self) -> None:
        threading.Thread(target=self.scan_loop, name="scan", daemon=True).start()
        threading.Thread(target=self.space_loop, name="space", daemon=True).start()

    # -- API operations

    # All changes run under save_lock, so policy and holds cannot change
    # underneath them; the disk write itself happens outside the main lock.

    def set_policy(self, policy: Policy) -> tuple[int, Any]:
        with self.save_lock:
            with self.lock:
                if self.damaged:
                    return 503, {"error": "records damaged"}
                holds = self.holds
            try:
                self.store.save(make_doc(policy, holds))
            except OSError:
                return 507, {"error": "cannot store"}
            with self.lock:
                self.policy = policy
        return 200, {}

    def put_hold(self, hid: str, hold: HoldT) -> tuple[int, Any]:
        with self.save_lock:
            with self.lock:
                if self.damaged:
                    return 503, {"error": "records damaged"}
                existing = self.holds.get(hid)
                if existing is not None:
                    if existing == hold:
                        return 200, {}
                    return 409, {"error": "hold exists with different values"}
                new = dict(self.holds)
                new[hid] = hold
                policy = self.policy
                # Protect its segments already while it is being stored.
                self.pending[hid] = hold
                self.index = build_index(self.holds, self.pending)
            ok = False
            try:
                self.store.save(make_doc(policy, new))
                ok = True
            except OSError:
                pass
            finally:
                with self.lock:
                    self.pending.pop(hid, None)
                    if ok:
                        self.holds = new
                    self.index = build_index(self.holds, self.pending)
        if not ok:
            return 507, {"error": "cannot store"}
        return 200, {}

    def delete_hold(self, hid: str) -> tuple[int, Any]:
        with self.save_lock:
            with self.lock:
                if self.damaged:
                    return 503, {"error": "records damaged"}
                if hid not in self.holds:
                    return 404, {"error": "no such hold"}
                new = dict(self.holds)
                del new[hid]
                policy = self.policy
            # The hold keeps protecting its segments until it is stored.
            try:
                self.store.save(make_doc(policy, new))
            except OSError:
                return 507, {"error": "cannot store"}
            with self.lock:
                self.holds = new
                self.index = build_index(new, self.pending)
        return 200, {}

    def list_holds(self) -> tuple[int, Any]:
        with self.lock:
            items = sorted(self.holds.items())
        return 200, {"holds": [{"id": i, "camera": c, "from": f, "to": t}
                               for i, (c, f, t) in items]}

    def status(self) -> tuple[int, Any]:
        free = self.get_free()
        with self.lock:
            policy = self.policy
            stopped = self.damaged or policy is None
            segments = self.stat_segments
            nbytes = self.stat_bytes
            held = self.stat_held
        free_v = free if free is not None else 0
        if stopped or policy is None:
            state = "stopped"
        elif free_v < policy.reserve:
            state = "short"
        else:
            state = "ok"
        return 200, {"state": state, "free": free_v, "segments": segments,
                     "bytes": nbytes, "held": held}


# ---------------------------------------------------------------- HTTP


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128

    def __init__(self, addr: tuple[str, int], app: App) -> None:
        self.app = app
        super().__init__(addr, Handler)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "retention"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:
        self.route("GET")

    def do_PUT(self) -> None:
        self.route("PUT")

    def do_DELETE(self) -> None:
        self.route("DELETE")

    def do_POST(self) -> None:
        self.route("POST")

    def do_PATCH(self) -> None:
        self.route("PATCH")

    def do_HEAD(self) -> None:
        self.route("HEAD")

    def do_OPTIONS(self) -> None:
        self.route("OPTIONS")

    def read_body(self) -> bytes:
        te = self.headers.get("Transfer-Encoding")
        if te is not None and te.strip().lower() not in ("", "identity"):
            if te.strip().lower() != "chunked":
                raise BadRequest("transfer encoding")
            return self.read_chunked()
        cl = self.headers.get("Content-Length")
        if cl is None:
            return b""
        cl = cl.strip()
        if not DIGITS_RE.fullmatch(cl):
            raise BadRequest("content length")
        n = int(cl)
        if n > MAX_BODY:
            raise BadRequest("too large")
        data = self.rfile.read(n) if n else b""
        if len(data) != n:
            raise BadRequest("short body")
        return data

    def read_chunked(self) -> bytes:
        parts: list[bytes] = []
        total = 0
        while True:
            line = self.rfile.readline(1024)
            if not line:
                raise BadRequest("chunk")
            size_txt = line.split(b";", 1)[0].strip()
            try:
                size = int(size_txt, 16)
            except ValueError:
                raise BadRequest("chunk size")
            if size < 0:
                raise BadRequest("chunk size")
            if size == 0:
                while True:
                    t = self.rfile.readline(1024)
                    if t in (b"\r\n", b"\n", b""):
                        break
                break
            total += size
            if total > MAX_BODY:
                raise BadRequest("too large")
            chunk = self.rfile.read(size)
            if len(chunk) != size:
                raise BadRequest("short chunk")
            parts.append(chunk)
            self.rfile.readline(1024)
        return b"".join(parts)

    def reply(self, code: int, obj: Any) -> None:
        data = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def route(self, method: str) -> None:
        app = cast(Server, self.server).app
        try:
            body = self.read_body()
        except Exception:
            self.close_connection = True
            self.reply(400, {"error": "malformed body"})
            return
        path = self.path.split("?", 1)[0]
        allowed: str
        hold_id = ""
        if path == "/policy":
            allowed = "PUT"
        elif path == "/hold":
            allowed = "PUT"
        elif path.startswith("/hold/") and len(path) > 6 and "/" not in path[6:]:
            allowed = "DELETE"
            hold_id = path[6:]
        elif path == "/holds":
            allowed = "GET"
        elif path == "/status":
            allowed = "GET"
        else:
            self.reply(404, {"error": "not found"})
            return
        if method != allowed:
            self.reply(405, {"error": "method not allowed"})
            return
        try:
            code, obj = self.handle_api(app, path, hold_id, body)
        except Exception:
            code, obj = 500, {"error": "internal error"}
        self.reply(code, obj)

    def handle_api(self, app: App, path: str, hold_id: str, body: bytes) -> tuple[int, Any]:
        if path == "/policy":
            try:
                policy = parse_policy(parse_json(body))
            except Exception:
                return 400, {"error": "malformed"}
            return app.set_policy(policy)
        if path == "/hold":
            try:
                hid, hold = parse_hold(parse_json(body))
            except Exception:
                return 400, {"error": "malformed"}
            return app.put_hold(hid, hold)
        if hold_id:
            return app.delete_hold(hold_id)
        if path == "/holds":
            return app.list_holds()
        return app.status()


# ---------------------------------------------------------------- main


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    video_dir = os.environ.get("VIDEO_DIR", "video")
    state_dir = os.environ.get("STATE_DIR", "state")
    clock_file = os.environ.get("CLOCK_FILE", "clock")
    try:
        os.makedirs(state_dir, exist_ok=True)
    except OSError:
        pass
    app = App(video_dir, state_dir, clock_file)
    app.load()
    deadline = time.monotonic() + 8.0
    while True:
        try:
            server = Server(("127.0.0.1", port), app)
            break
        except OSError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.2)
    app.start()
    server.serve_forever(poll_interval=0.25)


if __name__ == "__main__":
    main()
