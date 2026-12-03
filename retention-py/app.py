"""Retention service: deletes old video segments so the video disk never fills,
and never deletes a segment that overlaps a hold.

Standard library only. Run as: python app.py
Environment: PORT, VIDEO_DIR, STATE_DIR, CLOCK_FILE.
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import hashlib
import json
import os
import re
import stat
import threading
import time
import traceback
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover
    _fcntl = None  # type: ignore[assignment]

CAM_RE: re.Pattern[str] = re.compile(r"[a-z0-9-]{1,40}")
ID_RE: re.Pattern[str] = re.compile(r"[a-z0-9-]{1,40}")
SEG_RE: re.Pattern[str] = re.compile(r"([0-9]{13})-([1-9][0-9]{0,4})\.mp4")
CLOCK_RE: re.Pattern[str] = re.compile(r"-?[0-9]+")

STATE_NAME: str = "retention.state"
TMP_NAME: str = "retention.state.tmp"
MAGIC: bytes = b"NUHKRET1"
CLOCK_CAP_MS: int = 600_000
MAX_LENGTH_MS: int = 60_000
MAX_BODY: int = 8 * 1024 * 1024
SCAN_PERIOD: float = 1.0
SPACE_PERIOD: float = 0.05

O_DIRECTORY: int = getattr(os, "O_DIRECTORY", 0)
O_NOFOLLOW: int = getattr(os, "O_NOFOLLOW", 0)
O_CLOEXEC: int = getattr(os, "O_CLOEXEC", 0)

# start, end, camera, file name, size, inode
Seg = tuple[int, int, str, str, int, int]
# camera, from, to
HoldVal = tuple[str, int, int]


def log(msg: str) -> None:
    try:
        sys.stderr.write(msg + "\n")
        sys.stderr.flush()
    except Exception:
        pass


def is_int(v: object) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


class Policy:
    __slots__ = ("reserve", "cameras")

    def __init__(self, reserve: int, cameras: dict[str, tuple[int, int]]) -> None:
        self.reserve: int = reserve
        self.cameras: dict[str, tuple[int, int]] = cameras

    def limits(self, camera: str) -> tuple[int, int]:
        lim = self.cameras.get(camera)
        if lim is None:
            lim = self.cameras["*"]
        return lim

    def min_ms(self, camera: str) -> int:
        return self.limits(camera)[0] * 1000

    def max_ms(self, camera: str) -> int:
        return self.limits(camera)[1] * 1000

    def to_json(self) -> dict[str, Any]:
        return {
            "reserve": self.reserve,
            "cameras": {k: {"min": v[0], "max": v[1]} for k, v in self.cameras.items()},
        }

    def same_as(self, other: Policy | None) -> bool:
        return (
            other is not None
            and other.reserve == self.reserve
            and other.cameras == self.cameras
        )


def parse_policy(obj: object) -> Policy | None:
    if not isinstance(obj, dict):
        return None
    reserve = obj.get("reserve")
    cams = obj.get("cameras")
    if not is_int(reserve) or reserve < 0:  # type: ignore[operator]
        return None
    if not isinstance(cams, dict) or "*" not in cams:
        return None
    out: dict[str, tuple[int, int]] = {}
    for name, lim in cams.items():
        if not isinstance(name, str):
            return None
        if name != "*" and not CAM_RE.fullmatch(name):
            return None
        if not isinstance(lim, dict):
            return None
        mn = lim.get("min")
        mx = lim.get("max")
        if not is_int(mn) or not is_int(mx):
            return None
        assert isinstance(mn, int) and isinstance(mx, int)
        if mn < 0 or mn > mx:
            return None
        out[name] = (mn, mx)
    assert isinstance(reserve, int)
    return Policy(reserve, out)


def parse_hold(obj: object) -> tuple[str, HoldVal] | None:
    if not isinstance(obj, dict):
        return None
    hid = obj.get("id")
    cam = obj.get("camera")
    frm = obj.get("from")
    to = obj.get("to")
    if not isinstance(hid, str) or not ID_RE.fullmatch(hid):
        return None
    if not isinstance(cam, str) or not CAM_RE.fullmatch(cam):
        return None
    if not is_int(frm) or not is_int(to):
        return None
    assert isinstance(frm, int) and isinstance(to, int)
    if frm < 0 or to < 0 or frm >= to:
        return None
    return hid, (cam, frm, to)


def _reject_constant(_: str) -> Any:
    raise ValueError("non-finite number")


def parse_json(body: bytes) -> object | None:
    try:
        return json.loads(body.decode("utf-8"), parse_constant=_reject_constant)
    except (ValueError, UnicodeDecodeError, RecursionError):
        return None


def encode_state(policy: Policy | None, holds: dict[str, HoldVal]) -> bytes:
    doc: dict[str, Any] = {
        "version": 1,
        "policy": policy.to_json() if policy is not None else None,
        "holds": [
            {"id": hid, "camera": v[0], "from": v[1], "to": v[2]}
            for hid, v in sorted(holds.items())
        ],
    }
    body = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest = hashlib.sha256(body).hexdigest().encode("ascii")
    header = MAGIC + b" " + digest + b" " + str(len(body)).encode("ascii") + b"\n"
    return header + body


def decode_state(data: bytes) -> tuple[Policy | None, dict[str, HoldVal]] | None:
    nl = data.find(b"\n")
    if nl < 0:
        return None
    parts = data[:nl].split(b" ")
    if len(parts) != 3 or parts[0] != MAGIC:
        return None
    body = data[nl + 1 :]
    if not parts[2].isdigit() or int(parts[2]) != len(body):
        return None
    if hashlib.sha256(body).hexdigest().encode("ascii") != parts[1]:
        return None
    obj = parse_json(body)
    if not isinstance(obj, dict) or obj.get("version") != 1:
        return None
    if "policy" not in obj or "holds" not in obj:
        return None
    pol_obj = obj["policy"]
    policy: Policy | None = None
    if pol_obj is not None:
        policy = parse_policy(pol_obj)
        if policy is None:
            return None
    holds_obj = obj["holds"]
    if not isinstance(holds_obj, list):
        return None
    holds: dict[str, HoldVal] = {}
    for h in holds_obj:
        parsed = parse_hold(h)
        if parsed is None or parsed[0] in holds:
            return None
        holds[parsed[0]] = parsed[1]
    return policy, holds


def full_fsync(fd: int) -> None:
    os.fsync(fd)
    if _fcntl is not None and hasattr(_fcntl, "F_FULLFSYNC"):
        try:
            _fcntl.fcntl(fd, _fcntl.F_FULLFSYNC)
        except OSError:
            pass


class App:
    def __init__(self, video_dir: str, state_dir: str, clock_file: str) -> None:
        self.video_dir: str = video_dir
        self.state_dir: str = state_dir
        self.clock_file: str = clock_file
        self.state_path: str = os.path.join(state_dir, STATE_NAME)
        self.tmp_path: str = os.path.join(state_dir, TMP_NAME)

        self.mu: threading.Lock = threading.Lock()
        self.policy: Policy | None = None
        self.holds: dict[str, HoldVal] = {}
        self.damaged: bool = False
        self.disk_bytes: bytes | None = None

        self.snapshot: list[Seg] = []
        self.max_end: int | None = None
        self.stat_segments: int = 0
        self.stat_bytes: int = 0
        self.stat_held: int = 0

        self.rescan: threading.Event = threading.Event()
        self._space_snap: list[Seg] | None = None
        self._space_gone: set[int] = set()
        self._space_stuck: bool = False

        self._load()

    # ---------------------------------------------------------------- records

    def _load(self) -> None:
        try:
            os.makedirs(self.state_dir, exist_ok=True)
        except OSError:
            pass
        try:
            with open(self.state_path, "rb") as f:
                data = f.read()
        except FileNotFoundError:
            if self._adopt_tmp():
                return
            log("no records yet; stopped until a policy is set")
            self._remove_tmp()
            return
        except OSError as e:
            log(f"records cannot be read: {e}; stopped")
            self.damaged = True
            return
        parsed = decode_state(data)
        if parsed is None:
            # A power cut in the middle of a save can only leave the temp
            # file whole (it is fsynced before the rename). If it is whole,
            # the save got that far: finish it. Otherwise this is damage.
            if self._adopt_tmp():
                return
            log("records are damaged; stopped, changes refused")
            self.damaged = True
            return
        self.policy, self.holds = parsed
        self.disk_bytes = data
        self._remove_tmp()

    def _adopt_tmp(self) -> bool:
        """Finish a save cut short by a power cut: a whole, valid temp file
        left beside missing or torn records becomes the records."""
        try:
            with open(self.tmp_path, "rb") as f:
                data = f.read()
        except OSError:
            return False
        parsed = decode_state(data)
        if parsed is None:
            return False
        try:
            os.replace(self.tmp_path, self.state_path)
        except OSError as e:
            log(f"cannot finish interrupted save: {e}")
            return False
        self._sync_file(self.state_path)
        self._sync_dir()
        log("finished a save interrupted by a power cut")
        self.policy, self.holds = parsed
        self.disk_bytes = data
        return True

    def _sync_dir(self) -> None:
        try:
            dfd = os.open(self.state_dir, os.O_RDONLY | O_CLOEXEC)
            try:
                full_fsync(dfd)
            finally:
                os.close(dfd)
        except OSError as e:
            log(f"directory sync failed: {e}")

    def _sync_file(self, path: str) -> None:
        try:
            fd = os.open(path, os.O_RDONLY | O_CLOEXEC)
            try:
                full_fsync(fd)
            finally:
                os.close(fd)
        except OSError as e:
            log(f"file sync failed: {e}")

    def _remove_tmp(self) -> None:
        try:
            os.unlink(self.tmp_path)
        except OSError:
            pass

    def _verify_locked(self) -> bool:
        """Check the records on disk are still exactly what was last stored."""
        if self.damaged:
            return False
        if self.disk_bytes is None:
            return True
        try:
            with open(self.state_path, "rb") as f:
                data: bytes | None = f.read()
        except OSError:
            data = None
        if data != self.disk_bytes:
            log("records changed or unreadable on disk; stopped, changes refused")
            self.damaged = True
            return False
        return True

    def _persist_locked(self, policy: Policy | None, holds: dict[str, HoldVal]) -> bool:
        data = encode_state(policy, holds)
        fd = -1
        try:
            fd = os.open(self.tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | O_CLOEXEC, 0o600)
            view = memoryview(data)
            while len(view) > 0:
                n = os.write(fd, view)
                if n <= 0:
                    raise OSError("short write")
                view = view[n:]
            full_fsync(fd)
            os.close(fd)
            fd = -1
            # Make the whole temp file's name durable before it replaces the
            # records, so a cut can never leave neither of them.
            self._sync_dir()
            os.replace(self.tmp_path, self.state_path)
        except OSError as e:
            log(f"cannot store records: {e}")
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
            self._remove_tmp()
            return False
        self.disk_bytes = data
        self._sync_dir()
        self._sync_file(self.state_path)
        return True

    # ------------------------------------------------------------------ clock

    def read_clock(self) -> int | None:
        try:
            with open(self.clock_file, "rb") as f:
                raw = f.read(4096)
            text = raw.decode("ascii").strip()
        except (OSError, UnicodeDecodeError):
            return None
        if not CLOCK_RE.fullmatch(text):
            return None
        return int(text)

    def effective_now(self, max_end: int | None) -> int | None:
        now = self.read_clock()
        if now is None:
            return None
        if max_end is not None and now > max_end + CLOCK_CAP_MS:
            now = max_end + CLOCK_CAP_MS
        return now

    def get_free(self) -> int | None:
        try:
            st = os.statvfs(self.video_dir)
        except OSError:
            return None
        return int(st.f_bavail) * int(st.f_frsize)

    # ------------------------------------------------------------------ holds

    def _held_locked(self, camera: str, start: int, end: int) -> bool:
        for cam, frm, to in self.holds.values():
            if cam == camera and start < to and end > frm:
                return True
        return False

    # --------------------------------------------------------------- deletion

    def try_delete(self, seg: Seg, still_ok: Callable[[Policy], bool]) -> bool:
        start, end, cam, name, size, ino = seg
        with self.mu:
            pol = self.policy
            if pol is None or self.damaged:
                return False
            if self._held_locked(cam, start, end):
                return False
            if not still_ok(pol):
                return False
            cfd = -1
            try:
                cfd = os.open(
                    os.path.join(self.video_dir, cam),
                    os.O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC,
                )
                st = os.stat(name, dir_fd=cfd, follow_symlinks=False)
                if not stat.S_ISREG(st.st_mode) or st.st_ino != ino:
                    return False
                os.unlink(name, dir_fd=cfd)
            except OSError:
                return False
            finally:
                if cfd >= 0:
                    try:
                        os.close(cfd)
                    except OSError:
                        pass
            if self.stat_segments > 0:
                self.stat_segments -= 1
            self.stat_bytes = max(0, self.stat_bytes - size)
        return True

    # ------------------------------------------------------------------- scan

    def scan(self) -> None:
        segs: list[Seg] = []
        try:
            top = os.scandir(self.video_dir)
        except OSError as e:
            log(f"cannot list video dir: {e}")
            return
        try:
            with top:
                for ce in top:
                    cam = ce.name
                    if not CAM_RE.fullmatch(cam):
                        continue
                    try:
                        if not ce.is_dir(follow_symlinks=False):
                            continue
                        inner = os.scandir(ce.path)
                    except OSError:
                        continue
                    try:
                        with inner:
                            for e in inner:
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
                                segs.append(
                                    (start, start + length, cam, e.name, st.st_size, st.st_ino)
                                )
                    except OSError:
                        continue
        except OSError as e:
            log(f"scan interrupted: {e}")
        segs.sort()

        with self.mu:
            hold_list = list(self.holds.values())
        by_cam: dict[str, list[tuple[int, int]]] = {}
        for cam, frm, to in hold_list:
            by_cam.setdefault(cam, []).append((frm, to))

        max_end: int | None = None
        total = 0
        held = 0
        for s in segs:
            total += s[4]
            if max_end is None or s[1] > max_end:
                max_end = s[1]
            hl = by_cam.get(s[2])
            if hl is not None:
                for frm, to in hl:
                    if s[0] < to and s[1] > frm:
                        held += 1
                        break

        with self.mu:
            self.snapshot = segs
            self.max_end = max_end
            self.stat_segments = len(segs)
            self.stat_bytes = total
            self.stat_held = held

    def enforce_age(self) -> None:
        with self.mu:
            pol = self.policy
            if pol is None or self.damaged:
                return
            segs = self.snapshot
            max_end = self.max_end
        now = self.effective_now(max_end)
        if now is None:
            return
        for seg in segs:
            if now - seg[1] > pol.max_ms(seg[2]):
                end = seg[1]
                cam = seg[2]
                self.try_delete(seg, lambda p, e=end, c=cam: now - e > p.max_ms(c))

    def enforce_space(self) -> None:
        with self.mu:
            pol = self.policy
            if pol is None or self.damaged:
                return
            segs = self.snapshot
            max_end = self.max_end
        free = self.get_free()
        if free is None or free >= pol.reserve:
            return
        if segs is not self._space_snap:
            self._space_snap = segs
            self._space_gone = set()
            self._space_stuck = False
        if self._space_stuck:
            return
        gone = self._space_gone
        now = self.effective_now(max_end)
        for want_old in (True, False):
            for i, seg in enumerate(segs):
                if i in gone:
                    continue
                is_old = now is not None and now - seg[1] > pol.min_ms(seg[2])
                if is_old != want_old:
                    continue
                gone.add(i)
                if self.try_delete(seg, _always):
                    free = self.get_free()
                    cur = self.policy
                    if free is None or cur is None or free >= cur.reserve:
                        return
        # Still short and nothing left in this listing: ask for a fresh one.
        self._space_stuck = True
        self.rescan.set()

    # ---------------------------------------------------------------- threads

    def scanner_loop(self) -> None:
        while True:
            t0 = time.monotonic()
            try:
                self.scan()
                with self.mu:
                    self._verify_locked()
                self.enforce_age()
            except Exception:
                log("scanner error:\n" + traceback.format_exc())
            elapsed = time.monotonic() - t0
            self.rescan.wait(max(0.05, SCAN_PERIOD - elapsed))
            self.rescan.clear()

    def space_loop(self) -> None:
        while True:
            try:
                self.enforce_space()
            except Exception:
                log("space error:\n" + traceback.format_exc())
            time.sleep(SPACE_PERIOD)

    def start(self) -> None:
        threading.Thread(target=self.scanner_loop, name="scanner", daemon=True).start()
        threading.Thread(target=self.space_loop, name="space", daemon=True).start()

    # -------------------------------------------------------------------- API

    def route(self, method: str, path: str, body: bytes) -> tuple[int, object]:
        if path == "/policy":
            if method != "PUT":
                return 405, {"error": "method not allowed"}
            return self.put_policy(body)
        if path == "/hold":
            if method != "PUT":
                return 405, {"error": "method not allowed"}
            return self.put_hold(body)
        if path == "/holds":
            if method != "GET":
                return 405, {"error": "method not allowed"}
            return self.get_holds()
        if path == "/status":
            if method != "GET":
                return 405, {"error": "method not allowed"}
            return self.get_status()
        if path.startswith("/hold/"):
            hid = path[len("/hold/") :]
            if hid and "/" not in hid:
                if method != "DELETE":
                    return 405, {"error": "method not allowed"}
                return self.delete_hold(hid)
        return 404, {"error": "not found"}

    def put_policy(self, body: bytes) -> tuple[int, object]:
        pol = parse_policy(parse_json(body))
        if pol is None:
            return 400, {"error": "malformed policy"}
        with self.mu:
            if not self._verify_locked():
                return 503, {"error": "records damaged"}
            if pol.same_as(self.policy) and self.disk_bytes is not None:
                return 200, {}
            if not self._persist_locked(pol, self.holds):
                return 507, {"error": "cannot store"}
            self.policy = pol
        return 200, {}

    def put_hold(self, body: bytes) -> tuple[int, object]:
        parsed = parse_hold(parse_json(body))
        if parsed is None:
            return 400, {"error": "malformed hold"}
        hid, val = parsed
        with self.mu:
            if not self._verify_locked():
                return 503, {"error": "records damaged"}
            existing = self.holds.get(hid)
            if existing is not None:
                if existing == val:
                    return 200, {}
                return 409, {"error": "hold exists with different values"}
            new = dict(self.holds)
            new[hid] = val
            if not self._persist_locked(self.policy, new):
                return 507, {"error": "cannot store"}
            self.holds = new
        return 200, {}

    def delete_hold(self, hid: str) -> tuple[int, object]:
        with self.mu:
            if not self._verify_locked():
                return 503, {"error": "records damaged"}
            if not ID_RE.fullmatch(hid) or hid not in self.holds:
                return 404, {"error": "no such hold"}
            new = dict(self.holds)
            del new[hid]
            if not self._persist_locked(self.policy, new):
                return 507, {"error": "cannot store"}
            self.holds = new
        return 200, {}

    def get_holds(self) -> tuple[int, object]:
        with self.mu:
            items = sorted(self.holds.items())
        return 200, {
            "holds": [
                {"id": hid, "camera": v[0], "from": v[1], "to": v[2]} for hid, v in items
            ]
        }

    def get_status(self) -> tuple[int, object]:
        with self.mu:
            pol = self.policy
            damaged = self.damaged
            segments = self.stat_segments
            nbytes = self.stat_bytes
            held = self.stat_held
        free_v = self.get_free()
        free = free_v if free_v is not None else 0
        if damaged or pol is None:
            state = "stopped"
        elif free < pol.reserve:
            state = "short"
        else:
            state = "ok"
        return 200, {
            "state": state,
            "free": free,
            "segments": segments,
            "bytes": nbytes,
            "held": held,
        }


def _always(_: Policy) -> bool:
    return True


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "retention"
    sys_version = ""
    app: App

    def log_message(self, format: str, *args: Any) -> None:
        return

    def __getattr__(self, name: str) -> Callable[[], None]:
        if name.startswith("do_"):
            method = name[3:]

            def run() -> None:
                self._dispatch(method)

            return run
        raise AttributeError(name)

    def _read_body(self) -> bytes:
        te = self.headers.get("Transfer-Encoding")
        if te is not None and "chunked" in te.lower():
            out = bytearray()
            while True:
                line = self.rfile.readline(65537)
                if not line:
                    raise ValueError("eof in chunk size")
                size = int(line.split(b";", 1)[0].strip(), 16)
                if size < 0:
                    raise ValueError("bad chunk size")
                if size == 0:
                    while True:
                        trailer = self.rfile.readline(65537)
                        if not trailer or trailer in (b"\r\n", b"\n"):
                            break
                    break
                if len(out) + size > MAX_BODY:
                    raise ValueError("body too large")
                data = self.rfile.read(size)
                if len(data) != size:
                    raise ValueError("eof in chunk")
                out += data
                self.rfile.readline(65537)
            return bytes(out)
        cl = self.headers.get("Content-Length")
        if cl is None:
            return b""
        n = int(cl.strip())
        if n < 0 or n > MAX_BODY:
            raise ValueError("bad length")
        if n == 0:
            return b""
        data = self.rfile.read(n)
        if len(data) != n:
            raise ValueError("short body")
        return data

    def _dispatch(self, method: str) -> None:
        try:
            body = self._read_body()
        except (ValueError, OSError):
            self.close_connection = True
            self._send(400, {"error": "malformed request"})
            return
        try:
            path = urlsplit(self.path).path
        except ValueError:
            self._send(400, {"error": "malformed path"})
            return
        try:
            code, obj = self.app.route(method, path, body)
        except Exception:
            log("handler error:\n" + traceback.format_exc())
            code, obj = 500, {"error": "internal"}
        self._send(code, obj)

    def _send(self, code: int, obj: object) -> None:
        data = json.dumps(obj).encode("utf-8")
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            if self.close_connection:
                self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)
            self.wfile.flush()
        except OSError:
            self.close_connection = True


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128


def main() -> None:
    port = int(os.environ["PORT"])
    app = App(os.environ["VIDEO_DIR"], os.environ["STATE_DIR"], os.environ["CLOCK_FILE"])
    Handler.app = app
    server = Server(("127.0.0.1", port), Handler)
    app.start()
    log(f"retention listening on 127.0.0.1:{port}")
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
