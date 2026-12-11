"""Retention service: deletes old video so the disk never fills, never held video.

State (policy + holds) is one file: a sha256 line over a JSON payload, written to a
temp file, fsynced, renamed and fsynced through the directory, so a power cut leaves
either the old or the new file whole. HTTP: Flask. Time: only CLOCK_FILE, never the
system clock.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
import traceback
from dataclasses import dataclass
from typing import Any

from flask import Flask, Response, jsonify, request

_DATA_DIR: str = os.environ.get("DATA_DIR", "")


def _env_dir(name: str, fallback: str, rel: str) -> str:
    # $VIDEO_DIR etc. win; otherwise fall back inside $DATA_DIR, else a local name.
    val = os.environ.get(name, "")
    if val:
        return val
    if _DATA_DIR:
        return os.path.join(_DATA_DIR, rel)
    return fallback


VIDEO_DIR: str = _env_dir("VIDEO_DIR", "video", "video")
STATE_DIR: str = _env_dir("STATE_DIR", "state", "state")
CLOCK_FILE: str = _env_dir("CLOCK_FILE", "clock", "clock")
PORT: int = int(os.environ.get("PORT", "8080"))
STATE_FILE: str = "state.json"

_NAME_RE: re.Pattern[str] = re.compile(r"\A[a-z0-9-]{1,40}\Z")
_SEG_RE: re.Pattern[str] = re.compile(r"\A([0-9]{13})-([1-9][0-9]{0,4})\.mp4\Z")
_TICK_S: float = 0.25
_SCAN_S: float = 1.0
_CLOCK_CAP_MS: int = 10 * 60 * 1000


@dataclass(frozen=True)
class Segment:
    camera: str
    start: int
    end: int
    name: str
    path: str
    size: int


@dataclass(frozen=True)
class Hold:
    hold_id: str
    camera: str
    from_ms: int
    to_ms: int

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.hold_id, "camera": self.camera,
                "from": self.from_ms, "to": self.to_ms}


_lock: threading.RLock = threading.RLock()
_policy: dict[str, Any] | None = None
_holds: dict[str, Hold] = {}
_damaged: bool = False
_index: list[Segment] = []
_index_bytes: int = 0
_newest_end: int = 0
_last_scan: float = 0.0


# ---------------------------------------------------------------- validation

def _valid_policy(obj: Any) -> dict[str, Any] | None:
    if not isinstance(obj, dict):
        return None
    reserve = obj.get("reserve")
    if isinstance(reserve, bool) or not isinstance(reserve, int) or reserve < 0:
        return None
    cams = obj.get("cameras")
    if not isinstance(cams, dict) or "*" not in cams:
        return None
    out: dict[str, dict[str, int]] = {}
    for name, lim in cams.items():
        if not isinstance(name, str):
            return None
        if name != "*" and not _NAME_RE.fullmatch(name):
            return None
        if not isinstance(lim, dict) or set(lim) != {"min", "max"}:
            return None
        mn = lim.get("min")
        mx = lim.get("max")
        if isinstance(mn, bool) or isinstance(mx, bool):
            return None
        if not isinstance(mn, int) or not isinstance(mx, int):
            return None
        if mn < 0 or mn > mx:
            return None
        out[name] = {"min": mn, "max": mx}
    return {"reserve": reserve, "cameras": out}


def _parse_hold(obj: Any) -> Hold | None:
    if not isinstance(obj, dict):
        return None
    if any(k not in obj for k in ("id", "camera", "from", "to")):
        return None
    ident = obj["id"]
    cam = obj["camera"]
    frm = obj["from"]
    to = obj["to"]
    if not isinstance(ident, str) or not _NAME_RE.fullmatch(ident):
        return None
    if not isinstance(cam, str) or not _NAME_RE.fullmatch(cam):
        return None
    for v in (frm, to):
        if isinstance(v, bool) or not isinstance(v, int) or v < 0:
            return None
    if not frm < to:
        return None
    return Hold(ident, cam, frm, to)


# ---------------------------------------------------------------- state file

def _load_state() -> None:
    global _policy, _holds, _damaged
    path = os.path.join(STATE_DIR, STATE_FILE)
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
    except FileNotFoundError:
        return
    except OSError:
        _damaged = True
        return
    head, sep, payload = raw.partition(b"\n")
    try:
        if not sep or hashlib.sha256(payload).hexdigest().encode() != head:
            raise ValueError("checksum")
        obj = json.loads(payload)
        if not isinstance(obj, dict) or obj.get("v") != 1:
            raise ValueError("version")
        pol = obj.get("policy")
        if pol is not None:
            pol = _valid_policy(pol)
            if pol is None:
                raise ValueError("policy")
        holds: dict[str, Hold] = {}
        raw_holds = obj.get("holds")
        if not isinstance(raw_holds, list):
            raise ValueError("holds")
        for item in raw_holds:
            h = _parse_hold(item)
            if h is None or h.hold_id in holds:
                raise ValueError("hold")
            holds[h.hold_id] = h
        _policy, _holds = pol, holds
    except Exception:
        _policy, _holds, _damaged = None, {}, True


def _write_state(policy: dict[str, Any] | None,
                 holds: dict[str, Hold]) -> None:
    payload = json.dumps(
        {"v": 1, "policy": policy,
         "holds": [h.to_dict() for _, h in sorted(holds.items())]},
        separators=(",", ":"), sort_keys=True).encode()
    digest = hashlib.sha256(payload).hexdigest().encode()
    tmp = os.path.join(STATE_DIR, f".tmp.{os.getpid()}")
    try:
        with open(tmp, "wb") as fh:
            fh.write(digest + b"\n" + payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, os.path.join(STATE_DIR, STATE_FILE))
        dfd = os.open(STATE_DIR, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


# ---------------------------------------------------------------- disk scans

def _free_bytes() -> int:
    try:
        st = os.statvfs(VIDEO_DIR)
    except OSError:
        return 0
    return st.f_bavail * st.f_frsize


def _rescan_locked(force: bool) -> None:
    global _index, _index_bytes, _newest_end, _last_scan
    if not force and time.monotonic() - _last_scan < _SCAN_S:
        return
    _last_scan = time.monotonic()
    segs: list[Segment] = []
    total = 0
    newest = 0
    try:
        cams = list(os.scandir(VIDEO_DIR))
    except OSError:
        cams = []
    for c in cams:
        if not _NAME_RE.fullmatch(c.name) or not c.is_dir(follow_symlinks=False):
            continue
        try:
            files = list(os.scandir(c.path))
        except OSError:
            continue
        for f in files:
            m = _SEG_RE.fullmatch(f.name)
            if m is None or not f.is_file(follow_symlinks=False):
                continue
            length = int(m.group(2))
            if length > 60000:
                continue
            try:
                size = f.stat(follow_symlinks=False).st_size
            except OSError:
                continue
            start = int(m.group(1))
            end = start + length
            segs.append(Segment(c.name, start, end, f.name, f.path, size))
            total += size
            if end > newest:
                newest = end
    _index = segs
    _index_bytes = total
    _newest_end = newest


def _read_clock() -> int | None:
    try:
        with open(CLOCK_FILE, "r") as fh:
            return int(fh.read().strip())
    except (OSError, ValueError):
        return None


# ---------------------------------------------------------------- helpers

def _holds_by_camera() -> dict[str, list[tuple[int, int]]]:
    by: dict[str, list[tuple[int, int]]] = {}
    for h in _holds.values():
        by.setdefault(h.camera, []).append((h.from_ms, h.to_ms))
    return by


def _under_hold(seg: Segment, by_cam: dict[str, list[tuple[int, int]]]) -> bool:
    for frm, to in by_cam.get(seg.camera, ()):
        if seg.start < to and seg.end > frm:
            return True
    return False


def _limits(camera: str) -> tuple[int, int]:
    assert _policy is not None
    cams: dict[str, dict[str, int]] = _policy["cameras"]
    lim = cams.get(camera, cams["*"])
    return lim["min"], lim["max"]


def _drop(gone: set[str]) -> None:
    global _index, _index_bytes
    if gone:
        _index = [s for s in _index if s.path not in gone]
        _index_bytes = sum(s.size for s in _index)


def _unlink(path: str) -> None:
    try:
        os.unlink(path)
    except OSError:
        pass


# ---------------------------------------------------------------- maintenance

def _age_pass(eff: int, by_cam: dict[str, list[tuple[int, int]]]) -> None:
    gone: set[str] = set()
    for s in _index:
        mx = _limits(s.camera)[1]
        if s.end < eff - mx * 1000 and not _under_hold(s, by_cam):
            _unlink(s.path)
            gone.add(s.path)
    _drop(gone)


def _space_pass(eff: int | None, by_cam: dict[str, list[tuple[int, int]]]) -> None:
    # `eff` None = unreadable clock: every segment counts as inside its `min`,
    # so the first tier is empty and deletion falls straight to "the rest".
    assert _policy is not None
    reserve: int = _policy["reserve"]
    free = _free_bytes()
    if free >= reserve:
        return
    cands = sorted((s for s in _index if not _under_hold(s, by_cam)),
                   key=lambda s: s.start)
    early: list[Segment] = []
    late: list[Segment] = []
    for s in cands:
        mn = _limits(s.camera)[0]
        (early if eff is not None and s.end < eff - mn * 1000 else late).append(s)
    gone: set[str] = set()
    for s in early + late:
        _unlink(s.path)
        gone.add(s.path)
        free = _free_bytes()
        if free >= reserve:
            break
    _drop(gone)


def _tick() -> None:
    with _lock:
        _rescan_locked(False)
        if _damaged or _policy is None or not _index:
            return
        now = _read_clock()
        # Unreadable clock: nothing for age; every segment counts as inside its
        # `min` for space. Space deletion must still carry on (rule 4).
        eff: int | None = None
        if now is not None:
            eff = min(now, _newest_end + _CLOCK_CAP_MS)
        by_cam = _holds_by_camera()
        if eff is not None:
            _age_pass(eff, by_cam)
        _space_pass(eff, by_cam)


def _maintainer() -> None:
    while True:
        time.sleep(_TICK_S)
        try:
            _tick()
        except Exception:
            traceback.print_exc()


# ---------------------------------------------------------------- HTTP API

app: Flask = Flask(__name__)


@app.errorhandler(404)
def _e404(err: Any) -> tuple[Response, int]:
    return jsonify({}), 404


@app.errorhandler(405)
def _e405(err: Any) -> tuple[Response, int]:
    return jsonify({}), 405


@app.put("/policy")
def put_policy() -> tuple[Response, int]:
    global _policy
    body = request.get_json(force=True, silent=True)
    pol = _valid_policy(body)
    if pol is None:
        return jsonify({}), 400
    with _lock:
        if _damaged:
            return jsonify({}), 503
        try:
            _write_state(pol, _holds)
        except OSError:
            return jsonify({}), 507
        _policy = pol
    return jsonify({}), 200


@app.put("/hold")
def put_hold() -> tuple[Response, int]:
    global _holds
    body = request.get_json(force=True, silent=True)
    h = _parse_hold(body)
    if h is None:
        return jsonify({}), 400
    with _lock:
        if _damaged:
            return jsonify({}), 503
        old = _holds.get(h.hold_id)
        if old is not None:
            if (old.camera, old.from_ms, old.to_ms) == (h.camera, h.from_ms, h.to_ms):
                return jsonify({}), 200
            return jsonify({}), 409
        new_holds = dict(_holds)
        new_holds[h.hold_id] = h
        try:
            _write_state(_policy, new_holds)
        except OSError:
            return jsonify({}), 507
        _holds = new_holds
    return jsonify({}), 200


@app.route("/hold/<hold_id>", methods=["DELETE"])
def delete_hold(hold_id: str) -> tuple[Response, int]:
    global _holds
    if not _NAME_RE.fullmatch(hold_id):
        return jsonify({}), 400
    with _lock:
        if _damaged:
            return jsonify({}), 503
        if hold_id not in _holds:
            return jsonify({}), 404
        new_holds = dict(_holds)
        del new_holds[hold_id]
        try:
            _write_state(_policy, new_holds)
        except OSError:
            return jsonify({}), 507
        _holds = new_holds
    return jsonify({}), 200


@app.get("/holds")
def get_holds() -> tuple[Response, int]:
    with _lock:
        holds = [h.to_dict() for _, h in sorted(_holds.items())]
    return jsonify({"holds": holds}), 200


@app.get("/status")
def get_status() -> tuple[Response, int]:
    with _lock:
        _rescan_locked(False)
        free = _free_bytes()
        if _damaged or _policy is None:
            state = "stopped"
        elif free < _policy["reserve"]:
            state = "short"
        else:
            state = "ok"
        by_cam = _holds_by_camera()
        held = sum(1 for s in _index if _under_hold(s, by_cam))
        body = {"state": state, "free": free, "segments": len(_index),
                "bytes": _index_bytes, "held": held}
    return jsonify(body), 200


# ---------------------------------------------------------------- main

def main() -> None:
    for d in (VIDEO_DIR, STATE_DIR):
        try:
            os.makedirs(d, exist_ok=True)
        except OSError:
            pass
    _load_state()
    threading.Thread(target=_maintainer, daemon=True, name="maintainer").start()
    app.run(host="127.0.0.1", port=PORT, threaded=True, use_reloader=False)


if __name__ == "__main__":
    main()
