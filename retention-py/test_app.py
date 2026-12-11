"""Tests for the retention service.

Fast validation/lifecycle tests run in-process through Flask's test client (the
module is re-imported per test with fresh env dirs). Behaviour that depends on
the maintenance loop, timing or a restart runs against a real `python app.py`
subprocess.
"""
from __future__ import annotations

import errno
import importlib
import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Iterator

import pytest

HERE: Path = Path(__file__).resolve().parent
APP: Path = HERE / "app.py"
ENV_KEYS: tuple[str, ...] = ("VIDEO_DIR", "STATE_DIR", "CLOCK_FILE", "PORT")


def now_ms() -> int:
    return int(time.time() * 1000)


def wait_until(pred: Any, timeout: float = 6.0, interval: float = 0.2) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(interval)
    return False


# ------------------------------------------------------------- subprocess server


class Server:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.video = root / "video"
        self.state = root / "state"
        self.video.mkdir(parents=True, exist_ok=True)
        self.state.mkdir(parents=True, exist_ok=True)
        self.clock = root / "clock"
        self.log = root / "server.log"
        self.port = self._free_port()
        self.proc: subprocess.Popen[bytes] | None = None
        self.start()

    @staticmethod
    def _free_port() -> int:
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = int(s.getsockname()[1])
        s.close()
        return port

    def _logtext(self) -> str:
        try:
            return self.log.read_text(errors="replace")[-4000:]
        except OSError:
            return "<no log>"

    def start(self) -> None:
        env = dict(os.environ)
        env.update(
            PORT=str(self.port),
            VIDEO_DIR=str(self.video),
            STATE_DIR=str(self.state),
            CLOCK_FILE=str(self.clock),
        )
        self.clock.write_text(str(now_ms()))
        with open(self.log, "ab") as logf:
            self.proc = subprocess.Popen(
                [sys.executable, str(APP)], env=env, cwd=str(self.root),
                stdout=logf, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        deadline = time.monotonic() + 12.0
        while time.monotonic() < deadline:
            assert self.proc is not None
            if self.proc.poll() is not None:
                pytest.fail(f"server exited early:\n{self._logtext()}")
            try:
                code, _ = self.req("GET", "/status")
                if code == 200:
                    return
            except OSError:
                pass
            time.sleep(0.05)
        pytest.fail(f"server never became ready:\n{self._logtext()}")

    def stop(self) -> None:
        if self.proc is None:
            return
        self.proc.terminate()
        try:
            self.proc.wait(10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(10)
        self.proc = None

    def restart(self) -> None:
        self.stop()
        self.start()

    def req(self, method: str, path: str, body: Any = None,
            raw: bytes | None = None) -> tuple[int, Any]:
        url = f"http://127.0.0.1:{self.port}{path}"
        data = raw if raw is not None else (
            json.dumps(body).encode() if body is not None else None)
        r = urllib.request.Request(
            url, data=data, method=method,
            headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(r, timeout=5) as resp:
                text = resp.read()
                return int(resp.status), (json.loads(text) if text else None)
        except urllib.error.HTTPError as e:
            text = e.read()
            try:
                return int(e.code), (json.loads(text) if text else None)
            except ValueError:
                return int(e.code), None

    def status(self) -> dict[str, Any]:
        code, body = self.req("GET", "/status")
        assert code == 200, f"status {code} {body!r}"
        assert isinstance(body, dict)
        return body

    def set_clock_raw(self, text: str) -> None:
        self.clock.write_text(text)

    def segment(self, camera: str, start: int, length: int,
                size: int = 100) -> Path:
        d = self.video / camera
        d.mkdir(parents=True, exist_ok=True)
        p = d / f"{start:013d}-{length}.mp4"
        p.write_bytes(b"x" * size)
        return p


@pytest.fixture()
def srv(tmp_path: Path) -> Iterator[Server]:
    s = Server(tmp_path)
    try:
        yield s
    finally:
        s.stop()


# --------------------------------------------------------------- in-process app


def load_app(tmp_path: Path) -> Any:
    video = tmp_path / "video"
    state = tmp_path / "state"
    video.mkdir(parents=True, exist_ok=True)
    state.mkdir(parents=True, exist_ok=True)
    clock = tmp_path / "clock"
    clock.write_text(str(now_ms()))
    saved = {k: os.environ.get(k) for k in ENV_KEYS}
    os.environ.update(
        VIDEO_DIR=str(video), STATE_DIR=str(state),
        CLOCK_FILE=str(clock), PORT="0")
    if str(HERE) not in sys.path:
        sys.path.insert(0, str(HERE))
    try:
        m = importlib.import_module("app")
        m = importlib.reload(m)
        return m
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


@pytest.fixture()
def mod(tmp_path: Path) -> Any:
    return load_app(tmp_path)


# =============================================================== policy validation

POLICY_OK = {"reserve": 10, "cameras": {"*": {"min": 0, "max": 5}}}


@pytest.mark.parametrize("bad", [
    {}, {"reserve": 1}, {"cameras": {}},
    {"reserve": -1, "cameras": {"*": {"min": 0, "max": 1}}},
    {"reserve": "10", "cameras": {"*": {"min": 0, "max": 1}}},
    {"reserve": 1.5, "cameras": {"*": {"min": 0, "max": 1}}},
    {"reserve": True, "cameras": {"*": {"min": 0, "max": 1}}},
    {"reserve": None, "cameras": {"*": {"min": 0, "max": 1}}},
    {"reserve": 0},
    {"reserve": 0, "cameras": {"a": {"min": 0, "max": 1}}},
    {"reserve": 0, "cameras": "*"},
    {"reserve": 0, "cameras": {"*": {"min": 0}}},
    {"reserve": 0, "cameras": {"*": {"min": 0, "max": 1, "x": 2}}},
    {"reserve": 0, "cameras": {"*": 5}},
    {"reserve": 0, "cameras": {"*": {"min": 2, "max": 1}}},
    {"reserve": 0, "cameras": {"*": {"min": -1, "max": 1}}},
    {"reserve": 0, "cameras": {"*": {"min": 0.5, "max": 1}}},
    {"reserve": 0, "cameras": {"*": {"min": True, "max": 1}}},
    {"reserve": 0, "cameras": {"BAD": {"min": 0, "max": 1}, "*": {"min": 0, "max": 1}}},
    {"reserve": 0, "cameras": {"a" * 41: {"min": 0, "max": 1}, "*": {"min": 0, "max": 1}}},
    [1, 2, 3],
])
def test_policy_rejected(mod: Any, bad: Any) -> None:
    r = mod.app.test_client().put("/policy", json=bad)
    assert r.status_code == 400


@pytest.mark.parametrize("good", [
    {"reserve": 0, "cameras": {"*": {"min": 0, "max": 0}}},
    POLICY_OK,
    {"reserve": 10 ** 15, "cameras": {"*": {"min": 0, "max": 1}, "cam-1": {"min": 2, "max": 9}}},
])
def test_policy_accepted(mod: Any, good: Any) -> None:
    r = mod.app.test_client().put("/policy", json=good)
    assert r.status_code == 200
    assert r.get_json() == {}


def test_malformed_json_bodies(mod: Any) -> None:
    c = mod.app.test_client()
    assert c.put("/policy", data=b"{oops", content_type="application/json").status_code == 400
    assert c.put("/policy").status_code == 400  # no body at all
    assert c.put("/hold", data=b"[", content_type="application/json").status_code == 400
    assert c.put("/hold").status_code == 400


def test_routing(mod: Any) -> None:
    c = mod.app.test_client()
    assert c.get("/nope").status_code == 404
    assert c.post("/foo/bar").status_code == 404
    assert c.get("/holds/x").status_code == 404
    assert c.get("/policy/2").status_code == 404
    assert c.get("/policy").status_code == 405
    assert c.get("/status").status_code == 200
    assert c.put("/status", json={}).status_code == 405
    assert c.put("/holds", json={}).status_code == 405
    assert c.post("/hold", json={}).status_code == 405
    assert c.get("/hold").status_code == 405
    assert c.get("/hold/good-id").status_code == 405  # DELETE-only rule


# ==================================================================== holds API

def test_hold_lifecycle(mod: Any) -> None:
    c = mod.app.test_client()
    h = {"id": "h1", "camera": "cam", "from": 1000, "to": 2000}
    assert c.put("/hold", json=h).status_code == 200
    assert c.put("/hold", json=dict(h)).status_code == 200
    assert c.put("/hold", json={**h, "camera": "other"}).status_code == 409
    assert c.put("/hold", json={**h, "from": 999}).status_code == 409
    assert c.put("/hold", json={**h, "to": 2001}).status_code == 409
    assert c.put("/hold", json={**h, "id": "h2"}).status_code == 200
    got = c.get("/holds").get_json()
    assert got == {"holds": [
        {"id": "h1", "camera": "cam", "from": 1000, "to": 2000},
        {"id": "h2", "camera": "cam", "from": 1000, "to": 2000},
    ]}
    assert c.delete("/hold/h1").status_code == 200
    assert c.delete("/hold/h1").status_code == 404
    assert c.get("/holds").get_json()["holds"][0]["id"] == "h2"


@pytest.mark.parametrize("bad", [
    {}, {"id": "h"}, {"id": "h", "camera": "c"}, {"id": "h", "camera": "c", "from": 0},
    {"id": "H", "camera": "c", "from": 0, "to": 1},
    {"id": "a" * 41, "camera": "c", "from": 0, "to": 1},
    {"id": "a/b", "camera": "c", "from": 0, "to": 1},
    {"id": "h", "camera": "C!", "from": 0, "to": 1},
    {"id": "h", "camera": "c", "from": -1, "to": 1},
    {"id": "h", "camera": "c", "from": 0, "to": 0},
    {"id": "h", "camera": "c", "from": 5, "to": 1},
    {"id": "h", "camera": "c", "from": 0.5, "to": 1},
    {"id": "h", "camera": "c", "from": 0, "to": True},
    {"id": 7, "camera": "c", "from": 0, "to": 1},
])
def test_hold_rejected(mod: Any, bad: Any) -> None:
    assert mod.app.test_client().put("/hold", json=bad).status_code == 400


def test_delete_bad_id_is_400(mod: Any) -> None:
    c = mod.app.test_client()
    assert c.delete("/hold/UPPER").status_code == 400
    assert c.delete("/hold/has_underscore").status_code == 400
    assert c.delete("/hold/good-id-9").status_code == 404


# ================================================================== status/state

def test_status_shapes(mod: Any) -> None:
    c = mod.app.test_client()
    s = c.get("/status").get_json()
    assert s["state"] == "stopped"  # no policy yet
    assert set(s) == {"state", "free", "segments", "bytes", "held"}
    assert isinstance(s["free"], int) and s["free"] >= 0
    c.put("/policy", json={"reserve": 10 ** 12, "cameras": {"*": {"min": 0, "max": 0}}})
    assert c.get("/status").get_json()["state"] == "short"
    c.put("/policy", json={"reserve": 0, "cameras": {"*": {"min": 0, "max": 0}}})
    assert c.get("/status").get_json()["state"] == "ok"


# ================================================================== state file

def test_state_full_is_507_and_changes_nothing(mod: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    c = mod.app.test_client()
    assert c.put("/policy", json=POLICY_OK).status_code == 200
    orig = os.replace
    monkeypatch.setattr(os, "replace",
                        lambda *a, **k: (_ for _ in ()).throw(OSError(errno.ENOSPC, "full")))
    h = {"id": "h1", "camera": "cam", "from": 0, "to": 5}
    assert c.put("/hold", json=h).status_code == 507
    assert c.get("/holds").get_json() == {"holds": []}
    monkeypatch.setattr(os, "replace", orig)
    assert c.put("/hold", json=h).status_code == 200
    assert c.get("/holds").get_json()["holds"] == [h]
    assert os.listdir(mod.STATE_DIR) == ["state.json"]


@pytest.mark.parametrize("corrupt", ["flip", "truncate", "empty", "junk"])
def test_damaged_state(mod: Any, corrupt: str) -> None:
    c = mod.app.test_client()
    assert c.put("/policy", json=POLICY_OK).status_code == 200
    assert c.put("/hold", json={"id": "h1", "camera": "cam",
                                "from": 0, "to": 5}).status_code == 200
    path = Path(mod.STATE_DIR) / "state.json"
    raw = path.read_bytes()
    if corrupt == "flip":
        i = raw.index(b"\n") + 10
        raw = raw[:i] + bytes([(raw[i] + 1) % 256]) + raw[i + 1:]
    elif corrupt == "truncate":
        raw = raw[:-5]
    elif corrupt == "empty":
        raw = b""
    else:
        raw = b"not json at all, no newline here"
    path.write_bytes(raw)
    mod._load_state()
    assert mod._damaged
    assert c.get("/status").get_json()["state"] == "stopped"
    assert c.put("/hold", json={"id": "h9", "camera": "cam",
                                "from": 0, "to": 9}).status_code == 503
    assert c.put("/policy", json=POLICY_OK).status_code == 503
    assert c.delete("/hold/h1").status_code == 503
    assert path.read_bytes() == raw  # damaged records left as they are
    # nothing deletes: the maintenance tick returns early while damaged
    mod._tick()


def test_clean_state_survives_reload(mod: Any) -> None:
    c = mod.app.test_client()
    assert c.put("/policy", json=POLICY_OK).status_code == 200
    assert c.put("/hold", json={"id": "h1", "camera": "cam",
                                "from": 10, "to": 20}).status_code == 200
    mod._load_state()
    assert not mod._damaged
    got = mod.app.test_client().get("/holds").get_json()
    assert got == {"holds": [{"id": "h1", "camera": "cam", "from": 10, "to": 20}]}


# ============================================================ service behaviour

def test_no_policy_never_deletes(srv: Server) -> None:
    p = srv.segment("cam", now_ms() - 3_600_000, 5000)
    assert srv.status()["state"] == "stopped"
    time.sleep(3.0)
    assert p.exists()
    code, _ = srv.req("PUT", "/policy",
                      {"reserve": 0, "cameras": {"*": {"min": 0, "max": 0}}})
    assert code == 200
    assert wait_until(lambda: not p.exists()), "segment not deleted after policy"


def test_age_deletes_old_keeps_new(srv: Server) -> None:
    code, _ = srv.req("PUT", "/policy",
                      {"reserve": 0, "cameras": {"*": {"min": 0, "max": 0}}})
    assert code == 200
    old = srv.segment("cam", now_ms() - 3_600_000, 5000)
    fresh = srv.segment("cam", now_ms() - 1000, 30000)
    assert wait_until(lambda: not old.exists(), timeout=5.0)
    time.sleep(1.5)
    assert fresh.exists()


def test_age_uses_camera_max(srv: Server) -> None:
    code, _ = srv.req("PUT", "/policy", {"reserve": 0, "cameras": {
        "*": {"min": 0, "max": 120}, "slow": {"min": 0, "max": 7200}}})
    assert code == 200
    gone = srv.segment("fast", now_ms() - 600_000, 5000)   # ended 10 min ago
    keep = srv.segment("slow", now_ms() - 600_000, 5000)
    assert wait_until(lambda: not gone.exists(), timeout=5.0)
    time.sleep(1.5)
    assert keep.exists()


def test_holds_protect_until_removed(srv: Server) -> None:
    code, _ = srv.req("PUT", "/policy",
                      {"reserve": 0, "cameras": {"*": {"min": 0, "max": 0}}})
    assert code == 200
    start = now_ms() - 3_600_000
    held = srv.segment("cam", start, 5000)
    loose = srv.segment("cam", start + 60_000, 5000)
    edge = srv.segment("cam", start + 200_000, 5000)
    assert srv.req("PUT", "/hold", {"id": "h1", "camera": "cam",
                                    "from": start - 1000,
                                    "to": start + 5000 + 1000})[0] == 200
    # hold ending exactly at the segment start does NOT overlap (half-open)
    assert srv.req("PUT", "/hold", {"id": "h2", "camera": "cam",
                                    "from": start + 100_000,
                                    "to": start + 200_000})[0] == 200
    assert wait_until(lambda: not loose.exists(), timeout=5.0)
    assert wait_until(lambda: not edge.exists(), timeout=5.0)
    time.sleep(1.0)
    assert held.exists()
    assert srv.status()["held"] == 1
    assert srv.req("DELETE", "/hold/h1")[0] == 200
    assert wait_until(lambda: not held.exists(), timeout=5.0)


def test_hold_is_per_camera(srv: Server) -> None:
    code, _ = srv.req("PUT", "/policy",
                      {"reserve": 0, "cameras": {"*": {"min": 0, "max": 0}}})
    assert code == 200
    start = now_ms() - 3_600_000
    a = srv.segment("a", start, 5000)
    b = srv.segment("b", start, 5000)
    assert srv.req("PUT", "/hold", {"id": "h", "camera": "a",
                                    "from": 0, "to": 10 ** 15})[0] == 200
    assert wait_until(lambda: not b.exists(), timeout=5.0)
    time.sleep(1.0)
    assert a.exists()


def test_space_deletes_regardless_of_min(srv: Server) -> None:
    free = srv.status()["free"]
    code, _ = srv.req("PUT", "/policy", {"reserve": free + 10 ** 12, "cameras": {
        "*": {"min": 3600, "max": 7200}, "keep": {"min": 3600, "max": 7200}}})
    assert code == 200
    now = now_ms()
    s1 = srv.segment("a", now - 10_000, 5000)
    s2 = srv.segment("a", now - 20_000, 5000)
    s3 = srv.segment("b", now - 30_000, 5000)
    held = srv.segment("keep", now - 40_000, 5000)
    assert srv.req("PUT", "/hold", {"id": "h", "camera": "keep",
                                    "from": 0, "to": 10 ** 15})[0] == 200
    def cleared() -> bool:
        st = srv.status()
        return st["segments"] == 1 and st["held"] == 1
    assert wait_until(cleared, timeout=6.0)
    assert not s1.exists() and not s2.exists() and not s3.exists()
    assert held.exists()
    assert srv.status()["state"] == "short"


def test_status_counts(srv: Server) -> None:
    code, _ = srv.req("PUT", "/policy",
                      {"reserve": 0, "cameras": {"*": {"min": 0, "max": 99999}}})
    assert code == 200
    now = now_ms()
    srv.segment("a", now - 10_000, 5000, size=100)
    srv.segment("a", now - 20_000, 5000, size=200)
    srv.segment("b", now - 30_000, 5000, size=300)
    assert srv.req("PUT", "/hold", {"id": "h", "camera": "a",
                                    "from": now - 25_000,
                                    "to": now - 4_000})[0] == 200
    def counted() -> bool:
        st = srv.status()
        return st["segments"] == 3 and st["bytes"] == 600 and st["held"] == 2
    assert wait_until(counted, timeout=5.0)
    assert srv.status()["state"] == "ok"


def test_clock_garbage_blocks_deletion(srv: Server) -> None:
    code, _ = srv.req("PUT", "/policy",
                      {"reserve": 0, "cameras": {"*": {"min": 0, "max": 0}}})
    assert code == 200
    p = srv.segment("cam", now_ms() - 3_600_000, 5000)
    srv.set_clock_raw("not a number")
    assert srv.status()["state"] == "ok"
    time.sleep(3.0)
    assert p.exists()
    srv.set_clock_raw("12345.5")  # not a whole number either
    time.sleep(1.5)
    assert p.exists()
    srv.set_clock_raw(str(now_ms() + 10_000))
    assert wait_until(lambda: not p.exists(), timeout=5.0)


def test_clock_capped_at_newest_end_plus_10min(srv: Server) -> None:
    code, _ = srv.req("PUT", "/policy", {"reserve": 0, "cameras": {
        "*": {"min": 0, "max": 900}, "hot": {"min": 0, "max": 500}}})
    assert code == 200
    now = now_ms()
    # segment ended ~20 min ago by the clock; the cap puts "now" at end+10min,
    # so max=900s keeps it and max=500s deletes it
    keep = srv.segment("a", now - 1_205_000, 5000)
    gone = srv.segment("hot", now - 1_205_000, 5000)
    assert wait_until(lambda: not gone.exists(), timeout=5.0)
    time.sleep(1.5)
    assert keep.exists()


def test_non_segments_are_untouched(srv: Server) -> None:
    code, _ = srv.req("PUT", "/policy",
                      {"reserve": 0, "cameras": {"*": {"min": 0, "max": 0}}})
    assert code == 200
    cam = srv.video / "cam"
    cam.mkdir()
    junk = ["notes.txt", "123456789012-5000.mp4", "12345678901234-5000.mp4",
            "1234567890123-0.mp4", "1234567890123-01234.mp4",
            "1234567890123-60001.mp4", "1234567890123-5000.MP4",
            "1234567890123-5000.mp4.tmp"]
    for name in junk:
        (cam / name).write_bytes(b"x" * 10)
    (cam / "1234567890123-5000.mp4").mkdir()  # directory named like a segment
    nested = cam / "sub" / "1234567890123-4000.mp4"
    nested.parent.mkdir()
    nested.write_bytes(b"x" * 10)
    outside = srv.video / "target.mp4"  # not under a camera dir
    outside.write_bytes(b"x" * 10)
    link = cam / "1234567890200-5000.mp4"
    link.symlink_to(os.path.join("..", outside.name))  # named like a segment but a link
    realdir = srv.root / "realdir"
    realdir.mkdir()
    inside_symcam = realdir / "1234567890300-5000.mp4"
    inside_symcam.write_bytes(b"x" * 10)
    (srv.video / "symcam").symlink_to(realdir.name)  # camera as a link
    real = srv.segment("cam", now_ms() - 3_600_000, 5000)
    assert wait_until(lambda: not real.exists(), timeout=5.0)
    time.sleep(1.5)
    for name in junk:
        assert (cam / name).exists(), name
    assert (cam / "1234567890123-5000.mp4").is_dir()
    assert nested.exists()
    assert link.is_symlink() and outside.exists()
    assert inside_symcam.exists()  # camera link never followed
    assert srv.status()["segments"] == 0


def test_policy_and_holds_survive_restart(srv: Server) -> None:
    code, _ = srv.req("PUT", "/policy",
                      {"reserve": 4096, "cameras": {"*": {"min": 1, "max": 2},
                                                    "b": {"min": 3, "max": 4}}})
    assert code == 200
    h1 = {"id": "a-hold", "camera": "cam", "from": 10, "to": 20}
    h2 = {"id": "b-hold", "camera": "b", "from": 0, "to": 5}
    assert srv.req("PUT", "/hold", h1)[0] == 200
    assert srv.req("PUT", "/hold", h2)[0] == 200
    srv.restart()
    code, got = srv.req("GET", "/holds")
    assert code == 200
    assert got == {"holds": [h1, h2]}
    # re-PUT the same holds still answers 200 (they are the same), and the
    # policy is still in force (state ok, not stopped)
    assert srv.req("PUT", "/hold", h1)[0] == 200
    assert srv.req("PUT", "/hold", {**h1, "to": 21})[0] == 409
    assert srv.status()["state"] == "ok"


def test_damaged_after_restart(srv: Server) -> None:
    assert srv.req("PUT", "/policy",
                   {"reserve": 0, "cameras": {"*": {"min": 0, "max": 0}}})[0] == 200
    start = now_ms() - 3_600_000
    p = srv.segment("cam", start, 5000)
    srv.stop()
    path = srv.state / "state.json"
    raw = path.read_bytes()
    i = raw.index(b"\n") + 3
    damaged = raw[:i] + bytes([(raw[i] + 1) % 256]) + raw[i + 1:]
    path.write_bytes(damaged)
    srv.start()
    assert srv.status()["state"] == "stopped"
    assert srv.req("PUT", "/hold", {"id": "h", "camera": "c",
                                    "from": 0, "to": 1})[0] == 503
    assert srv.req("PUT", "/policy", POLICY_OK)[0] == 503
    assert srv.req("DELETE", "/hold/x")[0] == 503
    assert path.read_bytes() == damaged
    time.sleep(3.0)
    assert p.exists()  # nothing deleted while stopped


# ========================================================= unreadable clock

def test_unreadable_clock_no_age_delete_space_delete_runs(mod: Any) -> None:
    """Rule 4: an unreadable clock blocks *age* deletion but not space deletion."""
    c = mod.app.test_client()
    now = now_ms()
    cam = Path(mod.VIDEO_DIR) / "a"
    cam.mkdir()
    old = cam / f"{now - 3_600_000:013d}-5000.mp4"  # far past max=0
    old.write_bytes(b"x" * 10)
    assert c.put("/policy", json={"reserve": 0,
                                  "cameras": {"*": {"min": 0, "max": 0}}}).status_code == 200
    for garbage in ("", "soon", "1.5e30", "-"):
        Path(mod.CLOCK_FILE).write_text(garbage)
        mod._tick()
        assert old.exists(), f"age-deleted with clock {garbage!r}"
    os.unlink(mod.CLOCK_FILE)
    mod._tick()
    assert old.exists()  # missing clock file: same
    # space deletion must still work with the clock unreadable: reserve above
    # free forces the oldest (only) segment away
    Path(mod.CLOCK_FILE).write_text("soon")
    free = mod._free_bytes()
    assert c.put("/policy", json={"reserve": free + 10 ** 11,
                                  "cameras": {"*": {"min": 0, "max": 0}}}).status_code == 200
    mod._tick()
    assert not old.exists(), "space deletion must run with an unreadable clock"


def test_unreadable_clock_space_pass_stops_at_reserve(
        mod: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    """With the clock unreadable every segment counts as inside its min, yet
    space deletion runs oldest-first and stops as soon as free is back over
    the reserve. _free_bytes is faked so the accounting is exact: free starts
    short and each unlink frees 500 bytes; reserve 1200 deletes exactly the
    3 oldest."""
    c = mod.app.test_client()
    now = now_ms()
    cam = Path(mod.VIDEO_DIR) / "a"
    cam.mkdir()
    paths: list[Path] = []
    for i in range(4):  # all far past max=0: age would delete all four
        p = cam / f"{now - 100 * 3_600_000 + i * 60_000:013d}-5000.mp4"
        p.write_bytes(b"x" * 10)
        paths.append(p)
    Path(mod.CLOCK_FILE).write_text("soon")
    assert c.put("/policy", json={"reserve": 1200,
                                  "cameras": {"*": {"min": 0, "max": 0}}}).status_code == 200
    seen = {"n": 0}

    def fake_free() -> int:
        v = 100 + 500 * seen["n"]  # 100, 600, 1100, 1600, ...
        seen["n"] += 1
        return v

    monkeypatch.setattr(mod, "_free_bytes", fake_free)
    mod._tick()
    assert not paths[0].exists() and not paths[1].exists() \
        and not paths[2].exists(), "oldest must go first with an unreadable clock"
    assert paths[3].exists(), "space deletion must stop once free >= reserve"


def test_unreadable_clock_space_deletion_still_works(srv: Server) -> None:
    """End to end: with the clock unreadable age deletes nothing, but a
    reserve above free still deletes, oldest first; restoring the clock lets
    age clean up whatever the space rule left."""
    code, _ = srv.req("PUT", "/policy",
                      {"reserve": 0, "cameras": {"*": {"min": 0, "max": 60}}})
    assert code == 200
    now = now_ms()
    olds: list[Path] = []
    for i in range(12):
        cam = "a" if i % 2 == 0 else "b"
        start = now - 100 * 3_600_000 + i * 60_000
        olds.append(srv.segment(cam, start, 5000, size=512 * 1024))
    assert wait_until(lambda: srv.status()["segments"] == 12, timeout=6.0)
    for garbage in ("", "soon", "1.5e30", "-"):
        srv.set_clock_raw(garbage)
        time.sleep(1.2)
        assert srv.status()["segments"] == 12, f"deleted with clock {garbage!r}"
    srv.clock.unlink()
    time.sleep(1.5)
    assert srv.status()["segments"] == 12  # missing clock file: same
    # space rule still runs: reserve above free forces deletion (the test disk
    # is shared, so only "something went, oldest first" is asserted here; the
    # exact stop-at-reserve accounting is the in-process fake-free test)
    free = srv.status()["free"]
    code, _ = srv.req("PUT", "/policy",
                      {"reserve": free + 1024 * 1024,
                       "cameras": {"*": {"min": 0, "max": 60}}})
    assert code == 200
    assert wait_until(lambda: srv.status()["segments"] < 12, timeout=6.0), \
        "space deletion must still work with an unreadable clock"
    assert not olds[0].exists(), "must delete oldest first"
    # restoring the clock: age deletes the remaining old ones, keeps a fresh
    fresh = srv.segment("a", now - 1000, 1000, size=100)
    srv.set_clock_raw(str(now))
    assert wait_until(lambda: srv.status()["segments"] <= 1, timeout=6.0)
    assert fresh.exists()
    assert all(not p.exists() for p in olds)
