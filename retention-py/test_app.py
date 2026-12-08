#!/usr/bin/env python3
"""Tests for the retention service."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from typing import Any, Optional, Tuple

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import app  # noqa: E402


# --- helpers -----------------------------------------------------------------


def make_env(tmp_path: Any) -> "Env":
    return Env(tmp_path)


def adopt_policy(store: app.Retention, reserve: int = 10 ** 15, min_s: int = 0, max_s: int = 100000) -> int:
    return store.state.apply_policy(
        {"reserve": reserve, "cameras": {"*": {"min": min_s, "max": max_s}}}
    )


def free_plus_one(video: str) -> int:
    stat = os.statvfs(video)
    return stat.f_bavail * stat.f_frsize + 1


def make_segment(env: "Env", camera: str, start: int, length: int, size_bytes: int = 4096) -> str:
    os.makedirs(os.path.join(env.video, camera), exist_ok=True)
    path = os.path.join(env.video, camera, "%013d-%d.mp4" % (start, length))
    with open(path, "wb") as handle:
        handle.write(b"x" * size_bytes)
    return path


def segment_exists(env: "Env", camera: str, start: int, length: int) -> bool:
    return os.path.exists(os.path.join(env.video, camera, "%013d-%d.mp4" % (start, length)))


def remove_segment(env: "Env", camera: str, start: int, length: int) -> None:
    path = os.path.join(env.video, camera, "%013d-%d.mp4" % (start, length))
    try:
        os.remove(path)
    except OSError:
        pass


def clock(env: "Env", ms: int) -> None:
    with open(env.clock, "w") as handle:
        handle.write(str(ms))


def write_clock_raw(env: "Env", value: str) -> None:
    with open(env.clock, "w") as handle:
        handle.write(value)


def http(method: str, url: str, body: Any = None) -> Tuple[int, dict]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", "ignore")
        try:
            return exc.code, json.loads(raw) if raw else {}
        except ValueError:
            return exc.code, {}


class Server:
    def __init__(self, retention: app.Retention) -> None:
        handler = app._make_handler(retention)
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def start(self) -> "Server":
        self.thread.start()
        return self

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def live_server(tmp_path: Any) -> Tuple["Env", Server, app.Retention]:
    env = make_env(tmp_path)
    store = app.Retention(env.state, env.video, env.clock)
    server = Server(store).start()
    return env, server, store


# --- fixtures ----------------------------------------------------------------


@pytest.fixture
def env(tmp_path: Any) -> "Env":
    return make_env(tmp_path)


@pytest.fixture
def live(tmp_path: Any) -> Tuple["Env", Server, app.Retention]:
    environment, server, store = live_server(tmp_path)
    try:
        yield environment, server, store
    finally:
        server.close()


# --- HTTP contract -----------------------------------------------------------


def test_no_policy_status_stopped(live: Tuple["Env", Server, app.Retention]) -> None:
    _, server, _ = live
    status, body = http("GET", server.url + "/status")
    assert status == 200
    assert body["state"] == "stopped"


def test_put_policy_then_status_ok(live: Tuple["Env", Server, app.Retention]) -> None:
    _, server, store = live
    assert adopt_policy(store, reserve=1234, min_s=1, max_s=2) == 200
    status, body = http("GET", server.url + "/status")
    assert status == 200
    assert body["state"] == "ok"


def test_malformed_json_is_400(live: Tuple["Env", Server, app.Retention]) -> None:
    _, server, _ = live
    req = urllib.request.Request(server.url + "/policy", b"{not json", method="PUT")
    try:
        urllib.request.urlopen(req, timeout=5)
        code = 999
    except urllib.error.HTTPError as exc:
        code = exc.code
    assert code == 400


def test_missing_fields_is_400(live: Tuple["Env", Server, app.Retention]) -> None:
    _, server, _ = live
    assert http("PUT", server.url + "/policy", {"reserve": 5})[0] == 400
    assert http("PUT", server.url + "/policy", {"reserve": 5, "cameras": {"min": 0, "max": 1}})[0] == 400
    assert http("PUT", server.url + "/policy", {"reserve": -1, "cameras": {"*": {"min": 0, "max": 1}}})[0] == 400
    assert http("PUT", server.url + "/policy", {"reserve": 1.5, "cameras": {"*": {"min": 0, "max": 1}}})[0] == 400
    assert http("PUT", server.url + "/policy", {"reserve": 1, "cameras": {"*": {"min": 2, "max": 1}}})[0] == 400


def test_unknown_path_is_404(live: Tuple["Env", Server, app.Retention]) -> None:
    _, server, _ = live
    assert http("GET", server.url + "/nope")[0] == 404
    assert http("PUT", server.url + "/nope", {})[0] == 404


def test_wrong_method_is_405(live: Tuple["Env", Server, app.Retention]) -> None:
    _, server, _ = live
    assert http("GET", server.url + "/policy")[0] == 405
    assert http("POST", server.url + "/status")[0] == 405
    assert http("PUT", server.url + "/holds")[0] == 405


def test_hold_create_get_delete(live: Tuple["Env", Server, app.Retention]) -> None:
    _, server, _ = live
    base = server.url
    assert http("PUT", base + "/hold", {"id": "a", "camera": "c1", "from": 100, "to": 200})[0] == 200
    assert http("PUT", base + "/hold", {"id": "a", "camera": "c1", "from": 100, "to": 200})[0] == 200
    assert http("PUT", base + "/hold", {"id": "a", "camera": "c1", "from": 100, "to": 300})[0] == 409
    assert http("PUT", base + "/hold", {"id": "b", "camera": "c2", "from": 0, "to": 50})[0] == 200
    _, listed = http("GET", base + "/holds")
    assert [h["id"] for h in listed["holds"]] == ["a", "b"]
    assert http("DELETE", base + "/hold/missing")[0] == 404
    assert http("DELETE", base + "/hold/a")[0] == 200
    _, listed = http("GET", base + "/holds")
    assert [h["id"] for h in listed["holds"]] == ["b"]


def test_hold_validation(live: Tuple["Env", Server, app.Retention]) -> None:
    _, server, _ = live
    base = server.url
    assert http("PUT", base + "/hold", {"id": "A", "camera": "c", "from": 1, "to": 2})[0] == 400
    assert http("PUT", base + "/hold", {"id": "x", "camera": "c", "from": 2, "to": 2})[0] == 400
    assert http("PUT", base + "/hold", {"id": "x", "camera": "c", "from": 3, "to": 2})[0] == 400
    assert http("PUT", base + "/hold", {"id": "x", "camera": "c", "from": -1, "to": 2})[0] == 400


# --- space reclamation (rule 2) ---------------------------------------------


def test_space_reclaims_oldest_first(env: "Env") -> None:
    store = app.Retention(env.state, env.video, env.clock)
    adopt_policy(store, reserve=free_plus_one(env.video), min_s=0, max_s=100000)
    now = 1_700_000_000_000
    make_segment(env, "cam", now - 5000, 100)
    make_segment(env, "cam", now - 4000, 100)
    clock(env, now)
    store.sweep()
    assert not segment_exists(env, "cam", now - 5000, 100)
    assert segment_exists(env, "cam", now - 4000, 100)


def test_short_fills_min_then_rest(env: "Env") -> None:
    store = app.Retention(env.state, env.video, env.clock)
    now = 1_700_000_000_000
    make_segment(env, "cam", now - 100000, 100)
    make_segment(env, "cam", now - 100, 100)
    code = store.state.apply_policy(
        {"reserve": free_plus_one(env.video), "cameras": {"*": {"min": 10, "max": 100000}}}
    )
    assert code == 200
    clock(env, now)
    store.sweep()
    assert not segment_exists(env, "cam", now - 100000, 100)
    assert segment_exists(env, "cam", now - 100, 100)


def test_short_run_out_takes_recent(env: "Env") -> None:
    """When short and no ended>min segments remain, even recent video goes."""
    store = app.Retention(env.state, env.video, env.clock)
    now = 1_700_000_000_000
    make_segment(env, "cam", now - 100, 100)
    make_segment(env, "cam", now - 50, 100)
    code = store.state.apply_policy(
        {"reserve": free_plus_one(env.video), "cameras": {"*": {"min": 10, "max": 100000}}}
    )
    assert code == 200
    clock(env, now)
    store.sweep()
    assert not segment_exists(env, "cam", now - 100, 100)
    assert segment_exists(env, "cam", now - 50, 100)


# --- hold protection (rule 1) ------------------------------------------------


def test_segment_overlapping_hold_is_protected(env: "Env") -> None:
    store = app.Retention(env.state, env.video, env.clock)
    adopt_policy(store, reserve=0, min_s=0, max_s=3)
    start = 1_700_000_000_000
    end = start + 1000
    make_segment(env, "cam", start, 1000)
    store.state.apply_hold({"id": "h1", "camera": "cam", "from": start, "to": end})
    clock(env, end + 5000)
    store.sweep()
    assert segment_exists(env, "cam", start, 1000)


def test_hold_removed_allows_deletion(env: "Env") -> None:
    store = app.Retention(env.state, env.video, env.clock)
    adopt_policy(store, reserve=0, min_s=0, max_s=3)
    start = 1_700_000_000_000
    end = start + 1000
    make_segment(env, "cam", start, 1000)
    store.state.apply_hold({"id": "h1", "camera": "cam", "from": start, "to": end})
    clock(env, end + 5000)
    store.sweep()
    assert segment_exists(env, "cam", start, 1000)
    store.state.delete_hold("h1")
    store.sweep()
    assert not segment_exists(env, "cam", start, 1000)


# --- age (rule 3) ------------------------------------------------------------


def test_expired_segment_is_deleted(env: "Env") -> None:
    store = app.Retention(env.state, env.video, env.clock)
    adopt_policy(store, reserve=0, min_s=0, max_s=3)
    start = 1_700_000_000_000
    end = start + 1000
    make_segment(env, "cam", start, 1000)
    clock(env, end + 10000)
    store.sweep()
    assert not segment_exists(env, "cam", start, 1000)


def test_fresh_segment_survives(env: "Env") -> None:
    store = app.Retention(env.state, env.video, env.clock)
    adopt_policy(store, reserve=0, min_s=0, max_s=3)
    start = 1_700_000_000_000
    end = start + 1000
    make_segment(env, "cam", start, 1000)
    clock(env, end + 100)
    store.sweep()
    assert segment_exists(env, "cam", start, 1000)


# --- clock safety (rule 4) ---------------------------------------------------


def test_bad_clock_disables_age_deletion(env: "Env") -> None:
    store = app.Retention(env.state, env.video, env.clock)
    adopt_policy(store, reserve=0, min_s=0, max_s=3)
    start = 1_700_000_000_000
    end = start + 1000
    make_segment(env, "cam", start, 1000)
    with open(env.clock, "w") as handle:
        handle.write("not-a-number")
    store.sweep()
    assert segment_exists(env, "cam", start, 1000)


def test_clock_capped_at_newest_plus_ten_minutes(env: "Env") -> None:
    store = app.Retention(env.state, env.video, env.clock)
    adopt_policy(store, reserve=0, min_s=0, max_s=600)
    start = 1_700_000_000_000
    end = start + 1000
    make_segment(env, "cam", start, 1000)
    clock(env, end + 10 * 60 * 1000 + 5000)
    store.sweep()
    assert segment_exists(env, "cam", start, 1000)


# --- durability across restart ----------------------------------------------


def test_state_survives_restart(env: "Env") -> None:
    store = app.Retention(env.state, env.video, env.clock)
    adopt_policy(store, reserve=42, min_s=5, max_s=9)
    again = app.Retention(env.state, env.video, env.clock)
    assert again.mode == "running"
    assert again.policy["reserve"] == 42
    assert again.policy["cameras"]["*"] == {"min": 5, "max": 9}


def test_no_policy_is_stopped(env: "Env") -> None:
    store = app.Retention(env.state, env.video, env.clock)
    assert store.mode == "no_policy"
    assert store.status(1000, 0) == "stopped"


def test_emptied_state_is_damaged(env: "Env") -> None:
    adopt_policy(app.Retention(env.state, env.video, env.clock))
    open(os.path.join(env.state, "state"), "w").close()
    store = app.Retention(env.state, env.video, env.clock)
    assert store.mode == "damaged"


def test_truncated_state_is_damaged(env: "Env") -> None:
    adopt_policy(app.Retention(env.state, env.video, env.clock))
    path = os.path.join(env.state, "state")
    with open(path, "rb") as handle:
        data = handle.read()
    with open(path, "wb") as handle:
        handle.write(data[: len(data) // 2])
    store = app.Retention(env.state, env.video, env.clock)
    assert store.mode == "damaged"


def test_flipped_byte_state_is_damaged(env: "Env") -> None:
    adopt_policy(app.Retention(env.state, env.video, env.clock))
    path = os.path.join(env.state, "state")
    with open(path, "r+b") as handle:
        data = bytearray(handle.read())
        data[20] ^= 0xFF
        handle.seek(0)
        handle.write(data)
    store = app.Retention(env.state, env.video, env.clock)
    assert store.mode == "damaged"


def test_damaged_records_answer_503_and_delete_nothing(env: "Env") -> None:
    store = app.Retention(env.state, env.video, env.clock)
    adopt_policy(store, reserve=0, min_s=0, max_s=3)
    start = 1_700_000_000_000
    end = start + 1000
    make_segment(env, "cam", start, 1000)
    store.state.apply_hold({"id": "h1", "camera": "cam", "from": start, "to": end})
    path = os.path.join(env.state, "state")
    with open(path, "r+b") as handle:
        data = bytearray(handle.read())
        data[30] ^= 0xFF
        handle.seek(0)
        handle.write(data)
    restarted = app.Retention(env.state, env.video, env.clock)
    assert restarted.mode == "damaged"
    assert restarted.state.apply_policy({"reserve": 1, "cameras": {"*": {"min": 0, "max": 1}}}) == 503
    assert restarted.state.apply_hold({"id": "z", "camera": "cam", "from": 0, "to": 1}) == 503
    assert restarted.state.delete_hold("z") == 503
    clock(env, end + 5000)
    restarted.sweep()
    assert segment_exists(env, "cam", start, 1000)


# --- undeletable file (rule 2/5) --------------------------------------------


def test_undeletable_file_does_not_stop_others(env: "Env") -> None:
    if os.geteuid() == 0:
        pytest.skip("root bypasses permission checks")
    store = app.Retention(env.state, env.video, env.clock)
    adopt_policy(store, reserve=free_plus_one(env.video), min_s=0, max_s=100000)
    now = 1_700_000_000_000
    ro_cam = os.path.join(env.video, "ro")
    os.makedirs(ro_cam, exist_ok=True)
    with open(os.path.join(ro_cam, "%013d-100.mp4" % (now - 3000)), "wb") as handle:
        handle.write(b"x" * 4096)
    os.chmod(ro_cam, 0o500)
    make_segment(env, "ok", now - 2000, 100)
    clock(env, now)
    try:
        store.sweep()
    finally:
        os.chmod(ro_cam, 0o700)
    assert not segment_exists(env, "ok", now - 2000, 100)


# --- non-segment files untouched --------------------------------------------


def test_links_and_temp_files_are_not_deleted(env: "Env") -> None:
    store = app.Retention(env.state, env.video, env.clock)
    adopt_policy(store, reserve=0, min_s=0, max_s=100000)
    now = 1_700_000_000_000
    cam = os.path.join(env.video, "cam")
    os.makedirs(cam, exist_ok=True)
    make_segment(env, "cam", now, 100)
    link = os.path.join(cam, "%013d-100.mp4" % (now + 1))
    os.symlink("/etc/hostname", link)
    temp = os.path.join(cam, "%013d-100.mp4.tmp" % (now + 2))
    with open(temp, "wb") as handle:
        handle.write(b"x" * 100)
    deeper = os.path.join(cam, "sub", "%013d-100.mp4" % (now + 3))
    os.makedirs(os.path.dirname(deeper), exist_ok=True)
    with open(deeper, "wb") as handle:
        handle.write(b"x" * 100)
    clock(env, now + 10 * 60 * 1000)
    store.sweep()
    assert segment_exists(env, "cam", now, 100)
    assert os.path.islink(link) and os.path.exists(link)
    assert os.path.exists(temp)
    assert os.path.exists(deeper)


# --- subprocess: the real build/start path ----------------------------------


def test_process_starts_and_serves(tmp_path: Any) -> None:
    environment = make_env(tmp_path)
    with open(environment.clock, "w") as handle:
        handle.write("7")
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    proc = subprocess.Popen(
        [sys.executable, os.path.join(HERE, "app.py")],
        env={
            **os.environ,
            "PORT": str(port),
            "VIDEO_DIR": environment.video,
            "STATE_DIR": environment.state,
            "CLOCK_FILE": environment.clock,
        },
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    url = f"http://127.0.0.1:{port}/status"
    started = False
    deadline = time.time() + 8
    while time.time() < deadline:
        try:
            status, _ = http("GET", url)
            if status == 200:
                started = True
                break
        except Exception:
            time.sleep(0.1)
    try:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        if not started:
            raise AssertionError("server did not listen within 8s")
    except Exception:
        raise
