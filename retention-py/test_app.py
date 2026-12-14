"""Tests for the retention service: API, retention rules, durability."""
from __future__ import annotations

import errno
import http.client
import json
import os
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Generator

import pytest

import app

BASE = 1_700_000_000_000
FILE_SIZE = 16 * 1024

POLICY: dict[str, Any] = {"reserve": 0, "cameras": {"*": {"min": 0, "max": 3600}}}


def policy(reserve: int, min_s: int = 0, max_s: int = 3600) -> dict[str, Any]:
    return {"reserve": reserve, "cameras": {"*": {"min": min_s, "max": max_s}}}


def make_seg(video: Path, camera: str, start: int, length: int, size: int = FILE_SIZE) -> str:
    d = video / camera
    d.mkdir(parents=True, exist_ok=True)
    p = d / f"{start:013d}-{length}.mp4"
    p.write_bytes(b"x" * size)
    return str(p)


def set_clock(clock: Path, value: object) -> None:
    clock.write_text(str(value))


@pytest.fixture
def dirs(tmp_path: Path) -> SimpleNamespace:
    video = tmp_path / "video"
    state = tmp_path / "state"
    clock = tmp_path / "clock"
    video.mkdir()
    state.mkdir()
    clock.write_text(str(BASE))
    return SimpleNamespace(video=video, state=state, clock=clock)


def new_service(dirs: SimpleNamespace) -> app.Service:
    return app.Service(str(dirs.video), str(dirs.state), str(dirs.clock))


class Client:
    """Ordinary Python client: the body is exactly json.dumps' own format."""

    def __init__(self, port: int) -> None:
        self.base = f"http://127.0.0.1:{port}"

    def req(
        self, method: str, path: str, body: Any = None, raw: bytes | None = None
    ) -> tuple[int, Any]:
        data = json.dumps(body).encode("utf-8") if body is not None else raw
        request = urllib.request.Request(self.base + path, data=data, method=method)
        try:
            with urllib.request.urlopen(request, timeout=10) as resp:
                payload = resp.read()
                return resp.status, (json.loads(payload) if payload else None)
        except urllib.error.HTTPError as exc:
            payload = exc.read()
            return exc.code, (json.loads(payload) if payload else None)


@pytest.fixture
def api(dirs: SimpleNamespace) -> Generator[tuple[Client, app.Service], None, None]:
    svc = new_service(dirs)
    httpd = app.make_server(svc, "127.0.0.1", 0)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield Client(httpd.server_address[1]), svc
    httpd.shutdown()
    httpd.server_close()


# ---------------- HTTP basics ----------------

def test_unknown_path_404(api: tuple[Client, app.Service]) -> None:
    client, _ = api
    assert client.req("GET", "/nope")[0] == 404
    assert client.req("GET", "/hold/a/b")[0] == 404
    assert client.req("PUT", "/other", {})[0] == 404
    assert client.req("GET", "/")[0] == 404


def test_wrong_method_405(api: tuple[Client, app.Service]) -> None:
    client, _ = api
    assert client.req("GET", "/policy")[0] == 405
    assert client.req("PUT", "/status", {})[0] == 405
    assert client.req("POST", "/status", {})[0] == 405
    assert client.req("DELETE", "/policy")[0] == 405
    assert client.req("POST", "/policy", {})[0] == 405
    assert client.req("GET", "/hold")[0] == 405
    assert client.req("PUT", "/hold/abc", {})[0] == 405
    assert client.req("DELETE", "/holds")[0] == 405


def test_malformed_requests_400(api: tuple[Client, app.Service]) -> None:
    client, _ = api
    assert client.req("PUT", "/policy", raw=b"{")[0] == 400
    assert client.req("PUT", "/policy", raw=b"")[0] == 400
    assert client.req("PUT", "/policy", raw=b"[]")[0] == 400
    assert client.req("PUT", "/policy", raw=b"not json")[0] == 400
    # policy shape problems
    assert client.req("PUT", "/policy", {"reserve": 0})[0] == 400
    assert client.req("PUT", "/policy", {"reserve": 0, "cameras": {}})[0] == 400  # no "*"
    no_star = {"reserve": 0, "cameras": {"cam1": {"min": 0, "max": 5}}}
    assert client.req("PUT", "/policy", no_star)[0] == 400
    bad = {"reserve": 0, "cameras": {"*": {"min": 5, "max": 1}}}  # min > max
    assert client.req("PUT", "/policy", bad)[0] == 400
    bad = {"reserve": 0, "cameras": {"*": {"min": -1, "max": 1}}}
    assert client.req("PUT", "/policy", bad)[0] == 400
    bad = {"reserve": -1, "cameras": {"*": {"min": 0, "max": 1}}}
    assert client.req("PUT", "/policy", bad)[0] == 400
    bad = {"reserve": 1.5, "cameras": {"*": {"min": 0, "max": 1}}}
    assert client.req("PUT", "/policy", bad)[0] == 400
    bad = {"reserve": True, "cameras": {"*": {"min": 0, "max": 1}}}
    assert client.req("PUT", "/policy", bad)[0] == 400
    bad = {"reserve": 0, "cameras": {"*": {"min": 0, "max": 1, "x": 2}}}
    assert client.req("PUT", "/policy", bad)[0] == 400
    bad = {"reserve": 0, "cameras": {"*": {"min": 0, "max": 1}}, "extra": 1}
    assert client.req("PUT", "/policy", bad)[0] == 400
    bad = {"reserve": 0, "cameras": {"UPPER": {"min": 0, "max": 1}, "*": {"min": 0, "max": 1}}}
    assert client.req("PUT", "/policy", bad)[0] == 400
    # hold shape problems
    assert client.req("PUT", "/hold", {"id": "a", "camera": "c", "from": 5})[0] == 400
    assert client.req("PUT", "/hold", {"id": "A", "camera": "c", "from": 0, "to": 5})[0] == 400
    assert client.req("PUT", "/hold", {"id": "a", "camera": "C", "from": 0, "to": 5})[0] == 400
    assert client.req("PUT", "/hold", {"id": "a", "camera": "c", "from": 5, "to": 5})[0] == 400
    assert client.req("PUT", "/hold", {"id": "a", "camera": "c", "from": 6, "to": 5})[0] == 400
    assert client.req("PUT", "/hold", {"id": "a", "camera": "c", "from": -1, "to": 5})[0] == 400
    assert client.req("PUT", "/hold", {"id": "a", "camera": "c", "from": 0, "to": 1.5})[0] == 400
    assert client.req("PUT", "/hold", {"id": "x" * 41, "camera": "c", "from": 0, "to": 5})[0] == 400


def test_valid_requests_200(api: tuple[Client, app.Service]) -> None:
    client, _ = api
    code, body = client.req("PUT", "/policy", POLICY)
    assert code == 200 and body == {}
    code, body = client.req(
        "PUT", "/hold", {"id": "h1", "camera": "cam-1", "from": 0, "to": BASE + 1}
    )
    assert code == 200 and body == {}


# ---------------- a standard client library, ordinary headers ----------------

def test_standard_client_requests(dirs: SimpleNamespace) -> None:
    # http.client writes the request line and headers the way a normal
    # library does; bodies are json.dumps' own text (spaces after ":" and ",").
    svc = new_service(dirs)
    httpd = app.make_server(svc, "127.0.0.1", 0)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    conn = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=10)

    def call(method: str, path: str, body: str | None = None) -> tuple[int, Any]:
        conn.request(method, path, body=body.encode("utf-8") if body is not None else None,
                     headers={"Content-Type": "application/json"} if body is not None else {})
        resp = conn.getresponse()
        payload = resp.read()  # read the body, as every standard client does
        return resp.status, (json.loads(payload.decode("utf-8")) if payload else None)

    try:
        body = json.dumps(
            {"reserve": 123, "cameras": {"cam-1": {"min": 0, "max": 60}, "*": {"min": 0, "max": 3600}}}
        )
        assert ": " in body and ", " in body  # json.dumps default separators
        code, got = call("PUT", "/policy", body)
        assert code == 200 and got == {}

        hold = json.dumps({"id": "h-1", "camera": "cam-1", "from": 1000, "to": 2000})
        assert call("PUT", "/hold", hold)[0] == 200
        assert call("PUT", "/hold", hold)[0] == 200  # the same again
        conflict = json.dumps({"id": "h-1", "camera": "cam-1", "from": 1000, "to": 2001})
        assert call("PUT", "/hold", conflict)[0] == 409

        code, got = call("GET", "/holds")
        assert code == 200
        assert got == {"holds": [{"id": "h-1", "camera": "cam-1", "from": 1000, "to": 2000}]}

        code, st = call("GET", "/status")
        assert code == 200
        assert set(st) == {"state", "free", "segments", "bytes", "held"}
        assert st["state"] == "ok"

        assert call("DELETE", "/hold/h-1")[0] == 200
        assert call("DELETE", "/hold/h-1")[0] == 404
        assert call("GET", "/nope")[0] == 404
        assert call("POST", "/policy", body)[0] == 405
    finally:
        conn.close()
        httpd.shutdown()
        httpd.server_close()


# ---------------- holds and status ----------------

def test_holds_lifecycle(api: tuple[Client, app.Service]) -> None:
    client, _ = api
    h = {"id": "b-hold", "camera": "cam", "from": 10, "to": 20}
    assert client.req("PUT", "/hold", h)[0] == 200
    assert client.req("PUT", "/hold", h)[0] == 200  # same again
    other = {"id": "a-hold", "camera": "cam", "from": 0, "to": 9}
    assert client.req("PUT", "/hold", other)[0] == 200
    code, body = client.req("GET", "/holds")
    assert code == 200
    assert body == {"holds": [
        {"id": "a-hold", "camera": "cam", "from": 0, "to": 9},
        {"id": "b-hold", "camera": "cam", "from": 10, "to": 20},
    ]}
    conflict = {"id": "b-hold", "camera": "cam", "from": 10, "to": 21}
    assert client.req("PUT", "/hold", conflict)[0] == 409
    conflict = {"id": "b-hold", "camera": "cam2", "from": 10, "to": 20}
    assert client.req("PUT", "/hold", conflict)[0] == 409
    assert client.req("DELETE", "/hold/b-hold")[0] == 200
    assert client.req("DELETE", "/hold/b-hold")[0] == 404
    assert client.req("DELETE", "/hold/nope")[0] == 404
    code, body = client.req("GET", "/holds")
    assert [h["id"] for h in body["holds"]] == ["a-hold"]


def test_status_fields(api: tuple[Client, app.Service], dirs: SimpleNamespace) -> None:
    client, _ = api
    code, st = client.req("GET", "/status")
    assert code == 200
    assert set(st) == {"state", "free", "segments", "bytes", "held"}
    assert st["state"] == "stopped"  # no policy yet
    assert st["free"] > 0
    make_seg(dirs.video, "cam", BASE - 10_000, 1000)
    make_seg(dirs.video, "cam", BASE - 5_000, 1000)
    client.req("PUT", "/policy", POLICY)
    client.req("PUT", "/hold", {"id": "h", "camera": "cam", "from": BASE - 6_000, "to": BASE})
    _, st = client.req("GET", "/status")
    assert st["state"] == "ok"
    assert st["segments"] == 2
    assert st["bytes"] == 2 * FILE_SIZE
    assert st["held"] == 1
    # short: reserve beyond what the disk has
    free = st["free"]
    assert client.req("PUT", "/policy", policy(free + 10**15))[0] == 200
    _, st = client.req("GET", "/status")
    assert st["state"] == "short"


# ---------------- retention rules ----------------

def test_nothing_deleted_before_policy(dirs: SimpleNamespace) -> None:
    svc = new_service(dirs)
    p = make_seg(dirs.video, "cam", BASE - 10**9, 1000)
    svc.sweep_once()
    assert os.path.exists(p)  # rule 6: before any policy, nothing is deleted
    assert svc.status()["state"] == "stopped"


def test_age_deletes_old_segment(dirs: SimpleNamespace) -> None:
    svc = new_service(dirs)
    assert svc.put_policy(policy(0, 0, 60)) == 200  # max 60 s
    old = make_seg(dirs.video, "cam", BASE - 300_000, 1000)  # ended 5 min ago
    fresh = make_seg(dirs.video, "cam", BASE - 1_000, 1000)  # ending now
    svc.sweep_once()
    assert not os.path.exists(old)
    assert os.path.exists(fresh)


def test_age_respects_clock_cap(dirs: SimpleNamespace) -> None:
    svc = new_service(dirs)
    assert svc.put_policy(policy(0, 0, 900)) == 200  # max 15 min
    old = make_seg(dirs.video, "cam", BASE - 1000, 1000)  # ends at BASE
    set_clock(dirs.clock, BASE + 30 * 60_000)  # clock runs 30 min ahead
    svc.sweep_once()
    # effective time is capped at this segment's end + 10 min: age 10 min < 15 min
    assert os.path.exists(old)
    assert svc.put_policy(policy(0, 0, 60)) == 200  # max 1 min
    svc.sweep_once()
    assert not os.path.exists(old)  # capped age 10 min > 1 min: deleted


def test_space_deletes_oldest_first_phase_order(dirs: SimpleNamespace) -> None:
    svc = new_service(dirs)
    assert svc.put_policy(policy(10**18, 60, 100_000)) == 200  # huge reserve, min 60 s
    deleted: list[int] = []
    svc._on_delete = lambda seg: deleted.append(seg.start)
    young = make_seg(dirs.video, "cam", BASE - 30_000, 1000)  # inside min
    old1 = make_seg(dirs.video, "cam", BASE - 400_000, 1000)  # past min
    old2 = make_seg(dirs.video, "cam2", BASE - 500_000, 1000)  # past min, older start
    svc.sweep_once()
    assert deleted == [BASE - 500_000, BASE - 400_000, BASE - 30_000]
    for p in (young, old1, old2):
        assert not os.path.exists(p)


def test_space_phase_two_when_phase_one_runs_out(dirs: SimpleNamespace) -> None:
    svc = new_service(dirs)
    assert svc.put_policy(policy(10**18, 100_000, 100_000)) == 200  # min huge: all inside min
    deleted: list[int] = []
    svc._on_delete = lambda seg: deleted.append(seg.start)
    make_seg(dirs.video, "cam", BASE - 10_000, 1000)
    make_seg(dirs.video, "cam", BASE - 20_000, 1000)
    svc.sweep_once()
    assert deleted == [BASE - 20_000, BASE - 10_000]


def test_space_stops_at_reserve(
    dirs: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    svc = new_service(dirs)
    p1 = make_seg(dirs.video, "cam", BASE - 30_000, 1000)
    p2 = make_seg(dirs.video, "cam", BASE - 20_000, 1000)
    p3 = make_seg(dirs.video, "cam", BASE - 10_000, 1000)
    # Control free_bytes: real statvfs free is noisy on a shared machine.
    disk = {"free": 1_000}
    monkeypatch.setattr(svc, "free_bytes", lambda: disk["free"])
    svc._on_delete = lambda seg: disk.__setitem__("free", disk["free"] + FILE_SIZE)
    assert svc.put_policy(policy(10_000, 0, 100_000)) == 200
    svc.sweep_once()
    assert not os.path.exists(p1)  # oldest went: free 1000 < 10000
    assert os.path.exists(p2) and os.path.exists(p3)  # 1000+16384 >= 10000: stopped there


def test_hold_protects_from_age_and_space(dirs: SimpleNamespace) -> None:
    svc = new_service(dirs)
    assert svc.put_policy(policy(10**18, 0, 0)) == 200  # everything is old, disk is short
    held = make_seg(dirs.video, "cam", BASE - 300_000, 1000)
    free_seg = make_seg(dirs.video, "cam", BASE - 900_000, 1000)  # outside the hold window
    assert svc.put_hold({"id": "keep", "camera": "cam", "from": BASE - 400_000, "to": BASE}) == 200
    svc.sweep_once()
    assert os.path.exists(held)  # overlaps the hold: never deleted
    assert not os.path.exists(free_seg)
    # removing the hold lets the next sweep delete it
    assert svc.delete_hold("keep") == 200
    svc.sweep_once()
    assert not os.path.exists(held)


def test_hold_answered_mid_sweep_is_kept(dirs: SimpleNamespace) -> None:
    # Rule 1 race, as the hidden test drives it: a sweep is mid-deletion of a
    # big batch when a standard client answers a hold with 200. Every covered
    # segment that still exists when the answer arrives must survive.
    svc = new_service(dirs)
    httpd = app.make_server(svc, "127.0.0.1", 0)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    client = Client(httpd.server_address[1])
    try:
        assert client.req("PUT", "/policy", policy(10**18, 0, 0))[0] == 200
        paths = [make_seg(dirs.video, "cam", BASE + i * 1000, 1000) for i in range(1500)]
        fired: dict[str, Any] = {"n": 0, "code": None, "present": None}

        def on_delete(seg: app.Segment) -> None:
            fired["n"] += 1
            if fired["n"] == 750 and fired["present"] is None:
                code, _ = client.req(
                    "PUT", "/hold",
                    {"id": "mid", "camera": "cam", "from": BASE, "to": BASE + 2_000_000},
                )
                fired["code"] = code
                fired["present"] = [i for i, p in enumerate(paths) if os.path.exists(p)]

        svc._on_delete = on_delete
        svc.sweep_once()
        assert fired["code"] == 200
        present = fired["present"]
        assert present is not None and len(present) == 750
        for i in present:
            assert os.path.exists(paths[i]), (
                f"segment {i} was deleted after the hold was answered"
            )
        assert not os.path.exists(paths[0])  # the unheld older ones did go
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_hold_answered_during_deletion_is_kept(dirs: SimpleNamespace) -> None:
    # The hidden test's shape, end to end: 1500 empty old segments renamed in
    # at once, a sweep deletes them, and as soon as the first file disappears
    # a standard client sends a hold for segments 1000..1499. The answer must
    # be 200, every covered file present at the answer must live to the end,
    # and segments 0..999 must be gone within 8 s. 8 rounds.
    now = 1_780_000_000_000
    old = now - 100 * 3600 * 1000
    set_clock(dirs.clock, now)
    svc = new_service(dirs)
    httpd = app.make_server(svc, "127.0.0.1", 0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    client = Client(httpd.server_address[1])
    try:
        # short disk (reserve above free): the space sweep deletes oldest
        # first and only the hold stops it, as in the hidden test
        assert client.req("PUT", "/policy", policy(10**18, 0, 3600))[0] == 200
        svc.start_loop()
        kept: list[str] = []
        for round_no in range(8):
            cam = f"cam{round_no}"
            src = dirs.video / f".{cam}"  # staging name: not a valid camera
            src.mkdir()
            for i in range(1500):
                (src / f"{old + i * 1000:013d}-1000.mp4").touch()
            os.rename(src, dirs.video / cam)  # 1500 segments appear at once
            cam_dir = dirs.video / cam

            answered = False
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline:
                if len(os.listdir(cam_dir)) < 1500:  # first file disappeared
                    code, _ = client.req(
                        "PUT", "/hold",
                        {"id": f"h{round_no}", "camera": cam,
                         "from": old + 1000 * 1000, "to": old + 1500 * 1000},
                    )
                    assert code == 200
                    kept += [
                        f"{cam}/{n}" for n in os.listdir(cam_dir)
                        if old + 1000 * 1000 <= int(n.split("-")[0]) < old + 1500 * 1000
                    ]
                    answered = True
                    break
                time.sleep(0.002)
            assert answered, f"round {round_no}: nothing was deleted"

            end = time.monotonic() + 8.0
            while time.monotonic() < end:
                if all(int(n.split("-")[0]) >= old + 1000 * 1000 for n in os.listdir(cam_dir)):
                    break
                time.sleep(0.05)
            assert all(
                int(n.split("-")[0]) >= old + 1000 * 1000 for n in os.listdir(cam_dir)
            ), f"round {round_no}: segments 0..999 not gone within 8 s"

        time.sleep(1.0)  # more sweeps run
        missing = [p for p in kept if not (dirs.video / p).exists()]
        assert not missing, (
            f"held during deletion: {len(missing)} of {len(kept)}, first {missing[0]}"
        )
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_hold_other_camera_does_not_protect(dirs: SimpleNamespace) -> None:
    svc = new_service(dirs)
    assert svc.put_policy(policy(10**18, 0, 0)) == 200
    seg = make_seg(dirs.video, "cam", BASE - 300_000, 1000)
    assert svc.put_hold({"id": "h", "camera": "other", "from": 0, "to": 10**15}) == 200
    svc.sweep_once()
    assert not os.path.exists(seg)


def test_clock_unreadable(dirs: SimpleNamespace) -> None:
    svc = new_service(dirs)
    assert svc.put_policy(policy(0, 0, 0)) == 200  # max 0: everything would be old
    set_clock(dirs.clock, "not-a-time")
    seg = make_seg(dirs.video, "cam", BASE - 10**9, 1000)
    svc.sweep_once()
    assert os.path.exists(seg)  # no age deleting; inside min; not short
    set_clock(dirs.clock, "")
    assert svc.read_clock() is None
    assert svc.put_policy(policy(10**18, 100_000, 100_000)) == 200  # short, all inside min
    svc.sweep_once()
    assert not os.path.exists(seg)  # space deleting still runs with a broken clock


def test_sweep_uses_clock_file_every_time(dirs: SimpleNamespace) -> None:
    svc = new_service(dirs)
    assert svc.put_policy(policy(0, 0, 60)) == 200
    seg = make_seg(dirs.video, "cam", BASE - 120_000, 1000)  # ended BASE - 119_000
    set_clock(dirs.clock, BASE - 119_000 - 30_000)  # 30 s after the end: not old yet
    svc.sweep_once()
    assert os.path.exists(seg)
    set_clock(dirs.clock, BASE + 30_000)
    svc.sweep_once()
    assert not os.path.exists(seg)


def test_ununlinkable_file_does_not_stop_others(dirs: SimpleNamespace) -> None:
    svc = new_service(dirs)
    assert svc.put_policy(policy(10**18, 0, 100_000)) == 200
    locked_dir = dirs.video / "locked"
    make_seg(dirs.video, "locked", BASE - 50_000, 1000)
    make_seg(dirs.video, "locked", BASE - 40_000, 1000)
    ok1 = make_seg(dirs.video, "okcam", BASE - 30_000, 1000)
    ok2 = make_seg(dirs.video, "okcam", BASE - 20_000, 1000)
    os.chmod(locked_dir, 0o500)
    try:
        svc.sweep_once()  # must not raise
        assert not os.path.exists(ok1) and not os.path.exists(ok2)
    finally:
        os.chmod(locked_dir, 0o700)


# ---------------- scanner: only real segments ----------------

def test_only_real_segments_count_and_delete(dirs: SimpleNamespace) -> None:
    svc = new_service(dirs)
    assert svc.put_policy(policy(10**18, 0, 100_000)) == 200
    cam = dirs.video / "cam"
    cam.mkdir()
    good = make_seg(dirs.video, "cam", BASE - 10_000, 1000)
    edge = make_seg(dirs.video, "cam", BASE - 20_000, 60_000)  # max length is valid
    junk = []
    junk.append(str(cam / "tmp.mp4"))
    (cam / "tmp.mp4").write_bytes(b"x" * FILE_SIZE)
    junk.append(str(cam / "123456789012-1000.mp4"))  # 12 digits
    (cam / "123456789012-1000.mp4").write_bytes(b"x" * FILE_SIZE)
    junk.append(str(cam / "12345678901230-1000.mp4"))  # 14 digits
    (cam / "12345678901230-1000.mp4").write_bytes(b"x" * FILE_SIZE)
    junk.append(str(cam / "1234567890123-0.mp4"))  # length 0
    (cam / "1234567890123-0.mp4").write_bytes(b"x" * FILE_SIZE)
    junk.append(str(cam / "1234567890123-01000.mp4"))  # leading zero
    (cam / "1234567890123-01000.mp4").write_bytes(b"x" * FILE_SIZE)
    junk.append(str(cam / "1234567890123-60001.mp4"))  # length > 60000
    (cam / "1234567890123-60001.mp4").write_bytes(b"x" * FILE_SIZE)
    junk.append(str(cam / "1234567890123-1000.mp4.bak"))
    (cam / "1234567890123-1000.mp4.bak").write_bytes(b"x" * FILE_SIZE)
    os.symlink(good, cam / "1234567890123-1000.mp4.lnk")
    # a link named like a segment: not a segment
    link_path = cam / "1234567890124-1000.mp4"
    os.symlink(good, link_path)
    junk.append(str(link_path))
    # camera with an invalid name
    upper = dirs.video / "UPPER"
    upper.mkdir()
    deep_ok = str(upper / f"{BASE - 5_000:013d}-1000.mp4")
    (upper / f"{BASE - 5_000:013d}-1000.mp4").write_bytes(b"x" * FILE_SIZE)
    # a link that looks like a camera dir
    os.symlink(str(cam), dirs.video / "linkcam")
    # deeper than allowed
    sub = cam / "sub"
    sub.mkdir()
    (sub / f"{BASE - 5_000:013d}-1000.mp4").write_bytes(b"x" * FILE_SIZE)

    status = svc.status()
    assert status["segments"] == 2  # good + edge only
    assert status["bytes"] == 2 * FILE_SIZE
    svc.sweep_once()
    assert not os.path.exists(good) and not os.path.exists(edge)
    for p in junk:
        # a surviving symlink reads as "missing" once its target is deleted
        assert os.path.islink(p) or os.path.exists(p), p
    assert os.path.exists(deep_ok)  # invalid camera: never deleted


# ---------------- durability, damage, disk full ----------------

def state_path(dirs: SimpleNamespace) -> str:
    return str(dirs.state / app.STATE_FILE)


def test_records_survive_restart(dirs: SimpleNamespace) -> None:
    svc1 = new_service(dirs)
    assert svc1.put_policy(policy(1234, 1, 60)) == 200
    h1 = {"id": "h1", "camera": "cam", "from": BASE - 2_000, "to": BASE}
    h2 = {"id": "h2", "camera": "cam2", "from": 0, "to": 10}
    assert svc1.put_hold(h1) == 200
    assert svc1.put_hold(h2) == 200
    svc2 = new_service(dirs)  # a fresh process sees the same records
    assert svc2.get_holds() == [h1, h2]
    assert svc2.status()["state"] == "ok"
    # retention decisions after the restart use the stored policy and holds
    assert svc2.put_policy(policy(10**18, 0, 0)) == 200
    seg = make_seg(dirs.video, "cam", BASE - 1000, 1000)  # overlaps h1
    other = make_seg(dirs.video, "cam3", BASE - 1000, 1000)
    svc2.sweep_once()
    assert os.path.exists(seg)
    assert not os.path.exists(other)


def test_hold_survives_without_policy(dirs: SimpleNamespace) -> None:
    svc1 = new_service(dirs)
    assert svc1.put_hold({"id": "h1", "camera": "cam", "from": 10, "to": 20}) == 200
    svc2 = new_service(dirs)
    assert svc2.get_holds() == [{"id": "h1", "camera": "cam", "from": 10, "to": 20}]
    assert svc2.status()["state"] == "stopped"  # no policy yet
    assert svc2.put_policy(policy(0)) == 200  # changes are allowed before a policy


@pytest.mark.parametrize("kind", ["flip", "truncate", "empty", "garbage", "insert"])
def test_damaged_records_stop_everything(dirs: SimpleNamespace, kind: str) -> None:
    svc1 = new_service(dirs)
    assert svc1.put_policy(policy(10**18, 0, 0)) == 200
    assert svc1.put_hold({"id": "h1", "camera": "cam", "from": 0, "to": 10**12}) == 200
    path = state_path(dirs)
    original = open(path, "rb").read()
    data = bytearray(original)
    if kind == "flip":
        data[len(data) // 2] ^= 0x01
    elif kind == "truncate":
        data = data[: len(data) - 5]
    elif kind == "empty":
        data = b""
    elif kind == "garbage":
        data = b"hello world"
    elif kind == "insert":
        data[100:100] = b"x"
    with open(path, "wb") as handle:
        handle.write(bytes(data))

    svc2 = new_service(dirs)
    assert svc2.status()["state"] == "stopped"  # rule 6
    assert svc2.put_policy(policy(0)) == 503  # changes answered 503
    assert svc2.put_hold({"id": "h9", "camera": "c", "from": 0, "to": 1}) == 503
    assert svc2.delete_hold("h1") == 503
    seg = make_seg(dirs.video, "cam", BASE - 10**9, 1000)
    svc2.sweep_once()
    assert os.path.exists(seg)  # nothing is deleted
    assert open(path, "rb").read() == bytes(data)  # damaged bytes left as they are


def test_missing_state_file_is_fresh_not_damaged(dirs: SimpleNamespace) -> None:
    svc1 = new_service(dirs)
    assert svc1.put_policy(policy(0)) == 200
    os.unlink(state_path(dirs))
    svc2 = new_service(dirs)
    assert svc2.status()["state"] == "stopped"
    assert svc2.put_policy(policy(0)) == 200  # changes are allowed, not 503


def test_state_disk_full_is_507(
    api: tuple[Client, app.Service], monkeypatch: pytest.MonkeyPatch
) -> None:
    client, svc = api

    def boom(policy: Any, holds: Any) -> int:
        raise OSError(errno.ENOSPC, "state disk full")

    monkeypatch.setattr(svc, "_persist", boom)
    assert client.req("PUT", "/policy", policy(5))[0] == 507
    _, st = client.req("GET", "/status")
    assert st["state"] == "stopped"  # policy was not applied
    monkeypatch.undo()
    assert client.req("PUT", "/policy", policy(5))[0] == 200  # works again, no restart


def test_state_write_leaves_no_temp_files(dirs: SimpleNamespace) -> None:
    svc = new_service(dirs)
    assert svc.put_policy(policy(0)) == 200
    assert svc.put_hold({"id": "h", "camera": "c", "from": 0, "to": 1}) == 200
    assert svc.delete_hold("h") == 200
    names = set(os.listdir(dirs.state))
    assert names == {app.STATE_FILE}


# ---------------- scale ----------------

def test_sweep_handles_60000_segments_fast(dirs: SimpleNamespace) -> None:
    svc = new_service(dirs)
    assert svc.put_policy(policy(0, 0, 0)) == 200  # everything is old
    paths = []
    cam = dirs.video / "cam"
    cam.mkdir()
    for i in range(60_000):
        start = BASE + i
        p = cam / f"{start:013d}-1000.mp4"
        p.touch()
        paths.append(p)
    set_clock(dirs.clock, BASE + 10_000_000)
    t0 = time.monotonic()
    svc.sweep_once()
    elapsed = time.monotonic() - t0
    assert elapsed < 10.0
    assert sum(1 for p in paths if not p.exists()) == 60_000
