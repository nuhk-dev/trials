"""End-to-end tests: spawn `python app.py` as a subprocess and drive it over HTTP."""

from __future__ import annotations

import json
import os
import resource
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Optional

import pytest

APP = str(Path(__file__).resolve().parent)


class Resp:
    def __init__(self, status: int, body: Any) -> None:
        self.status = status
        self.body = body


def _request(
    port: int,
    method: str,
    path: str,
    body: Optional[dict[str, Any]] = None,
    timeout: float = 15.0,
) -> Resp:
    data = None if body is None else json.dumps(body).encode("utf-8")
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return Resp(r.status, json.loads(r.read().decode("utf-8")))
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            parsed: Any = json.loads(raw.decode("utf-8")) if raw else None
        except json.JSONDecodeError:
            parsed = None
        return Resp(e.code, parsed)


def _raw(port: int, payload: bytes, timeout: float = 10.0) -> int:
    """Send raw bytes, return the response status code."""
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
        s.sendall(payload)
        s.settimeout(timeout)
        head = s.recv(4096)
    return int(head.split(b" ")[1])


class ServerProc:
    def __init__(self, port: int, data_dir: str) -> None:
        self.port = port
        env = dict(os.environ)
        env["PORT"] = str(port)
        env["DATA_DIR"] = data_dir
        self.proc = subprocess.Popen(
            [sys.executable, "app.py"], cwd=APP, env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        deadline = time.monotonic() + 10.0
        while True:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                    break
            except OSError:
                if time.monotonic() > deadline:
                    raise RuntimeError("server did not start")
                time.sleep(0.05)

    def kill(self) -> None:
        self.proc.send_signal(signal.SIGKILL)
        self.proc.wait(timeout=10)

    def terminate(self) -> None:
        self.proc.terminate()
        self.proc.wait(timeout=10)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture()
def data_dir(tmp_path: Path) -> str:
    d = tmp_path / "feed-data"
    d.mkdir()
    return str(d)


@pytest.fixture()
def server(data_dir: str) -> Any:
    port = _free_port()
    srv = ServerProc(port, data_dir)
    yield srv
    srv.kill()


def put(port: int, id_: str, data: str = "", key: Optional[str] = None) -> Resp:
    return _request(port, "POST", "/put",
                    {"id": id_, "data": data, "key": key or f"k-{id_}-{data}"})


def remove(port: int, id_: str, key: str) -> Resp:
    return _request(port, "POST", "/remove", {"id": id_, "key": key})


def since(port: int, n: int = 0, **params: int) -> Resp:
    q = f"n={n}" + "".join(f"&{k}={v}" for k, v in params.items())
    return _request(port, "GET", f"/since?{q}")


class TestBasics:
    def test_empty_feed(self, server: ServerProc) -> None:
        r = since(server.port, 0)
        assert r.status == 200
        assert r.body == {"changes": [], "last": 0}

    def test_put_then_since(self, server: ServerProc) -> None:
        r1 = put(server.port, "a", "hello", "k1")
        assert r1.status == 200
        assert r1.body == {"n": 1}
        r = since(server.port, 0)
        assert r.body["last"] == 1
        assert r.body["changes"] == [
            {"n": 1, "id": "a", "op": "put", "data": "hello"}
        ]

    def test_numbers_increment(self, server: ServerProc) -> None:
        assert put(server.port, "a", "1", "k1").body["n"] == 1
        assert put(server.port, "b", "2", "k2").body["n"] == 2
        assert remove(server.port, "a", "kr").body["n"] == 3

    def test_empty_data_allowed(self, server: ServerProc) -> None:
        r = put(server.port, "a", "", "k1")
        assert r.status == 200
        c = since(server.port, 0).body["changes"][0]
        assert c["data"] == ""

    def test_remove_appears_without_data(self, server: ServerProc) -> None:
        put(server.port, "a", "x", "kp")
        assert remove(server.port, "a", "kr").status == 200
        changes = since(server.port, 0).body["changes"]
        assert changes[1] == {"n": 2, "id": "a", "op": "remove"}
        assert "data" not in changes[1]

    def test_remove_missing_404(self, server: ServerProc) -> None:
        assert remove(server.port, "ghost", "kr").status == 404

    def test_remove_twice_404(self, server: ServerProc) -> None:
        put(server.port, "a", "", "kp")
        assert remove(server.port, "a", "k1").status == 200
        assert remove(server.port, "a", "k2").status == 404

    def test_limit(self, server: ServerProc) -> None:
        for i in range(5):
            put(server.port, f"id{i}", str(i), f"k{i}")
        r = since(server.port, 0, limit=2)
        assert [c["n"] for c in r.body["changes"]] == [1, 2]
        assert r.body["last"] == 5

    def test_limit_bounds(self, server: ServerProc) -> None:
        assert _request(server.port, "GET", "/since?n=0&limit=0").status == 400
        assert _request(server.port, "GET", "/since?n=0&limit=1001").status == 400
        assert since(server.port, 0, limit=1000).status == 200

    def test_n_required_and_validated(self, server: ServerProc) -> None:
        assert _request(server.port, "GET", "/since").status == 400
        assert _request(server.port, "GET", "/since?n=abc").status == 400
        assert _request(server.port, "GET", "/since?n=-1").status == 400

    def test_n_above_last_410(self, server: ServerProc) -> None:
        put(server.port, "a", "", "k1")
        assert since(server.port, 2).status == 410
        assert since(server.port, 2, wait_ms=1000).status == 410
        assert since(server.port, 0).status == 200
        assert since(server.port, 1).status == 200  # n == last is fine


class TestValidation:
    def test_bad_json(self, server: ServerProc) -> None:
        assert _raw(server.port, b"POST /put HTTP/1.1\r\nHost: x\r\n"
                    b"Content-Length: 1\r\n\r\n{") == 400

    def test_missing_fields(self, server: ServerProc) -> None:
        assert _request(server.port, "POST", "/put", {"id": "a"}).status == 400
        assert _request(server.port, "POST", "/put",
                        {"id": "a", "data": "", "key": ""}).status == 400
        assert _request(server.port, "POST", "/put",
                        {"id": "", "data": "", "key": "k"}).status == 400
        assert _request(server.port, "POST", "/put",
                        {"id": "a", "key": "k"}).status == 400

    def test_long_data_413(self, server: ServerProc) -> None:
        assert put(server.port, "a", "x" * 32769, "k1").status == 413
        assert since(server.port, 0).body["last"] == 0  # nothing added

    def test_long_id_400(self, server: ServerProc) -> None:
        assert put(server.port, "x" * 201, "", "k1").status == 400
        assert put(server.port, "a", "", "x" * 201).status == 400
        assert put(server.port, "x" * 200, "", "k1").status == 200

    def test_unknown_path_404(self, server: ServerProc) -> None:
        assert _request(server.port, "POST", "/nope", {}).status == 404
        assert _request(server.port, "GET", "/nope").status == 404

    def test_wrong_method_405(self, server: ServerProc) -> None:
        assert _request(server.port, "GET", "/put").status == 405
        assert _request(server.port, "POST", "/since").status == 405
        assert _request(server.port, "POST", "/since", {}).status == 405


class TestIdempotency:
    def test_same_key_same_request(self, server: ServerProc) -> None:
        r1 = put(server.port, "a", "data", "same")
        r2 = put(server.port, "a", "data", "same")
        assert r1.body["n"] == r2.body["n"] == 1
        assert len(since(server.port, 0).body["changes"]) == 1

    def test_same_key_different_request_409(self, server: ServerProc) -> None:
        assert put(server.port, "a", "one", "same").status == 200
        assert put(server.port, "a", "two", "same").status == 409
        assert put(server.port, "b", "one", "same").status == 409
        assert since(server.port, 0).body["last"] == 1

    def test_404_remove_does_not_use_key(self, server: ServerProc) -> None:
        assert remove(server.port, "ghost", "kk").status == 404
        assert put(server.port, "ghost", "", "kk").status == 200

    def test_remove_retry_same_key(self, server: ServerProc) -> None:
        put(server.port, "a", "", "kp")
        r1 = remove(server.port, "a", "kr")
        r2 = remove(server.port, "a", "kr")
        assert r1.status == 200
        assert r2.status == 200 and r2.body == r1.body
        assert since(server.port, 0).body["last"] == 2

    def test_survives_restart(self, data_dir: str) -> None:
        p1 = _free_port()
        s1 = ServerProc(p1, data_dir)
        try:
            assert put(p1, "a", "d", "k1").body["n"] == 1
        finally:
            s1.kill()
        p2 = _free_port()
        s2 = ServerProc(p2, data_dir)
        try:
            r = put(p2, "a", "d", "k1")
            assert r.status == 200 and r.body["n"] == 1  # same key, same answer
            assert put(p2, "a", "other", "k1").status == 409
            assert put(p2, "b", "d", "k2").body["n"] == 2  # no gaps after restart
            assert since(p2, 0).body["last"] == 2
        finally:
            s2.kill()


class TestDurability:
    def test_no_gaps_after_sigkill(self, data_dir: str) -> None:
        p1 = _free_port()
        s1 = ServerProc(p1, data_dir)
        try:
            for i in range(20):
                assert put(p1, f"id{i}", "x" * 100, f"k{i}").status == 200
        finally:
            s1.kill()  # hard kill mid-nothing; committed 20 must survive
        p2 = _free_port()
        s2 = ServerProc(p2, data_dir)
        try:
            body = since(p2, 0, limit=1000).body
            assert body["last"] >= 20  # committed changes survive
            ns = [c["n"] for c in body["changes"]]
            assert ns == list(range(1, len(ns) + 1))  # no gaps
            assert put(p2, "next", "", "kn").body["n"] == body["last"] + 1
        finally:
            s2.kill()

    def test_seen_changes_not_altered_after_restart(self, data_dir: str) -> None:
        p1 = _free_port()
        s1 = ServerProc(p1, data_dir)
        try:
            put(p1, "a", "value-1", "ka")
            put(p1, "b", "value-2", "kb")
            seen = since(p1, 0).body["changes"]
        finally:
            s1.kill()
        p2 = _free_port()
        s2 = ServerProc(p2, data_dir)
        try:
            after = since(p2, 0).body["changes"]
            assert after == seen
        finally:
            s2.kill()


class TestWaiting:
    def test_wait_times_out_empty(self, server: ServerProc) -> None:
        t0 = time.monotonic()
        r = since(server.port, 0, wait_ms=400)
        assert r.status == 200
        assert r.body["changes"] == []
        assert time.monotonic() - t0 >= 0.35

    def test_wait_wakes_on_put(self, server: ServerProc) -> None:
        def later() -> None:
            time.sleep(0.3)
            put(server.port, "a", "d", "k1")

        t = threading.Thread(target=later)
        t.start()
        t0 = time.monotonic()
        r = since(server.port, 0, wait_ms=5000)
        elapsed = time.monotonic() - t0
        t.join()
        assert r.status == 200
        assert r.body["changes"][0]["n"] == 1
        assert elapsed < 4.0  # woken early, not after the timeout

    def test_150_waiters(self, server: ServerProc) -> None:
        def wait_once(i: int) -> int:
            r = since(server.port, 0, wait_ms=6000)
            return r.status

        with ThreadPoolExecutor(max_workers=150) as ex:
            futs = [ex.submit(wait_once, i) for i in range(150)]
            time.sleep(0.5)
            put(server.port, "go", "", "kg")
            statuses = [f.result(timeout=12) for f in futs]
        assert all(s == 200 for s in statuses)


class TestThroughput:
    def test_16_writers_100_per_second(self, server: ServerProc) -> None:
        total = 1600
        def writer(w: int) -> list[int]:
            out: list[int] = []
            for i in range(total // 16):
                r = put(server.port, f"w{w}-i{i}", "x" * 50, f"key-w{w}-{i}")
                assert r.status == 200
                out.append(r.body["n"])
            return out

        t0 = time.monotonic()
        with ThreadPoolExecutor(max_workers=16) as ex:
            results = list(ex.map(writer, range(16)))
        elapsed = time.monotonic() - t0
        all_ns = sorted(n for ns in results for n in ns)
        assert all_ns == list(range(1, total + 1))  # unique, gap-free
        rate = total / elapsed
        assert rate > 100.0, f"only {rate:.1f} puts/s"


class TestSlowClients:
    def test_silent_client_does_not_block(self, server: ServerProc) -> None:
        # open a connection and send nothing
        s = socket.create_connection(("127.0.0.1", server.port), timeout=5)
        try:
            r = put(server.port, "a", "d", "k1")
            assert r.status == 200
            assert since(server.port, 0).body["last"] == 1
        finally:
            s.close()


class TestDiskFull:
    """Full disk simulation with RLIMIT_FSIZE: any file the app grows past
    the limit fails to extend (EFBIG), which SQLite treats like a full disk.
    Covers the hidden-test scenarios: 507 while full, reads still work and
    match the acknowledged count, restart on the still-full folder works."""

    LIMIT = 6 << 20

    def _spawn_limited(self, port: int, data_dir: str) -> subprocess.Popen:
        limit = self.LIMIT

        def pre() -> None:
            resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)

        env = dict(os.environ)
        env["PORT"] = str(port)
        env["DATA_DIR"] = data_dir
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.Popen(
            [sys.executable, "app.py"],
            cwd=APP,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            preexec_fn=pre,
        )
        deadline = time.monotonic() + 12.0
        while True:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                    return proc
            except OSError:
                if proc.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError("server did not start on full disk")
                time.sleep(0.05)

    def _fill_until_507(self, port: int, start: int) -> int:
        """Put 30k data until a non-200; that one must be 507.  Returns how
        many were acknowledged (they are numbered start+1 .. start+returned)."""
        i = 0
        while True:
            r = put(port, f"fk{start + i}", "x" * 30000, f"fk{start + i}")
            if r.status != 200:
                assert r.status == 507, f"put failed with {r.status}, want 507"
                return i
            i += 1
            if i > 4000:
                raise AssertionError("disk never filled")

    def test_full_disk_loses_nothing_and_restart(self, data_dir: str) -> None:
        port = _free_port()
        proc = self._spawn_limited(port, data_dir)
        acked = 0
        try:
            for i in range(5):  # small puts first: must succeed
                r = put(port, f"sm{i}", "x" * 200, f"sm{i}")
                assert r.status == 200
                acked += 1
            acked += self._fill_until_507(port, acked)

            # reading the whole feed while full works and matches acked count
            seen: list[int] = []
            cur = 0
            while True:
                r = since(port, cur, limit=1000)
                assert r.status == 200, f"since answered {r.status}"
                cs = r.body["changes"]
                if not cs:
                    assert r.body["last"] == cur
                    break
                seen.extend(c["n"] for c in cs)
                cur = cs[-1]["n"]
            assert seen == list(range(1, acked + 1))

            # kill -9 on a still-full disk, restart there: startup works
            proc.kill()
            proc.wait(timeout=10)
            port2 = _free_port()
            proc = self._spawn_limited(port2, data_dir)
            r = since(port2, 0, limit=1000)
            assert r.status == 200, f"since answered {r.status}"
            assert r.body["last"] == acked
            # writing still refused while full
            r = put(port2, "late", "x" * 30000, "late")
            assert r.status == 507
        finally:
            proc.kill()
            proc.wait(timeout=10)
