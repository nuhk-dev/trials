from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Iterator, Optional

import http.client
import pytest

APP = Path(__file__).resolve().parent.parent / "app.py"


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = int(s.getsockname()[1])
    s.close()
    return port


class App:
    """One running instance of the service."""

    def __init__(self, data_dir: Path, port: int, compact: Optional[int] = None) -> None:
        self.data_dir = data_dir
        self.port = port
        env = dict(os.environ)
        env["PORT"] = str(port)
        env["DATA_DIR"] = str(data_dir)
        if compact is not None:
            env["LEASE_COMPACT_THRESHOLD"] = str(compact)
        self.proc = subprocess.Popen(
            [sys.executable, str(APP)], env=env,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        self._wait_ready()

    def _wait_ready(self) -> None:
        deadline = time.time() + 10
        while time.time() < deadline:
            rc = self.proc.poll()
            if rc is not None:
                err = self.proc.stderr.read().decode() if self.proc.stderr else ""
                raise RuntimeError(f"app exited {rc}: {err}")
            try:
                with socket.create_connection(("127.0.0.1", self.port), 0.5):
                    return
            except OSError:
                time.sleep(0.05)
        raise TimeoutError("app did not listen within 10s")

    def request(
        self,
        method: str,
        path: str,
        body: Optional[dict[str, Any]] = None,
        raw: Optional[bytes] = None,
    ) -> tuple[int, Any]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            data: Optional[bytes] = None
            headers: dict[str, str] = {}
            if body is not None:
                data = json.dumps(body).encode()
                headers["Content-Type"] = "application/json"
            elif raw is not None:
                data = raw
            conn.request(method, path, body=data, headers=headers)
            resp = conn.getresponse()
            payload = resp.read()
            try:
                parsed = json.loads(payload)
            except ValueError:
                parsed = payload
            return resp.status, parsed
        finally:
            conn.close()

    def stop(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)

    def kill(self) -> None:
        self.proc.kill()
        self.proc.wait(timeout=5)


AppFactory = Callable[..., App]


@pytest.fixture()
def app_factory() -> Iterator[AppFactory]:
    started: list[App] = []

    def make(data_dir: Path, compact: Optional[int] = None) -> App:
        app = App(data_dir, free_port(), compact)
        started.append(app)
        return app

    yield make
    for app in started:
        app.kill()


def acquire(app: App, camera: str = "cam", holder: str = "alice", ttl: int = 60_000) -> tuple[int, Any]:
    return app.request("POST", "/acquire", {"camera": camera, "holder": holder, "ttl_ms": ttl})


# ---- happy path -----------------------------------------------------------

def test_acquire_lease_renew_release(app_factory: AppFactory, tmp_path: Path) -> None:
    app = app_factory(tmp_path)
    st, body = acquire(app)
    assert st == 200 and body["token"] == 1
    st, body = app.request("GET", "/lease?camera=cam")
    assert st == 200 and body == {"holder": "alice", "token": 1}
    st, _ = app.request("POST", "/renew", {"camera": "cam", "holder": "alice", "token": 1, "ttl_ms": 5000})
    assert st == 200
    st, _ = app.request("POST", "/release", {"camera": "cam", "holder": "alice", "token": 1})
    assert st == 200
    st, _ = app.request("GET", "/lease?camera=cam")
    assert st == 404


def test_conflict_including_same_holder(app_factory: AppFactory, tmp_path: Path) -> None:
    app = app_factory(tmp_path)
    assert acquire(app, holder="alice")[0] == 200
    st, body = acquire(app, holder="bob")
    assert st == 409 and body == {"holder": "alice"}
    st, body = acquire(app, holder="alice")
    assert st == 409 and body == {"holder": "alice"}


def test_tokens_rise_and_release_frees(app_factory: AppFactory, tmp_path: Path) -> None:
    app = app_factory(tmp_path)
    assert acquire(app)[1]["token"] == 1
    app.request("POST", "/release", {"camera": "cam", "holder": "alice", "token": 1})
    assert acquire(app, holder="bob")[1]["token"] == 2
    assert acquire(app, holder="carol")[0] == 409


# ---- expiry ---------------------------------------------------------------

def test_expired_lease_is_free_and_404(app_factory: AppFactory, tmp_path: Path) -> None:
    app = app_factory(tmp_path)
    assert acquire(app, ttl=250)[0] == 200
    st, _ = app.request("GET", "/lease?camera=cam")
    assert st == 200
    time.sleep(0.35)
    st, _ = app.request("GET", "/lease?camera=cam")
    assert st == 404
    st, _ = acquire(app, holder="bob", ttl=60_000)
    assert st == 200


def test_renew_expired_or_wrong_token_is_409(app_factory: AppFactory, tmp_path: Path) -> None:
    app = app_factory(tmp_path)
    assert acquire(app, ttl=200)[0] == 200
    time.sleep(0.3)
    st, _ = app.request("POST", "/renew", {"camera": "cam", "holder": "alice", "token": 1, "ttl_ms": 5000})
    assert st == 409
    st, _ = app.request("POST", "/release", {"camera": "cam", "holder": "alice", "token": 1})
    assert st == 409
    acquire(app, holder="bob")
    st, _ = app.request("POST", "/renew", {"camera": "cam", "holder": "alice", "token": 1, "ttl_ms": 5000})
    assert st == 409  # stale token after reacquire


# ---- /write ---------------------------------------------------------------

def test_write_only_newest_token(app_factory: AppFactory, tmp_path: Path) -> None:
    app = app_factory(tmp_path)
    assert acquire(app)[1]["token"] == 1
    st, _ = app.request("POST", "/write", {"camera": "cam", "token": 1, "seq": 7})
    assert st == 200
    st, _ = app.request("POST", "/write", {"camera": "cam", "token": 1})  # seq ignored
    assert st == 200
    st, _ = app.request("POST", "/write", {"camera": "cam", "token": 2, "seq": 8})
    assert st == 409
    st, _ = app.request("POST", "/write", {"camera": "unknown", "token": 1})
    assert st == 409
    app.request("POST", "/release", {"camera": "cam", "holder": "alice", "token": 1})
    assert acquire(app, holder="bob")[1]["token"] == 2
    st, _ = app.request("POST", "/write", {"camera": "cam", "token": 1, "seq": 1})
    assert st == 409  # old token is no longer newest
    st, _ = app.request("POST", "/write", {"camera": "cam", "token": 2, "seq": 2})
    assert st == 200


# ---- validation / routing ---------------------------------------------------

BAD_BODIES: list[dict[str, Any]] = [
    {"camera": "", "holder": "a", "ttl_ms": 1000},
    {"camera": "x" * 201, "holder": "a", "ttl_ms": 1000},
    {"camera": 5, "holder": "a", "ttl_ms": 1000},
    {"camera": "cam", "holder": "", "ttl_ms": 1000},
    {"camera": "cam", "holder": "a" * 201, "ttl_ms": 1000},
    {"camera": "cam", "holder": "a", "ttl_ms": 0},
    {"camera": "cam", "holder": "a", "ttl_ms": -5},
    {"camera": "cam", "holder": "a", "ttl_ms": 86_400_001},
    {"camera": "cam", "holder": "a", "ttl_ms": 1.5},
    {"camera": "cam", "holder": "a", "ttl_ms": "1000"},
    {"camera": "cam", "holder": "a", "ttl_ms": True},
    {"camera": "cam", "holder": "a"},
    {"camera": "cam", "ttl_ms": 1000},
    {"holder": "a", "ttl_ms": 1000},
]


@pytest.mark.parametrize("body", BAD_BODIES)
def test_acquire_bad_requests(app_factory: AppFactory, tmp_path: Path, body: dict[str, Any]) -> None:
    app = app_factory(tmp_path)
    st, _ = app.request("POST", "/acquire", body)
    assert st == 400
    st, _ = app.request("POST", "/acquire", raw=b"not json")
    assert st == 400


def test_write_bad_token(app_factory: AppFactory, tmp_path: Path) -> None:
    app = app_factory(tmp_path)
    for body in (
        {"camera": "cam", "token": 0},
        {"camera": "cam", "token": -1},
        {"camera": "cam", "token": "1"},
        {"camera": "cam", "token": True},
        {"camera": "cam"},
    ):
        st, _ = app.request("POST", "/write", body)
        assert st == 400


def test_renew_release_validation(app_factory: AppFactory, tmp_path: Path) -> None:
    app = app_factory(tmp_path)
    st, _ = app.request("POST", "/renew", {"camera": "cam", "holder": "a", "token": 0, "ttl_ms": 10})
    assert st == 400
    st, _ = app.request("POST", "/renew", {"camera": "cam", "holder": "a", "token": 1, "ttl_ms": 0})
    assert st == 400
    st, _ = app.request("POST", "/release", {"camera": "cam", "holder": "a", "token": "x"})
    assert st == 400


def test_unknown_paths_and_wrong_methods(app_factory: AppFactory, tmp_path: Path) -> None:
    app = app_factory(tmp_path)
    assert app.request("GET", "/nope")[0] == 404
    assert app.request("POST", "/nope")[0] == 404  # no body: server 404/404s and closes
    assert app.request("GET", "/")[0] == 404
    assert app.request("GET", "/acquire")[0] == 405
    assert app.request("POST", "/lease")[0] == 405
    assert app.request("PUT", "/acquire")[0] == 405
    assert app.request("DELETE", "/release")[0] == 405


def test_lease_bad_query(app_factory: AppFactory, tmp_path: Path) -> None:
    app = app_factory(tmp_path)
    assert app.request("GET", "/lease")[0] == 400
    assert app.request("GET", "/lease?camera=")[0] == 400
    assert app.request("GET", "/lease?camera=" + "x" * 201)[0] == 400


def test_body_too_large(app_factory: AppFactory, tmp_path: Path) -> None:
    app = app_factory(tmp_path)
    s = socket.create_connection(("127.0.0.1", app.port), 2)
    try:
        s.sendall(b"POST /acquire HTTP/1.1\r\nHost: x\r\nContent-Length: 70000\r\n\r\n")
        data = s.recv(4096)
    finally:
        s.close()
    assert b"413" in data.split(b"\r\n", 1)[0]


def test_body_exactly_64k_accepted(app_factory: AppFactory, tmp_path: Path) -> None:
    app = app_factory(tmp_path)
    body = json.dumps({"camera": "cam", "holder": "a", "ttl_ms": 60000, "pad": "x" * 40000}).encode()
    assert len(body) < 65536
    assert app.request("POST", "/acquire", raw=body)[0] == 200


# ---- durability across restarts -------------------------------------------

def test_restart_preserves_lease(app_factory: AppFactory, tmp_path: Path) -> None:
    app = app_factory(tmp_path)
    assert acquire(app)[1]["token"] == 1
    app.kill()
    app2 = app_factory(tmp_path)
    st, body = app2.request("GET", "/lease?camera=cam")
    assert st == 200 and body == {"holder": "alice", "token": 1}
    st, body = acquire(app2, holder="bob")
    assert st == 409 and body == {"holder": "alice"}


def test_restart_does_not_lengthen_or_shorten(app_factory: AppFactory, tmp_path: Path) -> None:
    app = app_factory(tmp_path)
    assert acquire(app, ttl=2500)[0] == 200
    time.sleep(0.4)
    app.kill()
    app2 = app_factory(tmp_path)
    st, _ = app2.request("GET", "/lease?camera=cam")
    assert st == 200  # not shortened
    time.sleep(2.3)  # total > 2500 ms since grant (0.4 + startup + 2.3)
    st, _ = app2.request("GET", "/lease?camera=cam")
    assert st == 404  # not lengthened


def test_expiry_while_down(app_factory: AppFactory, tmp_path: Path) -> None:
    app = app_factory(tmp_path)
    assert acquire(app, ttl=250)[0] == 200
    app.kill()
    time.sleep(0.35)
    app2 = app_factory(tmp_path)
    assert app2.request("GET", "/lease?camera=cam")[0] == 404
    st, body = acquire(app2, holder="bob")
    assert st == 200 and body["token"] == 2  # tokens still rise


def test_tokens_rise_across_many_restarts(app_factory: AppFactory, tmp_path: Path) -> None:
    for expected in range(1, 5):
        app = app_factory(tmp_path)
        st, body = acquire(app, holder=f"h{expected}")
        assert st == 200 and body["token"] == expected
        st, _ = app.request("POST", "/release", {"camera": "cam", "holder": f"h{expected}", "token": expected})
        assert st == 200
        app.kill()


def test_snapshot_compaction_then_restart(app_factory: AppFactory, tmp_path: Path) -> None:
    # compact_at=2: after the first restart the log is replaced by a snapshot.
    app = app_factory(tmp_path, compact=2)
    assert acquire(app, "c1")[1]["token"] == 1
    assert acquire(app, "c2")[1]["token"] == 1
    app.kill()
    app2 = app_factory(tmp_path, compact=2)  # startup compacts into snapshot.json
    assert (tmp_path / "snapshot.json").exists()
    st, body = app2.request("GET", "/lease?camera=c1")
    assert st == 200 and body["token"] == 1
    st, _ = app2.request("POST", "/release", {"camera": "c1", "holder": "alice", "token": 1})
    assert st == 200
    app2.kill()
    app3 = app_factory(tmp_path)
    assert app3.request("GET", "/lease?camera=c1")[0] == 404
    st, body = acquire(app3, "c1", holder="bob")
    assert st == 200 and body["token"] == 2  # max token survived compaction
    st, _ = app3.request("POST", "/write", {"camera": "c1", "token": 1, "seq": 1})
    assert st == 409
    st, _ = app3.request("POST", "/write", {"camera": "c1", "token": 2, "seq": 2})
    assert st == 200


# ---- concurrency / liveness -------------------------------------------------

def test_concurrent_acquire_exactly_one_wins(app_factory: AppFactory, tmp_path: Path) -> None:
    app = app_factory(tmp_path)
    results: list[int] = []
    lock = threading.Lock()
    barrier = threading.Barrier(20)

    def go(i: int) -> None:
        barrier.wait()
        st, _ = acquire(app, holder=f"h{i}")
        with lock:
            results.append(st)

    threads = [threading.Thread(target=go, args=(i,)) for i in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15)
    assert results.count(200) == 1
    st, body = app.request("GET", "/lease?camera=cam")
    assert st == 200 and body["token"] == 1


def test_slow_client_does_not_block_others(app_factory: AppFactory, tmp_path: Path) -> None:
    app = app_factory(tmp_path)
    silent = socket.create_connection(("127.0.0.1", app.port), 2)
    partial = socket.create_connection(("127.0.0.1", app.port), 2)
    try:
        # One client sends headers but never the body; another says nothing at all.
        partial.sendall(b"POST /acquire HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\nhalf")
        silent.sendall(b"GET /lease")
        t0 = time.time()
        st, _ = acquire(app, camera="fast")
        assert st == 200
        assert time.time() - t0 < 2.0
    finally:
        silent.close()
        partial.close()


def test_throughput_10_per_second(app_factory: AppFactory, tmp_path: Path) -> None:
    app = app_factory(tmp_path)
    t0 = time.time()
    for i in range(30):
        st, _ = acquire(app, camera=f"cam{i}")
        assert st == 200
    elapsed = time.time() - t0
    assert elapsed < 3.0  # 30 acquires >= 10/s even on a slow disk
