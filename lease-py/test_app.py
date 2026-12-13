"""Tests for the lease service. Each test starts the real server
(`python app.py`) on a free port with a fresh $DATA_DIR and talks to it over
loopback HTTP, including kill -9 restart scenarios."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

APP = Path(__file__).with_name("app.py")


def _free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = int(sock.getsockname()[1])
    sock.close()
    return port


class Server:
    """The app as a subprocess on its own port, sharing one data folder."""

    def __init__(self, data_dir: str) -> None:
        self.data_dir = data_dir
        self.port = _free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        self.log_path = os.path.join(data_dir, "server.log")
        log = open(self.log_path, "ab")
        self.proc = subprocess.Popen(
            [sys.executable, str(APP)],
            env={**os.environ, "PORT": str(self.port), "DATA_DIR": data_dir},
            stdout=log,
            stderr=log,
        )
        log.close()
        deadline = time.time() + 10.0
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(f"server exited early with {self.proc.returncode}")
            try:
                with socket.create_connection(("127.0.0.1", self.port), 0.2):
                    return
            except OSError:
                time.sleep(0.05)
        self.kill()
        raise RuntimeError("server did not accept connections within 10 s")

    def kill(self) -> None:
        self.proc.kill()
        self.proc.wait(timeout=5)


def _dump_log(srv: Server) -> None:
    """Show the server's own log (its tracebacks) on teardown; pytest keeps
    teardown output visible when the test failed."""
    try:
        text = open(srv.log_path, "r", errors="replace").read()
    except OSError:
        return
    print(f"--- server.log ({srv.base}) ---\n{text}")


@pytest.fixture()
def server(tmp_path: Path) -> Iterator[Server]:
    srv = Server(str(tmp_path))
    yield srv
    srv.kill()
    _dump_log(srv)


def acquire(client: httpx.Client, camera: str = "cam", holder: str = "alice",
            ttl_ms: int = 60000) -> httpx.Response:
    return client.post("/acquire",
                       json={"camera": camera, "holder": holder, "ttl_ms": ttl_ms})


def test_acquire_get_release_flow(server: Server) -> None:
    with httpx.Client(base_url=server.base, timeout=10) as c:
        r = acquire(c)
        assert r.status_code == 200
        assert r.json() == {"token": 1}

        # Same holder asking again still conflicts.
        assert acquire(c).status_code == 409
        r = acquire(c)
        assert r.status_code == 409
        assert r.json() == {"holder": "alice"}

        # Held and unexpired: GET reports it.
        r = c.get("/lease", params={"camera": "cam"})
        assert r.status_code == 200
        assert r.json() == {"holder": "alice", "token": 1}

        # Renew with the right token, then with a stale token.
        r = c.post("/renew", json={"camera": "cam", "holder": "alice",
                                   "token": 1, "ttl_ms": 60000})
        assert r.status_code == 200
        r = c.post("/renew", json={"camera": "cam", "holder": "alice",
                                   "token": 2, "ttl_ms": 60000})
        assert r.status_code == 409
        r = c.post("/renew", json={"camera": "cam", "holder": "bob",
                                   "token": 1, "ttl_ms": 60000})
        assert r.status_code == 409

        # Release frees the camera.
        r = c.post("/release", json={"camera": "cam", "holder": "alice", "token": 1})
        assert r.status_code == 200
        assert c.get("/lease", params={"camera": "cam"}).status_code == 404
        assert c.post("/release", json={"camera": "cam", "holder": "alice",
                                        "token": 1}).status_code == 409

        # Reacquire: token strictly rises.
        r = acquire(c, holder="bob")
        assert r.status_code == 200
        assert r.json() == {"token": 2}


def test_write_requires_newest_token_ever(server: Server) -> None:
    with httpx.Client(base_url=server.base, timeout=10) as c:
        # Unknown camera: nothing ever issued for it.
        assert c.post("/write", json={"camera": "ghost", "token": 1, "seq": 0}).status_code == 409

        tok = acquire(c).json()["token"]
        assert c.post("/write", json={"camera": "cam", "token": tok, "seq": 7}).status_code == 200

        c.post("/release", json={"camera": "cam", "holder": "alice", "token": tok})
        # Released: token 1 was the newest ever issued, so it is still valid.
        assert c.post("/write", json={"camera": "cam", "token": tok, "seq": 8}).status_code == 200

        tok2 = acquire(c, holder="bob").json()["token"]
        assert tok2 == tok + 1
        assert c.post("/write", json={"camera": "cam", "token": tok, "seq": 9}).status_code == 409
        assert c.post("/write", json={"camera": "cam", "token": tok2, "seq": 9}).status_code == 200


def test_expiry_by_wall_clock(server: Server) -> None:
    with httpx.Client(base_url=server.base, timeout=10) as c:
        assert acquire(c, ttl_ms=1).status_code == 200
        time.sleep(0.05)
        assert c.get("/lease", params={"camera": "cam"}).status_code == 404
        # Expired lease: renew and release must fail.
        assert c.post("/renew", json={"camera": "cam", "holder": "alice",
                                      "token": 1, "ttl_ms": 60000}).status_code == 409
        assert c.post("/release", json={"camera": "cam", "holder": "alice",
                                        "token": 1}).status_code == 409
        # An expired camera is free again, and the new token is higher.
        r = acquire(c, holder="bob", ttl_ms=60000)
        assert r.status_code == 200
        assert r.json() == {"token": 2}


def test_validation(server: Server) -> None:
    with httpx.Client(base_url=server.base, timeout=10) as c:
        ok = {"camera": "cam", "holder": "alice", "ttl_ms": 60000}

        def post(path: str, payload: Any) -> httpx.Response:
            return c.post(path, content=json.dumps(payload).encode())

        good = post("/acquire", ok)
        assert good.status_code == 200

        bad_bodies: list[Any] = [
            {},
            {"camera": "cam", "holder": "alice"},                       # no ttl_ms
            {"holder": "alice", "ttl_ms": 60000},                       # no camera
            {"camera": "", "holder": "alice", "ttl_ms": 60000},         # empty camera
            {"camera": "x" * 201, "holder": "alice", "ttl_ms": 60000},  # camera too long
            {"camera": 5, "holder": "alice", "ttl_ms": 60000},          # camera not a string
            {"camera": None, "holder": "alice", "ttl_ms": 60000},
            {"camera": "cam", "holder": "", "ttl_ms": 60000},           # empty holder
            {"camera": "cam", "holder": "x" * 201, "ttl_ms": 60000},    # holder too long
            {"camera": "cam", "holder": 7, "ttl_ms": 60000},
            {"camera": "cam", "holder": "alice", "ttl_ms": 0},          # ttl too small
            {"camera": "cam", "holder": "alice", "ttl_ms": 86400001},   # ttl too big
            {"camera": "cam", "holder": "alice", "ttl_ms": 1.5},        # not whole
            {"camera": "cam", "holder": "alice", "ttl_ms": "60000"},    # not a number
            {"camera": "cam", "holder": "alice", "ttl_ms": True},       # bool is not a number
            {"camera": "cam", "holder": "alice", "ttl_ms": None},
            [1, 2, 3],                                                  # not an object
            "hello",                                                    # not an object
        ]
        for body in bad_bodies:
            assert post("/acquire", body).status_code == 400, body

        assert post("/acquire", "not json at all {{{").status_code == 400
        assert c.post("/acquire", content=b"").status_code == 400

        bad_token = {"camera": "cam", "holder": "alice", "token": 0, "ttl_ms": 1}
        assert post("/renew", bad_token).status_code == 400
        bad_token = {"camera": "cam", "holder": "alice", "token": -3, "ttl_ms": 1}
        assert post("/renew", bad_token).status_code == 400
        bad_token = {"camera": "cam", "holder": "alice", "token": 1.0, "ttl_ms": 1}
        assert post("/renew", bad_token).status_code == 400
        assert post("/renew", {"camera": "cam", "holder": "alice", "ttl_ms": 1}).status_code == 400
        assert post("/release", {"camera": "cam", "holder": "alice"}).status_code == 400
        assert post("/write", {"camera": "cam", "token": 0}).status_code == 400
        assert post("/write", {"camera": "cam"}).status_code == 400

        # GET /lease camera validation.
        assert c.get("/lease").status_code == 400
        assert c.get("/lease", params={"camera": ""}).status_code == 400
        assert c.get("/lease", params={"camera": "x" * 201}).status_code == 400

        # Boundary values are accepted.
        assert acquire(c, camera="x" * 200, holder="x" * 200, ttl_ms=86400000).status_code == 200
        assert acquire(c, camera="y", ttl_ms=1).status_code == 200
        r = post("/write", {"camera": "cam", "token": 1, "seq": 99999999999999999999})
        assert r.status_code == 200


def test_routing(server: Server) -> None:
    with httpx.Client(base_url=server.base, timeout=10) as c:
        assert c.get("/nope").status_code == 404
        assert c.post("/nope", json={}).status_code == 404
        assert c.post("/lease", json={}).status_code == 405
        assert c.get("/acquire").status_code == 405
        assert c.delete("/acquire").status_code == 405
        assert c.get("/renew").status_code == 405
        assert c.get("/release").status_code == 405
        assert c.get("/write").status_code == 405
        assert c.post("/acquire", json={}).status_code == 400  # known path, bad body


def test_body_over_64kib_is_413(server: Server) -> None:
    big = json.dumps({"camera": "cam", "holder": "a" * 70000, "ttl_ms": 60000}).encode()
    assert len(big) > 64 * 1024
    raw = (
        b"POST /acquire HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n"
        + b"Content-Length: " + str(len(big)).encode() + b"\r\n\r\n" + big
    )
    with socket.create_connection(("127.0.0.1", server.port), timeout=10) as s:
        s.sendall(raw)
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
    assert data.split(b" ", 2)[1] == b"413"

    # Exactly 64 KiB must not be 413 (the padded holder is over 200 chars, so
    # a 400 is fine; the point is that 64 KiB exactly is accepted, not 413).
    head = json.dumps({"camera": "cam", "holder": "", "ttl_ms": 60000}).encode()
    pad = 64 * 1024 - len(head)
    body = json.dumps({"camera": "cam", "holder": "a" * pad, "ttl_ms": 60000}).encode()
    assert len(body) == 64 * 1024
    with httpx.Client(base_url=server.base, timeout=10) as c:
        r = c.post("/acquire", content=body)
    assert r.status_code != 413


def test_restart_keeps_200s_and_lease_times(server: Server, tmp_path: Path) -> None:
    with httpx.Client(base_url=server.base, timeout=10) as c:
        assert acquire(c, ttl_ms=60000).status_code == 200
    server.kill()  # kill -9, same folder, new port

    srv2 = Server(str(tmp_path))
    try:
        with httpx.Client(base_url=srv2.base, timeout=10) as c:
            r = c.get("/lease", params={"camera": "cam"})
            assert r.status_code == 200
            assert r.json() == {"holder": "alice", "token": 1}
            assert acquire(c).status_code == 409
            # Token continues from the folder, never resets.
            assert c.post("/write", json={"camera": "cam", "token": 1}).status_code == 200
    finally:
        srv2.kill()


def test_lease_expires_while_down(tmp_path: Path) -> None:
    srv = Server(str(tmp_path))
    with httpx.Client(base_url=srv.base, timeout=10) as c:
        assert acquire(c, ttl_ms=1200).status_code == 200
    srv.kill()
    time.sleep(1.6)  # lease passes its end time while the program is down

    srv2 = Server(str(tmp_path))
    try:
        with httpx.Client(base_url=srv2.base, timeout=10) as c:
            assert c.get("/lease", params={"camera": "cam"}).status_code == 404
            assert c.post("/renew", json={"camera": "cam", "holder": "alice",
                                          "token": 1, "ttl_ms": 60000}).status_code == 409
            r = acquire(c, holder="bob")
            assert r.status_code == 200
            assert r.json() == {"token": 2}  # tokens only ever rise, for the folder
    finally:
        srv2.kill()
        _dump_log(srv2)


def test_restart_does_not_change_expiry(tmp_path: Path) -> None:
    srv = Server(str(tmp_path))
    with httpx.Client(base_url=srv.base, timeout=10) as c:
        assert acquire(c, ttl_ms=4000).status_code == 200
    time.sleep(1.0)
    srv.kill()
    srv2 = Server(str(tmp_path))
    try:
        with httpx.Client(base_url=srv2.base, timeout=10) as c:
            # ~3 s remain; restart must not have lengthened the lease.
            assert c.get("/lease", params={"camera": "cam"}).status_code == 200
            time.sleep(3.6)
            assert c.get("/lease", params={"camera": "cam"}).status_code == 404
    finally:
        srv2.kill()
        _dump_log(srv2)


def test_concurrent_acquires_exactly_one_wins(server: Server) -> None:
    n = 24
    codes: list[int] = []
    lock = threading.Lock()

    def worker() -> None:
        with httpx.Client(base_url=server.base, timeout=10) as c:
            r = acquire(c)
            with lock:
                codes.append(r.status_code)

    threads = [threading.Thread(target=worker) for _ in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(codes) == n
    assert codes.count(200) == 1
    assert codes.count(409) == n - 1

    with httpx.Client(base_url=server.base, timeout=10) as c:
        r = c.get("/lease", params={"camera": "cam"})
        assert r.status_code == 200
        assert r.json() == {"holder": "alice", "token": 1}


def test_slow_clients_do_not_block_others(server: Server) -> None:
    silent: list[socket.socket] = []
    try:
        for _ in range(5):  # open, say nothing
            silent.append(socket.create_connection(("127.0.0.1", server.port), 5))
        # A client streaming a body very slowly.
        slow_sock = socket.create_connection(("127.0.0.1", server.port), 5)
        silent.append(slow_sock)
        slow_sock.sendall(
            b"POST /acquire HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n{\""
        )
        with httpx.Client(base_url=server.base, timeout=5) as c:
            t0 = time.time()
            r = acquire(c)
            assert r.status_code == 200
            assert time.time() - t0 < 3
            assert c.get("/lease", params={"camera": "cam"}).status_code == 200
    finally:
        for s in silent:
            s.close()


def test_sustained_acquire_rate(server: Server) -> None:
    """12 acquires/second for ~2 seconds must all succeed (each one fsynced)."""
    with httpx.Client(base_url=server.base, timeout=10) as c:
        start = time.time()
        for i in range(24):
            deadline = start + i / 12.0  # one acquire every ~83 ms => 12/s
            now = time.time()
            if now < deadline:
                time.sleep(deadline - now)
            r = acquire(c, camera=f"cam{i}", ttl_ms=60000)
            assert r.status_code == 200
            assert r.json() == {"token": 1}
        # The whole run is paced as required; nothing was dropped.
        assert time.time() - start >= 23 / 12.0 - 0.1
