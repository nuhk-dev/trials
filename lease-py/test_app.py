"""Tests for the lease service.

The server is started in-process on an ephemeral port with a throwaway data
directory; requests are made with the standard library only.
"""
from __future__ import annotations

import json
import os
import threading
import urllib.error
import urllib.request
from typing import Any, Optional, Tuple

import pytest

import app

_servers: list[app.Server] = []


def _start(tmp_path: str) -> Tuple[app.Server, int, int]:
    app.DATA_DIR = tmp_path
    app.LOG_PATH = os.path.join(tmp_path, "lease.log")
    app._state = {}
    if os.path.exists(app.LOG_PATH):
        os.remove(app.LOG_PATH)
    fd = os.open(app.LOG_PATH, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
    app._log_fd = fd
    server = app.Server(("127.0.0.1", 0), app.Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port, fd


def _request(port: int, path: str, method: str = "GET",
             body: Optional[Any] = None, raw: Optional[bytes] = None) -> Tuple[int, dict]:
    url = f"http://127.0.0.1:{port}{path}"
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    headers = {"Content-Type": "application/json"} if body is not None else {}
    request = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            payload = response.read()
            return response.status, json.loads(payload) if payload else {}
    except urllib.error.HTTPError as error:
        payload = error.read()
        try:
            parsed = json.loads(payload) if payload else {}
        except ValueError:
            parsed = {}
        return error.code, parsed


@pytest.fixture(autouse=True)
def _stop_all() -> Any:
    yield
    for server in _servers:
        try:
            server.shutdown()
            server.server_close()
        except Exception:
            pass
    _servers.clear()


def _serve(tmp_path: Any) -> Any:
    server, port, _fd = _start(str(tmp_path))
    _servers.append(server)
    return port


# --- happy paths ---------------------------------------------------------------
def test_acquire_then_lease(tmp_path: Any) -> None:
    port = _serve(tmp_path)
    status, obj = _request(port, "/acquire", "POST", {"camera": "c1", "holder": "h1", "ttl_ms": 1000})
    assert status == 200 and isinstance(obj["token"], int) and obj["token"] >= 1

    status, obj = _request(port, "/lease?camera=c1")
    assert status == 200 and obj == {"holder": "h1", "token": obj["token"]}


def test_second_acquire_is_409(tmp_path: Any) -> None:
    port = _serve(tmp_path)
    _request(port, "/acquire", "POST", {"camera": "c1", "holder": "h1", "ttl_ms": 1000})
    status, obj = _request(port, "/acquire", "POST", {"camera": "c1", "holder": "h1", "ttl_ms": 1000})
    assert status == 409 and obj["holder"] == "h1"


def test_renew_and_release(tmp_path: Any) -> None:
    port = _serve(tmp_path)
    _, tok = _request(port, "/acquire", "POST", {"camera": "c1", "holder": "h1", "ttl_ms": 1000})
    token = tok["token"]

    status, _ = _request(port, "/renew", "POST", {"camera": "c1", "holder": "h1", "token": token, "ttl_ms": 5000})
    assert status == 200

    status, _ = _request(port, "/renew", "POST", {"camera": "c1", "holder": "other", "token": token, "ttl_ms": 5000})
    assert status == 409

    status, _ = _request(port, "/release", "POST", {"camera": "c1", "holder": "h1", "token": token})
    assert status == 200

    status, _ = _request(port, "/lease?camera=c1")
    assert status == 404


def test_expiry(tmp_path: Any) -> None:
    port = _serve(tmp_path)
    _, tok = _request(port, "/acquire", "POST", {"camera": "c1", "holder": "h1", "ttl_ms": 1000})
    token = tok["token"]

    app._state["c1"].expires_at = app._now_ms() - 1  # force expired
    status, _ = _request(port, "/lease?camera=c1")
    assert status == 404

    status, _ = _request(port, "/renew", "POST", {"camera": "c1", "holder": "h1", "token": token, "ttl_ms": 1000})
    assert status == 409

    # an expired lease frees the camera for a fresh, higher token
    status, obj = _request(port, "/acquire", "POST", {"camera": "c1", "holder": "h2", "ttl_ms": 1000})
    assert status == 200 and obj["token"] > token


def test_write_never_older(tmp_path: Any) -> None:
    port = _serve(tmp_path)
    _, first = _request(port, "/acquire", "POST", {"camera": "c1", "holder": "h1", "ttl_ms": 1000})
    _request(port, "/release", "POST", {"camera": "c1", "holder": "h1", "token": first["token"]})
    _, second = _request(port, "/acquire", "POST", {"camera": "c1", "holder": "h2", "ttl_ms": 1000})

    status, _ = _request(port, "/write", "POST", {"camera": "c1", "token": first["token"]})
    assert status == 409
    status, _ = _request(port, "/write", "POST", {"camera": "c1", "token": second["token"]})
    assert status == 200


def test_write_after_release_still_uses_high_water(tmp_path: Any) -> None:
    port = _serve(tmp_path)
    _, tok = _request(port, "/acquire", "POST", {"camera": "c1", "holder": "h1", "ttl_ms": 1000})
    token = tok["token"]
    _request(port, "/release", "POST", {"camera": "c1", "holder": "h1", "token": token})

    status, _ = _request(port, "/write", "POST", {"camera": "c1", "token": token})
    assert status == 200


def test_persistence_across_restart(tmp_path: Any) -> None:
    port = _serve(tmp_path)
    _, tok = _request(port, "/acquire", "POST", {"camera": "c1", "holder": "h1", "ttl_ms": 1000})
    token = tok["token"]

    # simulate a process restart: drop memory, reopen the same folder, replay.
    app._state = {}
    app._log_fd = 0
    app._state = app._replay()
    assert app._state["c1"].token == token

    status, obj = _request(port, "/lease?camera=c1")
    assert status == 200 and obj["token"] == token
    status, _ = _request(port, "/write", "POST", {"camera": "c1", "token": token})
    assert status == 200


def test_concurrent_acquire_exactly_one_wins(tmp_path: Any) -> None:
    port = _serve(tmp_path)
    payload = json.dumps({"camera": "race", "holder": "h", "ttl_ms": 1000}).encode()
    results: list[int] = []
    lock = threading.Lock()

    def worker() -> None:
        request = urllib.request.Request(f"http://127.0.0.1:{port}/acquire",
                                         data=payload, method="POST",
                                         headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                code = response.status
        except urllib.error.HTTPError as error:
            code = error.code
        with lock:
            results.append(code)

    threads = [threading.Thread(target=worker) for _ in range(25)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert results.count(200) == 1
    assert results.count(409) == 24


# --- validation & routing ------------------------------------------------------
@pytest.mark.parametrize("method,path,body,expect", [
    ("GET", "/unknown-path", None, 404),                  # unknown path
    ("POST", "/lease", {"camera": "c1"}, 405),            # wrong method
    ("POST", "/acquire", {"holder": "h", "ttl_ms": 10}, 400),   # missing camera
    ("POST", "/acquire", {"camera": "", "holder": "h", "ttl_ms": 10}, 400),  # empty camera
    ("POST", "/acquire", {"camera": "c" * 201, "holder": "h", "ttl_ms": 10}, 400),  # too long
    ("POST", "/acquire", {"camera": "c", "holder": "h", "ttl_ms": 0}, 400),     # ttl too small
    ("POST", "/acquire", {"camera": "c", "holder": "h", "ttl_ms": 86400001}, 400),  # ttl too big
    ("POST", "/acquire", {"camera": "c", "holder": "h", "ttl_ms": True}, 400),  # bool not a number
    ("POST", "/renew", {"camera": "c", "holder": "h", "token": 0, "ttl_ms": 10}, 400),  # token < 1
    ("POST", "/renew", {"camera": "c", "holder": "h", "token": 1.5, "ttl_ms": 10}, 400),  # float token
])
def test_validation(method: str, path: str, body: Any, expect: int, tmp_path: Any) -> None:
    port = _serve(tmp_path)
    status, _ = _request(port, path, method, body)
    assert status == expect


def test_body_too_large(tmp_path: Any) -> None:
    port = _serve(tmp_path)
    oversized = b"x" * (64 * 1024 + 1)
    status, _ = _request(port, "/acquire", "POST", raw=oversized)
    assert status == 413


def test_body_at_limit_is_accepted(tmp_path: Any) -> None:
    port = _serve(tmp_path)
    body = {"camera": "c", "holder": "h", "ttl_ms": 10}
    raw = json.dumps(body).encode()
    prefix = b', "extra": "'
    suffix = b'}'
    pad = 64 * 1024 - len(raw) - len(prefix) - len(suffix)
    body["extra"] = "p" * pad  # ignored field, brings body to exactly 64 KiB
    raw = json.dumps(body).encode()
    assert len(raw) == 64 * 1024
    status, obj = _request(port, "/acquire", "POST", raw=raw)
    assert status == 200 and "token" in obj
