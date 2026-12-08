"""Tests for the change-feed service in app.py.

Starts a real server on an ephemeral localhost port with a temp data dir and
exercises the HTTP API with the standard library only.
"""
from __future__ import annotations

import http.client
import json
import os
import sys
import tempfile
import threading
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import app  # noqa: E402


class Ctx:
    def __init__(self, srv, port, data_dir):
        self.srv = srv
        self.port = port
        self.data_dir = data_dir


@pytest.fixture
def server(tmp_path):
    data_dir = str(tmp_path / "feeddata")
    os.makedirs(data_dir, exist_ok=True)
    srv = app.make_server(0, data_dir)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    # wait until it accepts connections
    deadline = time.time() + 5
    ok = False
    while time.time() < deadline:
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
            conn.request("GET", "/since?n=0")
            conn.close()
            ok = True
            break
        except OSError:
            time.sleep(0.05)
    assert ok, "server did not start"
    yield Ctx(srv, port, data_dir)
    srv.shutdown()
    srv.server_close()


def req(port, method, path, body=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        conn.request(method, path, body=data, headers={"Content-Type": "application/json"})
    else:
        conn.request(method, path)
    resp = conn.getresponse()
    raw = resp.read()
    conn.close()
    parsed = json.loads(raw) if raw else None
    if resp.status == 500 and raw:
        raise AssertionError("server 500: " + raw.decode("utf-8", "replace"))
    return resp.status, parsed


# --------------------------------------------------------------------------
def test_put_then_since(server):
    port = server.port
    status, obj = req(port, "POST", "/put", {"id": "a", "data": "hello", "key": "k1"})
    assert status == 200 and obj["n"] == 1

    status, obj = req(port, "GET", "/since?n=0")
    assert status == 200
    assert obj["last"] == 1
    assert len(obj["changes"]) == 1
    ch = obj["changes"][0]
    assert ch["n"] == 1 and ch["id"] == "a" and ch["op"] == "put" and ch["data"] == "hello"


def test_sequential_numbers_no_gaps(server):
    port = server.port
    for i in range(5):
        status, _ = req(port, "POST", "/put", {"id": f"id{i}", "data": f"d{i}", "key": f"k{i}"})
        assert status == 200
    status, obj = req(port, "GET", "/since?n=0&limit=1000")
    nums = [c["n"] for c in obj["changes"]]
    assert nums == [1, 2, 3, 4, 5]
    assert obj["last"] == 5


def test_since_only_returns_above_n(server):
    port = server.port
    for i in range(3):
        req(port, "POST", "/put", {"id": f"id{i}", "data": "x", "key": f"k{i}"})
    status, obj = req(port, "GET", "/since?n=1&limit=1000")
    assert status == 200
    assert [c["n"] for c in obj["changes"]] == [2, 3]


def test_remove_shape(server):
    port = server.port
    req(port, "POST", "/put", {"id": "keep", "data": "v", "key": "pk"})
    status, obj = req(port, "POST", "/remove", {"id": "keep", "key": "rk"})
    assert status == 200 and obj["n"] == 2
    status, obj = req(port, "GET", "/since?n=0&limit=1000")
    rm = obj["changes"][1]
    assert rm["n"] == 2 and rm["id"] == "keep" and rm["op"] == "remove"
    assert "data" not in rm


def test_remove_missing_is_404_and_keeps_key(server):
    port = server.port
    status, _ = req(port, "POST", "/remove", {"id": "nope", "key": "rk"})
    assert status == 404
    # key was not consumed: a later real put with same key still works
    status, obj = req(port, "POST", "/put", {"id": "z", "data": "v", "key": "rk"})
    assert status == 200 and obj["n"] == 1


def test_idempotent_replay_same_key(server):
    port = server.port
    s1, o1 = req(port, "POST", "/put", {"id": "a", "data": "one", "key": "dup"})
    s2, o2 = req(port, "POST", "/put", {"id": "a", "data": "one", "key": "dup"})
    assert s1 == 200 and s2 == 200
    assert o1["n"] == 1 and o2["n"] == 1  # same n, second added nothing
    status, obj = req(port, "GET", "/since?n=0&limit=1000")
    assert len(obj["changes"]) == 1


def test_idempotent_conflict_different_data(server):
    port = server.port
    req(port, "POST", "/put", {"id": "a", "data": "one", "key": "c"})
    status, _ = req(port, "POST", "/put", {"id": "a", "data": "two", "key": "c"})
    assert status == 409


def test_conflict_across_put_and_remove(server):
    port = server.port
    req(port, "POST", "/put", {"id": "a", "data": "one", "key": "mix"})
    status, _ = req(port, "POST", "/remove", {"id": "a", "key": "mix"})
    assert status == 409  # same key, different request type


def test_since_above_last_is_410(server):
    port = server.port
    req(port, "POST", "/put", {"id": "a", "data": "v", "key": "k"})
    status, _ = req(port, "GET", "/since?n=999")
    assert status == 410


def test_since_requires_n(server):
    port = server.port
    assert req(port, "GET", "/since")[0] == 400
    assert req(port, "GET", "/since?n=abc")[0] == 400


def test_since_limit_and_wait_ranges(server):
    port = server.port
    req(port, "POST", "/put", {"id": "a", "data": "v", "key": "k"})
    assert req(port, "GET", "/since?n=0&limit=0")[0] == 400
    assert req(port, "GET", "/since?n=0&limit=1001")[0] == 400
    assert req(port, "GET", "/since?n=0&wait_ms=30001")[0] == 400


def test_data_too_long_is_413(server):
    port = server.port
    status, _ = req(port, "POST", "/put", {"id": "a", "data": "x" * 32769, "key": "k"})
    assert status == 413
    # valid put still accepted afterwards
    status, _ = req(port, "POST", "/put", {"id": "b", "data": "ok", "key": "k2"})
    assert status == 200


def test_bad_validation_is_400(server):
    port = server.port
    assert req(port, "POST", "/put", {"data": "v", "key": "k"})[0] == 400  # missing id
    assert req(port, "POST", "/put", {"id": "", "data": "v", "key": "k"})[0] == 400  # empty id
    assert req(port, "POST", "/put", {"id": "a", "data": 5, "key": "k"})[0] == 400  # data not str
    assert req(port, "POST", "/put", {"id": "a", "data": "v", "key": ""})[0] == 200  # empty key -> plain put
    assert req(port, "POST", "/put", {"id": "a" * 201, "data": "v", "key": "k"})[0] == 400  # id too long
    assert req(port, "POST", "/put", {"id": "a", "data": "v"})[0] == 200  # no key -> plain put


def test_empty_data_allowed(server):
    port = server.port
    status, obj = req(port, "POST", "/put", {"id": "a", "data": "", "key": "k"})
    assert status == 200 and obj["n"] == 1
    status, obj = req(port, "GET", "/since?n=0&limit=1000")
    assert obj["changes"][0]["data"] == ""


def test_wrong_method_is_405(server):
    port = server.port
    assert req(port, "GET", "/put")[0] == 405
    assert req(port, "POST", "/since")[0] == 405
    assert req(port, "DELETE", "/put")[0] == 405


def test_unknown_path_is_404(server):
    port = server.port
    assert req(port, "GET", "/nope")[0] == 404
    assert req(port, "POST", "/")[0] == 404


def test_trailing_slash_normalized(server):
    port = server.port
    assert req(port, "POST", "/put/", {"id": "a", "data": "v", "key": "k"})[0] == 200


def test_wait_returns_once_change_arrives(server):
    port = server.port

    def later():
        time.sleep(0.3)
        req(port, "POST", "/put", {"id": "late", "data": "v", "key": "wk"})

    threading.Thread(target=later, daemon=True).start()
    t0 = time.time()
    status, obj = req(port, "GET", "/since?n=0&wait_ms=3000")
    dt = time.time() - t0
    assert status == 200
    assert len(obj["changes"]) == 1 and obj["changes"][0]["op"] == "put"
    assert dt < 2.0  # returned promptly, not after full timeout


def test_empty_wait_returns_immediately(server):
    port = server.port
    t0 = time.time()
    status, obj = req(port, "GET", "/since?n=0&wait_ms=0")
    assert status == 200 and obj["changes"] == [] and obj["last"] == 0
    assert time.time() - t0 < 1.0


def test_limit_capped(server):
    port = server.port
    for i in range(10):
        req(port, "POST", "/put", {"id": f"id{i}", "data": "v", "key": f"k{i}"})
    status, obj = req(port, "GET", "/since?n=0&limit=3")
    assert status == 200 and len(obj["changes"]) == 3
    assert [c["n"] for c in obj["changes"]] == [1, 2, 3]


def _start(data_dir, port=0):
    srv = app.make_server(port, data_dir)
    assigned = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv, assigned


def test_persists_across_restart():
    # durability across a simulated power cut + restart on the same folder
    data_dir = tempfile.mkdtemp(prefix="feed_test_restart_")
    srv1, port1 = _start(data_dir)
    try:
        assert req(port1, "POST", "/put", {"id": "a", "data": "v1", "key": "k1"})[1]["n"] == 1
        assert req(port1, "POST", "/put", {"id": "b", "data": "v2", "key": "k2"})[1]["n"] == 2
    finally:
        srv1.shutdown()
        srv1.server_close()

    # "restart": brand new process-like server on the same folder
    srv2, port2 = _start(data_dir)
    try:
        status, obj = req(port2, "GET", "/since?n=0&limit=1000")
        assert status == 200
        assert [c["n"] for c in obj["changes"]] == [1, 2]
        assert obj["last"] == 2
        # numbering continues with no gap
        assert req(port2, "POST", "/put", {"id": "c", "data": "v3", "key": "k3"})[1]["n"] == 3
    finally:
        srv2.shutdown()
        srv2.server_close()


def test_large_feed_read_near_end_is_fast():
    # memory/throughput sanity: streaming reads stay cheap on a long feed
    data_dir = tempfile.mkdtemp(prefix="feed_test_large_")
    srv, port = _start(data_dir)
    try:
        n = 2000
        for i in range(n):
            req(port, "POST", "/put", {"id": f"id{i}", "data": "payload", "key": f"k{i}"})
        t0 = time.time()
        status, obj = req(port, "GET", f"/since?n={n - 5}&limit=1000")
        assert status == 200
        assert [c["n"] for c in obj["changes"]] == [n - 4, n - 3, n - 2, n - 1, n]
        assert time.time() - t0 < 3.0
    finally:
        srv.shutdown()
        srv.server_close()
