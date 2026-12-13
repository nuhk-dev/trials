"""Tests for the change feed. The server is run as a real subprocess
(python app.py with PORT/DATA_DIR) and driven over HTTP, so the process, the
durability and the restart behaviour are all exercised for real."""
from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Iterator, Optional

import pytest

APP = Path(__file__).resolve().parent / "app.py"


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = int(s.getsockname()[1])
    s.close()
    return port


class Server:
    """The app.py subprocess plus a tiny HTTP client for it."""

    def __init__(self, data_dir: Path, port: int) -> None:
        self.port = port
        env = dict(os.environ)
        env["PORT"] = str(port)
        env["DATA_DIR"] = str(data_dir)
        self.proc = subprocess.Popen(
            [sys.executable, str(APP)],
            env=env,
            cwd=str(APP.parent),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        deadline = time.monotonic() + 10.0
        url = f"http://127.0.0.1:{port}/since?n=0"
        while True:
            try:
                urllib.request.urlopen(url, timeout=2).close()
                break
            except urllib.error.HTTPError:
                break  # any HTTP response means it listens
            except OSError:
                if time.monotonic() > deadline:
                    out = self.proc.stderr.read().decode() if self.proc.stderr else ""
                    raise RuntimeError(f"server did not start: {out}")
                time.sleep(0.05)

    def stop(self, kill: bool = False) -> None:
        if self.proc.poll() is None:
            if kill:
                self.proc.kill()
            else:
                self.proc.send_signal(signal.SIGTERM)
            self.proc.wait(timeout=10)

    def req(
        self, method: str, path: str, body: Optional[Any] = None, timeout: float = 20.0
    ) -> tuple[int, Any]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Content-Type": "application/json"} if data is not None else {}
        rq = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}", data=data, method=method, headers=headers
        )
        try:
            with urllib.request.urlopen(rq, timeout=timeout) as r:
                raw = r.read()
                return int(r.status), (json.loads(raw) if raw else {})
        except urllib.error.HTTPError as e:
            raw = e.read()
            try:
                parsed = json.loads(raw) if raw else {}
            except ValueError:
                parsed = {}
            return int(e.code), parsed

    def post(self, path: str, body: Any) -> tuple[int, Any]:
        return self.req("POST", path, body)

    def put(self, id_: str, data: str, key: str) -> tuple[int, Any]:
        return self.post("/put", {"id": id_, "data": data, "key": key})

    def remove(self, id_: str, key: str) -> tuple[int, Any]:
        return self.post("/remove", {"id": id_, "key": key})

    def since(self, n: int = 0, **params: int) -> tuple[int, Any]:
        q = "&".join(f"{k}={v}" for k, v in params.items())
        return self.req("GET", f"/since?n={n}" + (f"&{q}" if q else ""))

    def get(self, path: str) -> tuple[int, Any]:
        return self.req("GET", path)

    def last_n(self) -> int:
        code, body = self.since(0, limit=1)
        assert code == 200
        return int(body["last"])


@pytest.fixture()
def srv(tmp_path: Path) -> Iterator[Server]:
    s = Server(tmp_path, free_port())
    yield s
    s.stop()


# ---------- basics ----------

def test_empty_feed(srv: Server) -> None:
    code, body = srv.since(0)
    assert code == 200
    assert body == {"changes": [], "last": 0}


def test_put_numbers_and_content(srv: Server) -> None:
    for i in (1, 2, 3):
        code, body = srv.put(f"id{i}", f"v{i}", f"k{i}")
        assert code == 200 and body == {"n": i}
    code, body = srv.since(0, limit=100)
    assert code == 200
    assert body["last"] == 3
    assert body["changes"] == [
        {"n": 1, "id": "id1", "op": "put", "data": "v1"},
        {"n": 2, "id": "id2", "op": "put", "data": "v2"},
        {"n": 3, "id": "id3", "op": "put", "data": "v3"},
    ]


def test_since_above_last_is_410(srv: Server) -> None:
    assert srv.since(1) == (410, {})
    srv.put("a", "x", "k")
    assert srv.since(2) == (410, {})
    code, body = srv.since(1)  # exactly at last: fine, no changes
    assert code == 200 and body == {"changes": [], "last": 1}


def test_since_since_semantics(srv: Server) -> None:
    for i in range(1, 6):
        srv.put(f"i{i}", f"d{i}", f"k{i}")
    code, body = srv.since(3)
    assert code == 200
    assert [c["n"] for c in body["changes"]] == [4, 5]
    assert body["last"] == 5


def test_limit(srv: Server) -> None:
    for i in range(1, 151):
        srv.put(f"i{i}", "d", f"k{i}")
    code, body = srv.since(0)  # default limit is 100
    assert code == 200 and len(body["changes"]) == 100
    code, body = srv.since(0, limit=1000)
    assert code == 200 and len(body["changes"]) == 150
    code, body = srv.since(0, limit=1)
    assert code == 200 and len(body["changes"]) == 1


def test_empty_data_allowed(srv: Server) -> None:
    code, body = srv.put("a", "", "k")
    assert code == 200
    code, body = srv.since(0)
    assert body["changes"][0]["data"] == ""


# ---------- remove ----------

def test_remove_flow(srv: Server) -> None:
    srv.put("a", "x", "kp")
    code, body = srv.remove("a", "kr")
    assert code == 200 and body == {"n": 2}
    code, _ = srv.remove("a", "kr2")
    assert code == 404  # id does not exist now
    code, body = srv.since(0, limit=10)
    rem = body["changes"][1]
    assert rem == {"n": 2, "id": "a", "op": "remove"}
    assert "data" not in rem
    # a re-put makes the id exist again
    assert srv.put("a", "y", "kp2")[0] == 200
    assert srv.remove("a", "kr3")[0] == 200


def test_remove_404_does_not_use_key(srv: Server) -> None:
    code, _ = srv.remove("ghost", "shared-key")
    assert code == 404
    code, body = srv.put("x", "d", "shared-key")  # same key is still free
    assert code == 200 and body == {"n": 1}
    assert srv.remove("ghost", "shared-key")[0] == 409  # now it is used by the put


# ---------- idempotency ----------

def test_key_replay_and_conflict(srv: Server) -> None:
    code, body = srv.put("a", "x", "K")
    assert code == 200
    n1 = body["n"]
    code, body = srv.put("a", "x", "K")  # exact retry: same n, nothing added
    assert code == 200 and body == {"n": n1}
    assert srv.since(0)[1]["last"] == 1
    code, _ = srv.put("a", "different", "K")
    assert code == 409
    code, _ = srv.put("other", "x", "K")  # same key, different id
    assert code == 409


def test_key_spans_put_and_remove(srv: Server) -> None:
    code, body = srv.put("a", "x", "K1")
    assert code == 200
    code, _ = srv.remove("a", "K1")  # same key, remove: different request
    assert code == 409
    code, body = srv.remove("a", "K2")
    assert code == 200
    code, body2 = srv.remove("a", "K2")  # retry of the remove
    assert code == 200 and body2 == body


# ---------- validation ----------

def test_malformed_bodies_are_400(srv: Server) -> None:
    bad: list[Any] = [
        {},
        {"id": "", "data": "x", "key": "k"},
        {"id": "a", "data": "x", "key": ""},
        {"id": "x" * 201, "data": "x", "key": "k"},
        {"id": "a", "data": "x", "key": "k" * 201},
        {"id": "a", "key": "k"},  # missing data
        {"id": "a", "data": 5, "key": "k"},
        {"id": 5, "data": "x", "key": "k"},
        {"id": "a", "data": "x", "key": "k", "extra": [1]},
        [1, 2, 3],
        "plain string",
    ]
    for b in bad:
        assert srv.post("/put", b)[0] == 400, b
    for b in [{}, {"id": "a"}, {"id": "a", "key": ""}, {"id": "a", "key": "k", "data": ""}]:
        assert srv.post("/remove", b)[0] == 400, b
    rq = urllib.request.Request(
        f"http://127.0.0.1:{srv.port}/put",
        data=b"{not json",
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    with pytest.raises(urllib.error.HTTPError) as e:
        urllib.request.urlopen(rq, timeout=10)
    assert e.value.code == 400
    assert srv.last_n() == 0  # nothing was appended


def test_413_long_data(srv: Server) -> None:
    assert srv.put("a", "x" * 32769, "k")[0] == 413
    assert srv.put("a", "x" * 32768, "k")[0] == 200  # exactly at the limit
    assert srv.last_n() == 1


def test_since_query_validation(srv: Server) -> None:
    assert srv.get("/since")[0] == 400  # n required
    assert srv.get("/since?n=abc")[0] == 400
    assert srv.get("/since?n=-1")[0] == 400
    assert srv.get("/since?n=0&limit=0")[0] == 400
    assert srv.get("/since?n=0&limit=1001")[0] == 400
    assert srv.get("/since?n=0&limit=abc")[0] == 400
    assert srv.get("/since?n=0&wait_ms=-1")[0] == 400
    assert srv.get("/since?n=0&wait_ms=30001")[0] == 400


def test_methods_and_paths(srv: Server) -> None:
    assert srv.get("/put")[0] == 405
    assert srv.get("/remove")[0] == 405
    assert srv.post("/since", {"n": 0})[0] == 405
    assert srv.req("DELETE", "/put", {})[0] == 405
    assert srv.get("/")[0] == 404
    assert srv.get("/nope")[0] == 404
    assert srv.post("/nope", {})[0] == 404
    assert srv.get("/put/")[0] == 404


# ---------- long poll ----------

def test_long_poll_wakes_on_put(srv: Server) -> None:
    result: list[Any] = []

    def reader() -> None:
        result.append(srv.since(0, wait_ms=5000))

    t = threading.Thread(target=reader)
    t.start()
    time.sleep(0.4)  # give the long-poll time to park
    srv.put("a", "hello", "k")
    t.join(timeout=10)
    assert not t.is_alive()
    code, body = result[0]
    assert code == 200
    assert body["changes"] == [{"n": 1, "id": "a", "op": "put", "data": "hello"}]
    assert body["last"] == 1


def test_long_poll_times_out_with_200(srv: Server) -> None:
    t0 = time.monotonic()
    code, body = srv.since(0, wait_ms=400)
    elapsed = time.monotonic() - t0
    assert code == 200 and body == {"changes": [], "last": 0}
    assert 0.3 <= elapsed < 3.0


def test_410_is_immediate_even_with_wait(srv: Server) -> None:
    t0 = time.monotonic()
    code, _ = srv.req("GET", "/since?n=999&wait_ms=5000")
    assert code == 410
    assert time.monotonic() - t0 < 2.0


# ---------- durability / restart ----------

def test_restart_after_kill(srv: Server, tmp_path: Path) -> None:
    srv.put("a", "one", "ka")
    srv.put("b", "two", "kb")
    srv.remove("a", "kr")
    srv.stop(kill=True)  # simulate a power cut: SIGKILL, no shutdown path

    port2 = free_port()
    s2 = Server(tmp_path, port2)
    try:
        code, body = s2.since(0, limit=10)
        assert code == 200 and body["last"] == 3
        assert body["changes"] == [
            {"n": 1, "id": "a", "op": "put", "data": "one"},
            {"n": 2, "id": "b", "op": "put", "data": "two"},
            {"n": 3, "id": "a", "op": "remove"},
        ]
        code, body = s2.put("a", "one", "ka")  # exact replay: key map survived
        assert code == 200 and body == {"n": 1}
        code, _ = s2.put("c", "x", "ka")  # same key, different request
        assert code == 409
        code, body = s2.remove("a", "kr")  # replay of the durable remove
        assert code == 200 and body == {"n": 3}
        code, _ = s2.remove("b", "kb")
        assert code == 409
        code, body = s2.put("d", "four", "kd")  # numbers continue, no gap
        assert code == 200 and body == {"n": 4}
    finally:
        s2.stop()


def test_no_gaps_after_kill(srv: Server, tmp_path: Path) -> None:
    for i in range(1, 6):
        srv.put(f"i{i}", "d", f"k{i}")
    srv.stop(kill=True)
    s2 = Server(tmp_path, free_port())
    try:
        code, body = s2.put("after", "d", "k-after")
        assert code == 200 and body["n"] == 6
        assert s2.last_n() == 6
    finally:
        s2.stop()


# ---------- scale ----------

def test_concurrent_writers_no_gaps(srv: Server) -> None:
    def writer(idx: int) -> None:
        for j in range(50):
            code, body = srv.put(f"id-{idx}-{j}", f"data-{idx}-{j}", f"key-{idx}-{j}")
            assert code == 200
            ns[idx].append(body["n"])

    ns: list[list[int]] = [[] for _ in range(16)]
    threads = [threading.Thread(target=writer, args=(i,)) for i in range(16)]
    t0 = time.monotonic()
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=120)
    assert all(not t.is_alive() for t in threads)
    elapsed = time.monotonic() - t0
    all_ns = [n for part in ns for n in part]
    assert len(all_ns) == 16 * 50
    assert sorted(all_ns) == list(range(1, 16 * 50 + 1))  # no gaps, no dupes
    assert srv.last_n() == 16 * 50
    assert elapsed < 60.0  # >= ~13 puts/s here; spec wants 100/s of capacity


def test_many_concurrent_readers(srv: Server) -> None:
    srv.put("a", "d", "k")
    codes: list[int] = []
    lock = threading.Lock()

    def reader() -> None:
        code, body = srv.since(0, wait_ms=1500)
        with lock:
            codes.append(code)
            assert body["last"] == 1

    threads = [threading.Thread(target=reader) for _ in range(150)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    assert all(not t.is_alive() for t in threads)
    assert codes == [200] * 150
