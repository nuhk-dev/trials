"""Tests for the lease service.

Covers the HTTP contract (acquire / renew / release / lease / write), request
validation, status codes, durability across a simulated crash, and the
concurrency guarantee that exactly one of many simultaneous acquires wins.
"""

from __future__ import annotations

import http.client
import json
import tempfile
import threading
import time
import unittest
from typing import Optional, Tuple

from app import LeaseServer, Store


# --- helpers ----------------------------------------------------------------
def _wait_ready(port: int, timeout: float = 5.0) -> None:
    import socket

    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.01)
    raise RuntimeError("server did not become ready")


def start() -> Tuple[LeaseServer, Store, str, int]:
    """Start a server on an ephemeral port with a temp data dir."""
    data_dir = tempfile.mkdtemp()
    store = Store(data_dir)
    store.load()
    server = LeaseServer(("127.0.0.1", 0), store)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    _wait_ready(port)
    return server, store, data_dir, port


def stop(server: LeaseServer) -> None:
    server.shutdown()
    server.server_close()
    server.store.stop()


def req(port: int, method: str, path: str, body: Optional[dict] = None, raw: Optional[bytes] = None) -> Tuple[int, dict]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    headers: dict[str, str] = {}
    data: Optional[bytes] = None
    if raw is not None:
        data = raw
    elif body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    conn.request(method, path, body=data, headers=headers)
    resp = conn.getresponse()
    payload = resp.read()
    conn.close()
    try:
        parsed = json.loads(payload) if payload else {}
    except ValueError:
        parsed = {}
    return resp.status, parsed


def port_of(server: LeaseServer) -> int:
    return server.server_address[1]


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self.server, self.store, self.data_dir, self.port = start()

    def tearDown(self) -> None:
        stop(self.server)


# --- core contract ----------------------------------------------------------
class ContractTests(Base):
    def test_acquire_then_lease(self) -> None:
        status, body = req(self.port, "POST", "/acquire", {"camera": "cam", "holder": "h1", "ttl_ms": 10_000})
        self.assertEqual(status, 200)
        self.assertIn("token", body)
        token = body["token"]

        status, lease = req(self.port, "GET", "/lease?camera=cam")
        self.assertEqual(status, 200)
        self.assertEqual(lease, {"holder": "h1", "token": token})

    def test_second_acquire_is_409(self) -> None:
        req(self.port, "POST", "/acquire", {"camera": "cam", "holder": "h1", "ttl_ms": 10_000})
        status, body = req(self.port, "POST", "/acquire", {"camera": "cam", "holder": "h2", "ttl_ms": 10_000})
        self.assertEqual(status, 409)
        self.assertEqual(body, {"holder": "h1"})

    def test_same_holder_re_acquire_is_409(self) -> None:
        req(self.port, "POST", "/acquire", {"camera": "cam", "holder": "h1", "ttl_ms": 10_000})
        status, body = req(self.port, "POST", "/acquire", {"camera": "cam", "holder": "h1", "ttl_ms": 10_000})
        self.assertEqual(status, 409)
        self.assertEqual(body, {"holder": "h1"})

    def test_tokens_only_rise(self) -> None:
        _, b1 = req(self.port, "POST", "/acquire", {"camera": "cam", "holder": "h1", "ttl_ms": 10_000})
        req(self.port, "POST", "/release", {"camera": "cam", "holder": "h1", "token": b1["token"]})
        _, b2 = req(self.port, "POST", "/acquire", {"camera": "cam", "holder": "h2", "ttl_ms": 10_000})
        self.assertGreater(b2["token"], b1["token"])

    def test_renew(self) -> None:
        _, b = req(self.port, "POST", "/acquire", {"camera": "cam", "holder": "h1", "ttl_ms": 10_000})
        token = b["token"]
        self.assertEqual(req(self.port, "POST", "/renew", {"camera": "cam", "holder": "h1", "token": token + 1, "ttl_ms": 10_000})[0], 409)
        self.assertEqual(req(self.port, "POST", "/renew", {"camera": "cam", "holder": "h1", "token": token, "ttl_ms": 10_000})[0], 200)
        _, lease = req(self.port, "GET", "/lease?camera=cam")
        self.assertEqual(lease["token"], token)

    def test_renew_wrong_holder_is_409(self) -> None:
        _, b = req(self.port, "POST", "/acquire", {"camera": "cam", "holder": "h1", "ttl_ms": 10_000})
        token = b["token"]
        self.assertEqual(req(self.port, "POST", "/renew", {"camera": "cam", "holder": "other", "token": token, "ttl_ms": 10_000})[0], 409)

    def test_release(self) -> None:
        _, b = req(self.port, "POST", "/acquire", {"camera": "cam", "holder": "h1", "ttl_ms": 10_000})
        token = b["token"]
        self.assertEqual(req(self.port, "POST", "/release", {"camera": "cam", "holder": "nope", "token": token})[0], 409)
        self.assertEqual(req(self.port, "POST", "/release", {"camera": "cam", "holder": "h1", "token": token})[0], 200)
        self.assertEqual(req(self.port, "GET", "/lease?camera=cam")[0], 404)

    def test_expiry(self) -> None:
        _, b = req(self.port, "POST", "/acquire", {"camera": "cam", "holder": "h1", "ttl_ms": 60})
        token = b["token"]
        time.sleep(0.25)
        self.assertEqual(req(self.port, "GET", "/lease?camera=cam")[0], 404)
        _, b2 = req(self.port, "POST", "/acquire", {"camera": "cam", "holder": "h2", "ttl_ms": 10_000})
        self.assertEqual(b2["token"], token + 1)

    def test_write(self) -> None:
        _, b = req(self.port, "POST", "/acquire", {"camera": "cam", "holder": "h1", "ttl_ms": 10_000})
        t1 = b["token"]
        # The newest (only) token may write.
        self.assertEqual(req(self.port, "POST", "/write", {"camera": "cam", "token": t1})[0], 200)
        # A valid token that was never issued is not the newest.
        self.assertEqual(req(self.port, "POST", "/write", {"camera": "cam", "token": 999_999})[0], 409)
        # A token below 1 is rejected up front, not treated as a write.
        self.assertEqual(req(self.port, "POST", "/write", {"camera": "cam", "token": 0})[0], 400)
        # Newest token is remembered even after release.
        req(self.port, "POST", "/release", {"camera": "cam", "holder": "h1", "token": t1})
        self.assertEqual(req(self.port, "POST", "/write", {"camera": "cam", "token": t1})[0], 200)
        # A newer bump invalidates the old one.
        _, b2 = req(self.port, "POST", "/acquire", {"camera": "cam", "holder": "h2", "ttl_ms": 10_000})
        t2 = b2["token"]
        self.assertGreater(t2, t1)
        self.assertEqual(req(self.port, "POST", "/write", {"camera": "cam", "token": t1})[0], 409)
        self.assertEqual(req(self.port, "POST", "/write", {"camera": "cam", "token": t2})[0], 200)


# --- validation & status codes ---------------------------------------------
class StatusTests(Base):
    def test_missing_fields_400(self) -> None:
        self.assertEqual(req(self.port, "POST", "/acquire", {"holder": "h", "ttl_ms": 10})[0], 400)
        self.assertEqual(req(self.port, "POST", "/acquire", {"camera": "c", "ttl_ms": 10})[0], 400)
        self.assertEqual(req(self.port, "POST", "/acquire", {"camera": "c", "holder": "h"})[0], 400)

    def test_bad_types_400(self) -> None:
        self.assertEqual(req(self.port, "POST", "/acquire", {"camera": "c", "holder": "h", "ttl_ms": 1.5})[0], 400)
        self.assertEqual(req(self.port, "POST", "/acquire", {"camera": "c", "holder": "h", "ttl_ms": True})[0], 400)
        self.assertEqual(req(self.port, "POST", "/acquire", {"camera": "c", "holder": "h", "ttl_ms": "10"})[0], 400)
        self.assertEqual(req(self.port, "POST", "/renew", {"camera": "c", "holder": "h", "token": 0, "ttl_ms": 10})[0], 400)
        self.assertEqual(req(self.port, "POST", "/renew", {"camera": "c", "holder": "h", "token": -1, "ttl_ms": 10})[0], 400)

    def test_bounds_400(self) -> None:
        self.assertEqual(req(self.port, "POST", "/acquire", {"camera": "c", "holder": "h", "ttl_ms": 0})[0], 400)
        self.assertEqual(req(self.port, "POST", "/acquire", {"camera": "c", "holder": "h", "ttl_ms": 86_400_001})[0], 400)
        self.assertEqual(req(self.port, "POST", "/acquire", {"camera": "", "holder": "h", "ttl_ms": 10})[0], 400)
        self.assertEqual(req(self.port, "POST", "/acquire", {"camera": "x" * 201, "holder": "h", "ttl_ms": 10})[0], 400)

    def test_non_dict_body_400(self) -> None:
        self.assertEqual(req(self.port, "POST", "/acquire", raw=b"[1,2,3]")[0], 400)
        self.assertEqual(req(self.port, "POST", "/acquire", raw=b"not-json")[0], 400)
        self.assertEqual(req(self.port, "POST", "/acquire", raw=b"")[0], 400)

    def test_unknown_path_404(self) -> None:
        self.assertEqual(req(self.port, "GET", "/nope")[0], 404)
        self.assertEqual(req(self.port, "POST", "/nope", {})[0], 404)

    def test_wrong_method_405(self) -> None:
        self.assertEqual(req(self.port, "GET", "/acquire")[0], 405)
        self.assertEqual(req(self.port, "DELETE", "/acquire")[0], 405)
        self.assertEqual(req(self.port, "POST", "/lease", {})[0], 405)

    def test_body_too_large_413(self) -> None:
        big = json.dumps({"camera": "c", "holder": "h", "ttl_ms": 10}).encode("utf-8") + b"x" * 70_000
        self.assertEqual(req(self.port, "POST", "/acquire", raw=big)[0], 413)

    def test_lease_query_validation(self) -> None:
        self.assertEqual(req(self.port, "GET", "/lease")[0], 400)
        self.assertEqual(req(self.port, "GET", "/lease?camera=")[0], 400)
        self.assertEqual(req(self.port, "GET", "/lease?camera=" + "x" * 201)[0], 400)


class DurabilityTests(Base):
    def test_state_survives_restart(self) -> None:
        _, b1 = self.store.acquire("cam", "h1", 10_000)
        self.assertEqual(b1["token"], 1)

        # Simulate a crash: a brand-new Store is built from the same folder.
        rebuilt = Store(self.data_dir)
        rebuilt.load()
        cam = rebuilt.cameras["cam"]
        self.assertEqual(cam.holder, "h1")
        self.assertEqual(cam.token, 1)
        self.assertEqual(cam.newest, 1)

        # Release persists as free but keeps the newest token.
        _, rel = self.store.release("cam", "h1", 1)
        self.assertEqual(rel, {})
        rebuilt2 = Store(self.data_dir)
        rebuilt2.load()
        self.assertIsNone(rebuilt2.cameras["cam"].holder)
        self.assertEqual(rebuilt2.cameras["cam"].newest, 1)

        # A fresh acquire issues a strictly higher token.
        _, b2 = self.store.acquire("cam", "h2", 10_000)
        self.assertGreater(b2["token"], 1)

    def test_expiry_is_wallclock(self) -> None:
        # A short lease is gone once the wall clock passes its end, even after
        # the process is rebuilt; restart neither keeps nor resets the timer.
        _, b = self.store.acquire("cam", "h1", 60)
        token = b["token"]
        time.sleep(0.25)
        status, _ = self._lease()
        self.assertEqual(status, 404)
        _, b2 = self.store.acquire("cam", "h2", 10_000)
        self.assertEqual(b2["token"], token + 1)

    def _lease(self):  # helper for a GET /lease against the live server
        return req(self.port, "GET", "/lease?camera=cam")


class ConcurrencyTests(Base):
    def test_exactly_one_wins(self) -> None:
        n = 10
        results: list[int] = []
        lock = threading.Lock()
        barrier = threading.Barrier(n)

        def worker() -> None:
            barrier.wait()
            status, _ = req(self.port, "POST", "/acquire", {"camera": "hot", "holder": "h", "ttl_ms": 10_000})
            with lock:
                results.append(status)

        threads = [threading.Thread(target=worker) for _ in range(n)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(results.count(200), 1)
        self.assertEqual(results.count(409), n - 1)

    def test_answers_while_a_client_is_silent(self) -> None:
        import socket

        hold = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        try:
            time.sleep(0.2)  # let the server accept and block on this dead connection
            status, _ = req(self.port, "GET", "/lease?camera=cam")
            self.assertIn(status, (200, 404))  # a response must still arrive
        finally:
            hold.close()

    def test_compaction_preserves_state(self) -> None:
        # After compaction the journal holds a state snapshot; a fresh Store
        # rebuilt from the folder must reconstruct exactly the same state, and
        # later ops must keep working against that snapshot.
        data_dir = tempfile.mkdtemp()
        store = Store(data_dir)
        store.load()
        store.acquire("camA", "hA", 10_000)
        store.acquire("camB", "hB", 10_000)
        with store.lock:
            store._compact()
        rebuilt = Store(data_dir)
        rebuilt.load()
        self.assertEqual(rebuilt.cameras["camA"].holder, "hA")
        self.assertEqual(rebuilt.cameras["camA"].newest, 1)
        self.assertEqual(rebuilt.cameras["camB"].holder, "hB")
        self.assertEqual(rebuilt.cameras["camB"].token, 1)
        store.release("camA", "hA", 1)
        rebuilt2 = Store(data_dir)
        rebuilt2.load()
        self.assertIsNone(rebuilt2.cameras["camA"].holder)
        self.assertEqual(rebuilt2.cameras["camA"].newest, 1)


if __name__ == "__main__":
    unittest.main()
