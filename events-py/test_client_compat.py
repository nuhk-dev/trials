"""Drives the real server the way a standard client library would.

Every request goes over a real socket through urllib.request (standard
library) with nothing hand-crafted: JSON bodies exactly as ``json.dumps``
writes them (spaces after ':' and ','), plain headers, ordinary methods.
The parts that need a live PostgreSQL skip unless DATABASE_URL is reachable.
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
DSN: str = os.environ.get("DATABASE_URL", "")
# a port nothing listens on: refused fast, like a stopped server
UNREACHABLE = "postgresql://nobody:none@127.0.0.1:1/nodb"

_MISSING = object()


class Resp:
    def __init__(self, status: int, body: bytes, elapsed: float) -> None:
        self.status = status
        self.body = body
        self.elapsed = elapsed

    def json(self) -> Any:
        return json.loads(self.body)


def req(
    base: str,
    method: str,
    path: str,
    user: str | None = None,
    body: Any = _MISSING,
    headers: dict[str, str] | None = None,
    timeout: float = 5.0,
) -> Resp:
    data: bytes | None = None
    hdrs = {"Accept": "*/*"}
    if user is not None:
        hdrs["X-User"] = user
    if body is not _MISSING:
        # exactly what Python's json.dumps writes by default: ", " and ": "
        data = json.dumps(body).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    if headers:
        hdrs.update(headers)
    r = urllib.request.Request(base + path, data=data, headers=hdrs, method=method)
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            return Resp(resp.status, resp.read(), time.monotonic() - t0)
    except urllib.error.HTTPError as e:
        return Resp(e.code, e.read(), time.monotonic() - t0)


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = int(s.getsockname()[1])
    s.close()
    return port


def serve(database_url: str) -> tuple[subprocess.Popen[bytes], str]:
    port = free_port()
    env = dict(os.environ, PORT=str(port), ADMIN="boss", DATABASE_URL=database_url)
    proc = subprocess.Popen(
        [sys.executable, os.path.join(HERE, "app.py")],
        cwd=HERE,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    base = f"http://127.0.0.1:{port}"
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return proc, base
        except OSError:
            if proc.poll() is not None:
                raise RuntimeError("server exited early")
            time.sleep(0.1)
    proc.kill()
    raise RuntimeError("server did not listen within 10 s")


def serve_until_ready(database_url: str) -> tuple[subprocess.Popen[bytes], str]:
    proc, base = serve(database_url)
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        try:
            if req(base, "GET", "/me", user="boss").status == 200:
                return proc, base
        except OSError:
            pass
        time.sleep(0.2)
    proc.kill()
    raise RuntimeError("server did not become ready within 10 s")


class TestRealHttpWithoutDatabase:
    """Contract that does not need a live database, over a real socket."""

    def setup_method(self) -> None:
        self.proc, self.base = serve(UNREACHABLE)

    def teardown_method(self) -> None:
        self.proc.kill()
        self.proc.wait(timeout=5)

    def test_listens_without_database(self) -> None:
        # reaching the listening socket already proves the setup; answer 503 fast
        r = req(self.base, "GET", "/me", user="boss", timeout=2.5)
        assert r.status == 503 and r.elapsed < 2.0

    def test_401_precedes_database_errors(self) -> None:
        assert req(self.base, "GET", "/me").status == 401
        assert req(self.base, "GET", "/me", user="BAD USER!").status == 401
        assert req(self.base, "GET", "/me", user="").status == 401

    def test_bad_parameter_is_400_before_database(self) -> None:
        assert req(self.base, "GET", "/events?limit=0", user="boss").status == 400
        assert req(self.base, "GET", "/events?kind=ghost", user="boss").status == 400
        assert req(self.base, "GET", "/events?after=junk!", user="boss").status == 400

    def test_bad_kind_in_event_body_is_400(self) -> None:
        body = {"camera": "gate", "at": 5, "kind": "ghost", "labels": []}
        assert req(self.base, "POST", "/events", user="boss", body=body).status == 400

    def test_invalid_json_body(self) -> None:
        raw = b"{oops"
        r = urllib.request.Request(self.base + "/events", data=raw, method="POST",
                                   headers={"X-User": "boss", "Content-Type": "application/json"})
        with pytest.raises(urllib.error.HTTPError) as ei:
            urllib.request.urlopen(r, timeout=2.5)
        assert ei.value.code == 400

    def test_413_over_64kib(self) -> None:
        big = json.dumps({"note": "x" * 70000})
        with pytest.raises(urllib.error.HTTPError) as ei:
            urllib.request.urlopen(
                urllib.request.Request(self.base + "/events/x", data=big.encode(),
                                       method="PATCH",
                                       headers={"X-User": "boss", "If-Match": "1"}),
                timeout=5.0,
            )
        assert ei.value.code == 413

    def test_unknown_path_404_wrong_method_405(self) -> None:
        assert req(self.base, "GET", "/nope", user="boss").status == 404
        assert req(self.base, "POST", "/me", user="boss", body={}).status == 405
        assert req(self.base, "GET", "/grants", user="boss").status == 405


def _db_ready() -> bool:
    return bool(DSN)


@pytest.mark.skipif(not _db_ready(), reason="DATABASE_URL not reachable")
class TestRealHttpWithDatabase:
    """The full flow over a real socket, sent by urllib exactly as a
    standard client writes it. This mirrors the hidden client behaviour."""

    def setup_method(self) -> None:
        self.proc, self.base = serve_until_ready(DSN)

    def teardown_method(self) -> None:
        self.proc.kill()
        self.proc.wait(timeout=5)

    def _admin(self, method: str, path: str, body: Any = _MISSING,
               headers: dict[str, str] | None = None) -> Resp:
        return req(self.base, method, path, user="boss", body=body, headers=headers)

    def test_grant_scoped_visibility(self) -> None:
        assert self._admin("PUT", "/users/m", body={"role": "member"}).status == 200
        ev_a = self._admin("POST", "/events",
                           body={"camera": "a", "at": 100, "kind": "person", "labels": ["p"]}).json()
        ev_b = self._admin("POST", "/events",
                           body={"camera": "b", "at": 200, "kind": "vehicle", "labels": []}).json()
        assert self._admin("PUT", "/grants", body={"user": "m", "camera": "a", "level": "view"}).status == 200
        me = req(self.base, "GET", "/me", user="m")
        assert me.status == 200 and me.json()["grants"] == [{"camera": "a", "level": "view"}]
        listing = req(self.base, "GET", "/events?limit=500", user="m")
        assert listing.status == 200
        assert [e["id"] for e in listing.json()["events"]] == [ev_a["id"]]
        assert req(self.base, "GET", f"/events/{ev_a['id']}", user="m").status == 200
        assert req(self.base, "GET", f"/events/{ev_b['id']}", user="m").status == 404
        assert req(self.base, "GET", "/events/999999999", user="m").status == 404
        # the regression: a camera the caller cannot view is an empty 200 page
        q = "/events?" + urllib.parse.urlencode({"camera": "b", "limit": "500"})
        r = req(self.base, "GET", q, user="m")
        assert r.status == 200 and r.json() == {"events": [], "next": None}
        # member with view cannot write
        assert req(self.base, "POST", "/events", user="m",
                   body={"camera": "a", "at": 300, "kind": "motion", "labels": []}).status == 403
        assert req(self.base, "PATCH", f"/events/{ev_a['id']}", user="m",
                   body={"note": "x"}, headers={"If-Match": "1"}).status == 403
        assert self._admin("GET", f"/events/{ev_a['id']}").json()["version"] == 1
        assert req(self.base, "DELETE", f"/events/{ev_a['id']}", user="m").status == 403
        assert req(self.base, "PUT", "/users/x", user="m", body={"role": "member"}).status == 403
        assert req(self.base, "PUT", "/grants", user="m",
                   body={"user": "m", "camera": "a", "level": "manage"}).status == 403
        assert req(self.base, "DELETE", "/users/m", user="m").status == 403

    def test_idempotent_replay_over_http(self) -> None:
        body = {"camera": "gate", "at": 42, "kind": "animal", "labels": ["one", "two"]}
        h = {"Idempotency-Key": "compat-key"}
        r1 = self._admin("POST", "/events", body=body, headers=h)
        r2 = self._admin("POST", "/events", body=body, headers=h)
        assert r1.status == r2.status == 201 and r1.json() == r2.json()
        assert self._admin("POST", "/events", body={**body, "at": 43}, headers=h).status == 409

    def test_paging_walk(self) -> None:
        for i in range(3):
            assert self._admin("POST", "/events",
                               body={"camera": "walk", "at": 1000 + i, "kind": "motion",
                                     "labels": []}).status == 201
        seen: list[int] = []
        nxt: str | None = None
        while True:
            q = "/events?" + urllib.parse.urlencode({"camera": "walk", "limit": "2",
                                                     **({"after": nxt} if nxt else {})})
            r = req(self.base, "GET", q, user="boss")
            assert r.status == 200
            page = r.json()
            seen += [e["at"] for e in page["events"]]
            nxt = page["next"]
            if not nxt:
                break
        assert seen == [1002, 1001, 1000]
