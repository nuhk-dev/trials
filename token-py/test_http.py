"""HTTP integration tests: codes, key rotation and fetch policy, clock,
staleness, slow clients, and throughput."""

from __future__ import annotations

import json
import socket
import threading
import time
from types import SimpleNamespace
from typing import Any

import http.client

import pytest

import app
from conftest import (ServeInfo, check_token, ec_jwk, hdr, make_app_server,
                      okp_jwk, pl, post, rsa_jwk, stop_app_server, token_es256,
                      token_rs256, use_keys)


def serve_clock(serve: ServeInfo) -> int:
    value = app.read_clock_int(serve.clock_path)
    assert value is not None
    return value


def use_ec(serve: ServeInfo, keys: SimpleNamespace, kid: str = "k1") -> str:
    """Publish the EC key and return a currently-valid token."""
    use_keys(serve, [ec_jwk(keys.ec, kid)])
    return token_es256(keys.ec, hdr(kid=kid), pl(serve_clock(serve)))


def set_clock(serve: ServeInfo, value: int) -> None:
    with open(serve.clock_path, "w") as fh:
        fh.write(str(value))


# ---------- happy path over HTTP ----------

def test_es256_200(serve: ServeInfo, keys: SimpleNamespace) -> None:
    tok = use_ec(serve, keys)
    status, body = check_token(serve, tok)
    assert status == 200
    assert body == {"sub": "user-1"}


def test_rs256_200(serve: ServeInfo, keys: SimpleNamespace) -> None:
    use_keys(serve, [rsa_jwk(keys.rsa, "k1")])
    tok = token_rs256(keys.rsa, hdr(alg="RS256"), pl(serve_clock(serve)))
    assert check_token(serve, tok)[0] == 200


def test_eddsa_200(serve: ServeInfo, keys: SimpleNamespace) -> None:
    from conftest import token_eddsa
    use_keys(serve, [okp_jwk(keys.ed, "k1")])
    tok = token_eddsa(keys.ed, hdr(alg="EdDSA"), pl(serve_clock(serve)))
    assert check_token(serve, tok)[0] == 200


def test_tampered_401(serve: ServeInfo, keys: SimpleNamespace) -> None:
    tok = use_ec(serve, keys)
    h, p, s = tok.split(".")
    status, body = check_token(serve, f"{h}.{p}.{s[:-2]}")
    assert status == 401
    assert body == {}


def test_wrong_camera_403(serve: ServeInfo, keys: SimpleNamespace) -> None:
    tok = use_ec(serve, keys)
    assert check_token(serve, tok, camera="cam9")[0] == 403
    assert check_token(serve, tok, action="play")[0] == 403


def test_wildcard_camera_200(serve: ServeInfo, keys: SimpleNamespace) -> None:
    tok = token_es256(keys.ec, hdr(), pl(serve_clock(serve),
                                         grants=[{"action": "view", "camera": "*"}]))
    use_keys(serve, [ec_jwk(keys.ec, "k1")])
    assert check_token(serve, tok, camera="any")[0] == 200


def test_keepalive_two_requests(serve: ServeInfo, keys: SimpleNamespace) -> None:
    tok = use_ec(serve, keys)
    body = json.dumps({"token": tok, "action": "view", "camera": "cam1"})
    conn = http.client.HTTPConnection("127.0.0.1", serve.port, timeout=10)
    for _ in range(2):
        conn.request("POST", "/check", body=body,
                     headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        resp.read()
        assert resp.status == 200
    conn.close()


# ---------- API surface ----------

def test_bad_paths_404(serve: ServeInfo, keys: SimpleNamespace) -> None:
    tok = use_ec(serve, keys)
    body = json.dumps({"token": tok, "action": "view", "camera": "cam1"})
    for path in ["/", "/check/", "/checkx", "/Check", "/check/extra"]:
        status, _ = post(serve, body, path=path)
        assert status == 404, path
    status, _ = post(serve, body, path="/check?x=1")
    assert status == 200  # query string on /check is the check path


@pytest.mark.parametrize("method", ["GET", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD", "TRACE", "FOO"])
def test_bad_methods_405(serve: ServeInfo, keys: SimpleNamespace,
                         method: str) -> None:
    tok = use_ec(serve, keys)
    body = json.dumps({"token": tok, "action": "view", "camera": "cam1"})
    status, _ = post(serve, body, method=method)
    assert status == 405


@pytest.mark.parametrize("body", [
    "not json at all",
    "",
    "[1,2,3]",
    "null",
    "7",
    '{"token":"a","action":"view"}',
    '{"token":"a","action":"view","camera":"c","extra":1}',
    '{"token":1,"action":"view","camera":"c"}',
    '{"token":"a","action":2,"camera":"c"}',
    '{"token":"a","action":"view","camera":null}',
    '{"token":"a","action":"view","camera":"c","TOKEN":"x"}',
])
def test_bad_bodies_400(serve: ServeInfo, keys: SimpleNamespace,
                        body: str) -> None:
    use_keys(serve, [ec_jwk(keys.ec, "k1")])
    status, _ = post(serve, body)
    assert status == 400


def test_oversized_body_400(serve: ServeInfo, keys: SimpleNamespace) -> None:
    use_keys(serve, [ec_jwk(keys.ec, "k1")])
    big = json.dumps({"token": "a" * 70000, "action": "view", "camera": "c"})
    status, _ = post(serve, big)
    assert status == 400


def test_long_token_401(serve: ServeInfo, keys: SimpleNamespace) -> None:
    use_keys(serve, [ec_jwk(keys.ec, "k1")])
    tok = "a" * 3000 + "." + "a" * 3000 + "." + "a" * 2193
    assert check_token(serve, tok)[0] == 401


# ---------- clock ----------

def test_clock_garbage_503(serve: ServeInfo, keys: SimpleNamespace) -> None:
    tok = use_ec(serve, keys)
    good = serve_clock(serve)
    with open(serve.clock_path, "w") as fh:
        fh.write("abc")
    assert check_token(serve, tok)[0] == 503
    set_clock(serve, good)
    assert check_token(serve, tok)[0] == 200


def test_clock_read_every_check(serve: ServeInfo, keys: SimpleNamespace) -> None:
    now = serve_clock(serve)
    tok = token_es256(keys.ec, hdr(),
                      pl(now, grants=[{"action": "view", "camera": "cam1"}]))
    use_keys(serve, [ec_jwk(keys.ec, "k1")])
    assert check_token(serve, tok)[0] == 200
    set_clock(serve, now + 330)  # refused from exp + 30 on
    assert check_token(serve, tok)[0] == 401
    set_clock(serve, now + 325)  # still within the skew
    assert check_token(serve, tok)[0] == 200


# ---------- key rules over HTTP ----------

def test_expired_key_refused_within_6s(serve: ServeInfo,
                                       keys: SimpleNamespace) -> None:
    tok = use_ec(serve, keys)
    assert check_token(serve, tok)[0] == 200
    use_keys(serve, [], fresh=False)  # key removed from the set
    t0 = time.monotonic()
    deadline = t0 + 6.0
    got = 200
    while time.monotonic() < deadline:
        got, _ = check_token(serve, tok)
        if got == 401:
            break
        time.sleep(0.1)
    assert got == 401
    assert time.monotonic() - t0 < 6.0


def test_unknown_kid_triggers_fetch_and_waits(serve: ServeInfo,
                                              keys: SimpleNamespace) -> None:
    use_keys(serve, [ec_jwk(keys.ec2, "other")])
    with serve.jwks.lock:
        serve.jwks.keys = [ec_jwk(keys.ec, "k1")]  # now published
        serve.jwks.count = 0
    tok = token_es256(keys.ec, hdr(kid="k1"), pl(serve_clock(serve)))
    t0 = time.monotonic()
    status, body = check_token(serve, tok)
    assert status == 200, (status, body)
    assert time.monotonic() - t0 < 2.5  # the check waited for the fetch
    with serve.jwks.lock:
        assert serve.jwks.count >= 1


def test_unknown_kid_rate_limited(jwks_server: Any, clock: str,
                                  keys: SimpleNamespace) -> None:
    st, _ = jwks_server
    info = make_app_server(st, clock, refresh=30.0, kid_min=1.0)
    try:
        use_keys(info, [ec_jwk(keys.ec, "k1")])
        with st.lock:
            st.count = 0
        now = int(time.time())
        toks = [token_es256(keys.ec, hdr(kid=f"u{i}"), pl(now))
                for i in range(10)]
        statuses: list[int] = []

        def worker(tok: str) -> None:
            statuses.append(check_token(info, tok)[0])

        threads = [threading.Thread(target=worker, args=(t,)) for t in toks]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        assert len(statuses) == 10
        assert all(s == 401 for s in statuses)
        with st.lock:
            fetched = st.count
        # 10 unknown kids at once: at most one fetch per second -> a small burst
        assert fetched <= 3, f"{fetched} fetches for 10 simultaneous unknown kids"
    finally:
        stop_app_server(info)


def test_known_kid_never_triggers_fetch(serve: ServeInfo,
                                        keys: SimpleNamespace) -> None:
    tok = use_ec(serve, keys)
    with serve.jwks.lock:
        serve.jwks.count = 0
    t0 = time.monotonic()
    n = 0
    while time.monotonic() - t0 < 3.0:
        assert check_token(serve, tok)[0] == 200
        n += 1
    with serve.jwks.lock:
        fetched = serve.jwks.count
    # 1 s refresh window, 3 s of checks: a handful of fetches, not one per check
    assert fetched <= 6, f"{fetched} fetches for {n} checks"
    assert n > 50


def test_stale_keyset_is_503_until_good(serve: ServeInfo,
                                        keys: SimpleNamespace) -> None:
    tok = use_ec(serve, keys)
    assert check_token(serve, tok)[0] == 200
    with serve.jwks.lock:
        serve.jwks.status = 500
    time.sleep(serve.manager._stale_after + 0.6)
    assert check_token(serve, tok)[0] == 503
    with serve.jwks.lock:
        serve.jwks.status = 200
    assert serve.manager.wait_good(timeout=3.0)
    assert check_token(serve, tok)[0] == 200


def test_no_key_server_is_503(jwks_server: Any, clock: str,
                              keys: SimpleNamespace) -> None:
    st, _ = jwks_server
    info = make_app_server(st, clock, url="http://127.0.0.1:1/jwks.json")
    try:
        tok = token_es256(keys.ec, hdr(), pl(int(time.time())))
        assert check_token(info, tok) == (503, {})
    finally:
        stop_app_server(info)


def test_non_200_keeps_last_good(jwks_server: Any, clock: str,
                                 keys: SimpleNamespace) -> None:
    st, _ = jwks_server
    st.keys = [ec_jwk(keys.ec, "k1")]
    info = make_app_server(st, clock, refresh=0.3)
    try:
        assert info.manager.wait_good(timeout=3.0)
        tok = token_es256(keys.ec, hdr(), pl(int(time.time())))
        assert check_token(info, tok)[0] == 200
        with st.lock:
            st.status = 404
        time.sleep(1.0)
        assert check_token(info, tok)[0] == 200  # kept the last good set
    finally:
        stop_app_server(info)


def test_redirect_not_followed(jwks_server: Any, clock: str,
                               keys: SimpleNamespace) -> None:
    st, _ = jwks_server
    st.keys = [ec_jwk(keys.ec, "k1")]
    info = make_app_server(st, clock, refresh=0.3, stale_after=3.0)
    try:
        assert info.manager.wait_good(timeout=3.0)
        tok = token_es256(keys.ec, hdr(), pl(int(time.time())))
        assert check_token(info, tok)[0] == 200
        with st.lock:
            st.status = 302
        time.sleep(4.0)
        assert check_token(info, tok)[0] == 503  # redirect never succeeded
    finally:
        stop_app_server(info)


def test_oversized_jwks_is_failure(jwks_server: Any, clock: str,
                                   keys: SimpleNamespace) -> None:
    st, _ = jwks_server
    st.keys = [ec_jwk(keys.ec, "k1")]
    info = make_app_server(st, clock, refresh=0.3)
    try:
        assert info.manager.wait_good(timeout=3.0)
        tok = token_es256(keys.ec, hdr(), pl(int(time.time())))
        assert check_token(info, tok)[0] == 200
        with st.lock:
            st.body = b'{"keys":[]' + b"x" * 300_000 + b"}"
        time.sleep(4.5)
        assert check_token(info, tok)[0] == 503
        with st.lock:
            st.body = None
        assert info.manager.wait_good(timeout=3.0)
        assert check_token(info, tok)[0] == 200
    finally:
        stop_app_server(info)


def test_hanging_key_server_does_not_block_known_kid(jwks_server: Any,
                                                     clock: str,
                                                     keys: SimpleNamespace) -> None:
    st, _ = jwks_server
    st.keys = [ec_jwk(keys.ec, "k1")]
    info = make_app_server(st, clock, refresh=0.5, http_timeout=0.4)
    try:
        assert info.manager.wait_good(timeout=3.0)
        tok = token_es256(keys.ec, hdr(), pl(int(time.time())))
        assert check_token(info, tok)[0] == 200
        with st.lock:
            st.delay = 10.0
        for _ in range(5):
            t0 = time.monotonic()
            assert check_token(info, tok)[0] == 200
            assert time.monotonic() - t0 < 1.0  # never held up by the fetch
    finally:
        with st.lock:
            st.delay = 0.0
        stop_app_server(info)


# ---------- clients ----------

def test_silent_client_blocks_nothing(serve: ServeInfo,
                                      keys: SimpleNamespace) -> None:
    tok = use_ec(serve, keys)
    s = socket.create_connection(("127.0.0.1", serve.port), timeout=5)
    s.sendall(b"POST /check HTTP/1.1\r\nHost: x\r\nContent-Length: 400\r\n"
              b"Content-Type: application/json\r\n\r\n{partial")
    try:
        for _ in range(3):
            assert check_token(serve, tok)[0] == 200
    finally:
        s.close()


def test_many_concurrent_clients(serve: ServeInfo, keys: SimpleNamespace) -> None:
    tok = use_ec(serve, keys)
    body = json.dumps({"token": tok, "action": "view", "camera": "cam1"})
    results: list[int] = []

    def worker() -> None:
        conn = http.client.HTTPConnection("127.0.0.1", serve.port, timeout=15)
        try:
            for _ in range(20):
                conn.request("POST", "/check", body=body,
                             headers={"Content-Type": "application/json"})
                resp = conn.getresponse()
                resp.read()
                results.append(resp.status)
        finally:
            conn.close()

    threads = [threading.Thread(target=worker) for _ in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    assert len(results) == 320
    assert all(r == 200 for r in results)


def test_throughput_300_per_second(serve: ServeInfo, keys: SimpleNamespace) -> None:
    tok = use_ec(serve, keys)
    body = json.dumps({"token": tok, "action": "view", "camera": "cam1"})
    counts = [0] * 16
    stop_at = time.monotonic() + 10.0

    def worker(i: int) -> None:
        conn = http.client.HTTPConnection("127.0.0.1", serve.port, timeout=20)
        n = 0
        try:
            while time.monotonic() < stop_at:
                conn.request("POST", "/check", body=body,
                             headers={"Content-Type": "application/json"})
                resp = conn.getresponse()
                resp.read()
                if resp.status != 200:
                    return
                n += 1
        finally:
            conn.close()
            counts[i] = n

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(16)]
    t0 = time.monotonic()
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=120)
    elapsed = time.monotonic() - t0
    total = sum(counts)
    assert all(counts), f"worker died: {counts}"
    assert total / elapsed >= 300.0, f"only {total / elapsed:.0f} checks/s"
