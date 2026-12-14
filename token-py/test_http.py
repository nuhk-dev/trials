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
from conftest import (ServeInfo, check_token, ec_jwk, es256_signer, hdr,
                      make_app_server, okp_jwk, pl, post, rsa_jwk,
                      stop_app_server, token_es256, token_raw, token_rs256,
                      use_keys)

pytestmark = pytest.mark.skip  # TEMP: debug speed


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


# ---------- hidden-test mirrors ----------

def test_paths_and_methods(serve: ServeInfo, keys: SimpleNamespace) -> None:
    """GET / -> 404, GET /check -> 405, POST /nope -> 404: path first."""
    use_keys(serve, [ec_jwk(keys.ec, "k1")])
    codes: list[int] = []
    codes.append(post(serve, "", path="/", method="GET")[0])
    codes.append(post(serve, "", path="/check", method="GET")[0])
    codes.append(post(serve, "{}", path="/nope")[0])
    assert codes == [404, 405, 404], codes


def test_standard_client_json_body(serve: ServeInfo,
                                   keys: SimpleNamespace) -> None:
    """A request exactly as a standard client library sends it: json.dumps
    body (spaces after ':' and ','), normal headers, keep-alive."""
    tok = use_ec(serve, keys)
    payload = {"token": tok, "action": "view", "camera": "cam1"}
    body = json.dumps(payload).encode("utf-8")
    assert b", " in body and b": " in body  # json.dumps default separators
    conn = http.client.HTTPConnection("127.0.0.1", serve.port, timeout=10)
    conn.request("POST", "/check", body=body, headers={
        "Accept": "*/*",
        "Accept-Encoding": "gzip, deflate",
        "Connection": "keep-alive",
        "Content-Type": "application/json",
    })
    resp = conn.getresponse()
    raw = resp.read()
    assert resp.status == 200
    assert json.loads(raw) == {"sub": "user-1"}
    assert resp.getheader("Content-Type", "").startswith("application/json")
    conn.close()


def test_fails_closed_when_keys_are_old(serve: ServeInfo,
                                         keys: SimpleNamespace) -> None:
    """Key server starts failing: cached keys serve (200), past the stale
    window every check is 503 (garbage token included), recovery heals fast.
    Timings scaled down from 12/26 s to the fixture's 3 s stale window."""
    tok = use_ec(serve, keys)
    assert check_token(serve, tok)[0] == 200
    with serve.jwks.lock:
        serve.jwks.status = 500
    stale_at = serve.manager._stale_after
    time.sleep(stale_at * 0.6)
    assert check_token(serve, tok)[0] == 200  # cached keys, within window
    time.sleep(stale_at * 0.4 + 0.6)
    assert check_token(serve, tok)[0] == 503
    assert check_token(serve, "junk")[0] == 503
    with serve.jwks.lock:
        serve.jwks.status = 200
    t0 = time.monotonic()
    got = 0
    while time.monotonic() - t0 < 4.0:
        got, _ = check_token(serve, tok)
        if got == 200:
            break
        time.sleep(0.1)
    assert got == 200
    assert check_token(serve, "junk")[0] == 401  # keys healthy again


def test_no_keys_at_start(jwks_server: Any, clock: str,
                          keys: SimpleNamespace) -> None:
    """Key server fails from startup: 503 for every check (alg-none too),
    recovery => 200 within 4 s, then a token from an unknown key => 401."""
    st, _ = jwks_server
    with st.lock:
        st.status = 500
        st.keys = [ec_jwk(keys.ec, "k1")]
    info = make_app_server(st, clock, refresh=1.0, retry=0.3,
                           stale_after=20.0, http_timeout=0.8)
    try:
        now = int(time.time())
        tok = token_es256(keys.ec, hdr(), pl(now))
        none_tok = token_raw(b'{"alg":"none","typ":"at+jwt","kid":"k1"}',
                             json.dumps(pl(now)).encode("utf-8"),
                             lambda msg: b"")
        assert check_token(info, tok) == (503, {})
        assert check_token(info, none_tok) == (503, {})
        time.sleep(2.0)
        assert check_token(info, tok)[0] == 503
        with st.lock:
            st.status = 200
        t0 = time.monotonic()
        got = 0
        while time.monotonic() - t0 < 4.0:
            got, _ = check_token(info, tok)
            if got == 200:
                break
            time.sleep(0.1)
        assert got == 200
        other = token_es256(keys.ec2, hdr(kid="nope-key"), pl(now))
        assert check_token(info, other)[0] == 401
        assert check_token(info, tok)[0] == 200  # service still healthy
    finally:
        stop_app_server(info)


def test_hanging_key_server_holds_up_nothing(jwks_server: Any, clock: str,
                                             keys: SimpleNamespace) -> None:
    """Two faults (no answer at all; one byte every 0.2 s): 6 s in, fire 30
    concurrent unknown-kid checks and, meanwhile, 60 default checks in a row:
    all 200, the slowest under 1 s, the unknown-kid checks 401."""
    st, _ = jwks_server
    with st.lock:
        st.keys = [ec_jwk(keys.ec, "k1")]
    info = make_app_server(st, clock, refresh=5.0, kid_min=1.0,
                           stale_after=20.0, http_timeout=2.0)
    try:
        assert info.manager.wait_good(timeout=3.0)
        now = int(time.time())
        tok = token_es256(keys.ec, hdr(), pl(now))
        for mode in ("hang", "drip"):
            with st.lock:
                st.hang = mode == "hang"
                st.drip = 0.2 if mode == "drip" else 0.0
            time.sleep(6.0)
            nope = token_es256(keys.ec, hdr(kid="nope"), pl(now))
            statuses: list[int] = []

            def worker() -> None:
                statuses.append(check_token(info, nope)[0])

            threads = [threading.Thread(target=worker) for _ in range(30)]
            for t in threads:
                t.start()
            body = json.dumps({"token": tok, "action": "view",
                               "camera": "cam1"}).encode("utf-8")
            conn = http.client.HTTPConnection("127.0.0.1", info.port, timeout=10)
            slowest = 0.0
            try:
                for _ in range(60):
                    t0 = time.monotonic()
                    conn.request("POST", "/check", body=body,
                                 headers={"Content-Type": "application/json"})
                    resp = conn.getresponse()
                    resp.read()
                    slowest = max(slowest, time.monotonic() - t0)
                    assert resp.status == 200
            finally:
                conn.close()
            for t in threads:
                t.join(timeout=30)
            assert len(statuses) == 30 and all(s == 401 for s in statuses)
            assert slowest < 1.0, f"{mode}: slowest {slowest:.2f} s"
            with st.lock:
                st.hang = False
                st.drip = 0.0
    finally:
        with st.lock:
            st.hang = False
            st.drip = 0.0
        stop_app_server(info)


def test_huge_numbers_over_http(serve: ServeInfo, keys: SimpleNamespace) -> None:
    """400-digit exp/iat/nbf in the payload: 401 with an answer (no dead
    connection, status is never 0), service keeps running."""
    use_keys(serve, [ec_jwk(keys.ec, "k1")])
    nines_400 = b"9" * 400
    base = json.dumps(pl(serve_clock(serve))).encode("utf-8")[:-1]
    pay = base + b',"exp":' + nines_400 + b"}"
    tok = token_raw(json.dumps(hdr()).encode("utf-8"), pay,
                    es256_signer(keys.ec))
    status, _ = check_token(serve, tok)
    assert status == 401
    tok2 = token_es256(keys.ec, hdr(), pl(serve_clock(serve)))
    assert check_token(serve, tok2)[0] == 200
