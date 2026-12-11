"""Tests for the token check service: real keys, a real JWKS server, a real HTTP client."""

from __future__ import annotations

import base64
import http.client
import http.server
import json
import socket
import threading
import time
from pathlib import Path
from typing import Any, Callable, Iterator

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, utils
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import app

T = 1_800_000_000  # fixed "now" written into the clock file


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


RSA_PRIV = rsa.generate_private_key(public_exponent=65537, key_size=2048)
RSA_SMALL = rsa.generate_private_key(public_exponent=65537, key_size=1024)
EC_PRIV = ec.generate_private_key(ec.SECP256R1())
EC384_PRIV = ec.generate_private_key(ec.SECP384R1())
ED_PRIV = ed25519.Ed25519PrivateKey.generate()


def jwk_rsa(priv: rsa.RSAPrivateKey, kid: str) -> dict[str, Any]:
    nums = priv.public_key().public_numbers()
    return {
        "kty": "RSA",
        "kid": kid,
        "n": b64u(nums.n.to_bytes((nums.n.bit_length() + 7) // 8, "big")),
        "e": b64u(nums.e.to_bytes((nums.e.bit_length() + 7) // 8, "big")),
    }


def jwk_ec(priv: ec.EllipticCurvePrivateKey, kid: str, curve: str, size: int) -> dict[str, Any]:
    nums = priv.public_key().public_numbers()
    return {
        "kty": "EC",
        "crv": curve,
        "kid": kid,
        "x": b64u(nums.x.to_bytes(size, "big")),
        "y": b64u(nums.y.to_bytes(size, "big")),
    }


def jwk_ed(priv: ed25519.Ed25519PrivateKey, kid: str) -> dict[str, Any]:
    raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {"kty": "OKP", "crv": "Ed25519", "kid": kid, "x": b64u(raw)}


JWK_RSA = jwk_rsa(RSA_PRIV, "rs")
JWK_ES = jwk_ec(EC_PRIV, "es", "P-256", 32)
JWK_ED = jwk_ed(ED_PRIV, "ed")
JWK_SMALL = jwk_rsa(RSA_SMALL, "small")
JWK_P384 = jwk_ec(EC384_PRIV, "p384", "P-384", 48)

PRIVS: dict[str, Any] = {"RS256": RSA_PRIV, "ES256": EC_PRIV, "EdDSA": ED_PRIV}
KIDS = {"RS256": "rs", "ES256": "es", "EdDSA": "ed"}
DEFAULT_KEYS = [JWK_RSA, JWK_ES, JWK_ED]


def sign(alg: str, key: Any, msg: bytes) -> bytes:
    if alg == "RS256":
        return key.sign(msg, padding.PKCS1v15(), hashes.SHA256())
    if alg in ("ES256", "ES384"):
        size = (key.curve.key_size + 7) // 8
        r, s = utils.decode_dss_signature(key.sign(msg, ec.ECDSA(hashes.SHA256())))
        return r.to_bytes(size, "big") + s.to_bytes(size, "big")
    if alg == "EdDSA":
        return key.sign(msg)
    raise ValueError(alg)


def base_payload(**over: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "iss": "iss",
        "aud": "aud",
        "sub": "alice",
        "iat": T,
        "exp": T + 300,
        "grants": [{"action": "view", "camera": "cam1"}],
    }
    payload.update(over)
    return payload


def make_token(alg: str, key: Any, header: dict[str, Any] | None = None,
               **payload_over: Any) -> str:
    hdr = header if header is not None else {"alg": alg, "typ": "at+jwt", "kid": KIDS[alg]}
    hb = b64u(json.dumps(hdr).encode())
    pb = b64u(json.dumps(base_payload(**payload_over)).encode())
    sig = sign(alg, key, (hb + "." + pb).encode())
    return hb + "." + pb + "." + b64u(sig)


def assemble(hb: str, pb: str, alg: str, key: Any) -> str:
    sig = sign(alg, key, (hb + "." + pb).encode())
    return hb + "." + pb + "." + b64u(sig)


class _JwksHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        srv = self.server
        delay = getattr(srv, "delay", 0.0)
        if delay:
            time.sleep(delay)
        if getattr(srv, "fail", False):
            self._reply(500, b"{}")
            return
        body = getattr(srv, "body_override", None)
        if body is None:
            body = json.dumps({"keys": srv.keys}).encode()
        self._reply(getattr(srv, "code_override", 200), body)

    def _reply(self, code: int, body: bytes) -> None:
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args: Any) -> None:
        return None


class JwksServer:
    def __init__(self) -> None:
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _JwksHandler)
        self.server.daemon_threads = True
        self.server.keys = []  # type: ignore[attr-defined]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}/jwks"

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class CutJwksServer:
    """Raw key server that can answer with a body shorter than its declared
    Content-Length and then close the connection: a truncated response that
    still parses as valid JSON, which http.client hands over without raising."""

    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.lock = threading.Lock()
        self.body = b'{"keys":[]}'
        self.extra = 0
        self._stop = threading.Event()
        self.sock.settimeout(0.2)
        threading.Thread(target=self._loop, daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.sock.getsockname()[1]}/jwks"

    def set_response(self, body: bytes, extra: int = 0) -> None:
        with self.lock:
            self.body, self.extra = body, extra

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(2.0)
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                data += chunk
            with self.lock:
                body, extra = self.body, self.extra
            head = (b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n"
                    b"Content-Length: %d\r\n\r\n" % (len(body) + extra))
            conn.sendall(head + body)
        except OSError:
            pass
        finally:
            conn.close()

    def stop(self) -> None:
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass


def call(port: int, body: Any, method: str = "POST",
         path: str = "/check") -> tuple[int, bytes, str | None]:
    payload = json.dumps(body).encode() if isinstance(body, (dict, list)) else body
    headers = {"Content-Type": "application/json"} if payload is not None else {}
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.request(method, path, body=payload, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, data, resp.getheader("Content-Type")
    finally:
        conn.close()


class Harness:
    def __init__(self, tmp_path: Path, idx: int, keys: list[dict[str, Any]] | None,
                 url: str | None) -> None:
        self.jwks: JwksServer | None = None
        if url is None:
            self.jwks = JwksServer()
            self.jwks.server.keys = list(DEFAULT_KEYS if keys is None else keys)
        self.clock = tmp_path / f"clock{idx}"
        self.clock.write_text(str(T))
        env = app.Env(port=0, issuer="iss", audience="aud",
                      jwks_url=url if url is not None else self.jwks.url,  # type: ignore[union-attr]
                      clock_file=str(self.clock))
        self.svc = app.Service(env)
        self.svc.keystore.start()
        self.server = self.svc.start_server(port=0)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]

    def ready(self, timeout: float = 8.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.svc.keystore.ready():
                return True
            time.sleep(0.05)
        return False

    def set_keys(self, keys: list[dict[str, Any]]) -> None:
        assert self.jwks is not None
        self.jwks.server.keys = list(keys)

    def call(self, body: Any, method: str = "POST",
             path: str = "/check") -> tuple[int, bytes, str | None]:
        return call(self.port, body, method, path)

    def check(self, token: str, action: str = "view", camera: str = "cam1") -> int:
        return self.call({"token": token, "action": action, "camera": camera})[0]

    def set_clock(self, text: str) -> None:
        self.clock.write_text(text)

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        if self.jwks is not None:
            self.jwks.stop()


@pytest.fixture()
def make_harness(tmp_path: Path) -> Iterator[Callable[..., Harness]]:
    created: list[Harness] = []
    counter = iter(range(1000))

    def _make(keys: list[dict[str, Any]] | None = None, url: str | None = None) -> Harness:
        harness = Harness(tmp_path, next(counter), keys, url)
        created.append(harness)
        return harness

    yield _make
    for harness in reversed(created):
        harness.stop()


def test_happy_all_algs(make_harness: Callable[..., Harness]) -> None:
    h = make_harness()
    assert h.ready()
    for alg, priv in PRIVS.items():
        token = make_token(alg, priv)
        status, body, ctype = h.call({"token": token, "action": "view", "camera": "cam1"})
        assert status == 200
        assert json.loads(body) == {"sub": "alice"}
        assert ctype == "application/json"


def test_typ_case_insensitive(make_harness: Callable[..., Harness]) -> None:
    h = make_harness()
    assert h.ready()
    token = make_token("ES256", EC_PRIV, header={"alg": "ES256", "typ": "AT+JWT", "kid": "es"})
    assert h.check(token) == 200


def test_wildcard_and_forbidden(make_harness: Callable[..., Harness]) -> None:
    h = make_harness()
    assert h.ready()
    star = make_token("ES256", EC_PRIV, grants=[{"action": "view", "camera": "*"}])
    assert h.check(star, "view", "anywhere") == 200
    assert h.check(star, "control", "cam1") == 403
    none = make_token("ES256", EC_PRIV, grants=[])
    assert h.check(none, "view", "cam1") == 403
    assert h.check(none, "x", "*") == 403


def test_grant_shape(make_harness: Callable[..., Harness]) -> None:
    h = make_harness()
    assert h.ready()
    extra = make_token("ES256", EC_PRIV, grants=[{"action": "view", "camera": "cam1", "ttl": 1}])
    assert h.check(extra) == 401
    wrong_type = make_token("ES256", EC_PRIV, grants=[{"action": "view", "camera": 3}])
    assert h.check(wrong_type) == 401
    not_list = make_token("ES256", EC_PRIV, grants={"action": "view"})
    assert h.check(not_list) == 401


def test_time_rules(make_harness: Callable[..., Harness]) -> None:
    h = make_harness()
    assert h.ready()

    def at(clock: int, **over: Any) -> int:
        h.set_clock(str(clock))
        token = make_token("ES256", EC_PRIV, **over)
        status = h.check(token)
        h.set_clock(str(T))
        return status

    assert at(T + 329) == 200            # inside 30 s leeway
    assert at(T + 330) == 401            # refused from exp + 30 on
    assert at(T + 900) == 401
    assert at(T, exp=T - 31) == 401      # expired, past the leeway
    assert at(T - 29, nbf=T) == 200
    assert at(T - 31, nbf=T) == 401      # refused before nbf - 30
    assert at(T + 5, iat=T + 35) == 200  # exactly 30 s in the future is fine
    assert at(T, iat=T + 31) == 401      # more than 30 s in the future is not
    assert at(T, exp=T + 3600) == 200    # exactly 3600 s after iat is fine
    assert at(T, exp=T + 3601) == 401    # exp more than 3600 after iat
    assert at(T, exp="123") == 401       # not a number
    assert at(T, nbf=-5) == 401          # negative
    assert at(T, iat=True) == 401        # bool is not a number
    assert at(T) == 200                  # restored


def test_claims(make_harness: Callable[..., Harness]) -> None:
    h = make_harness()
    assert h.ready()
    assert h.check(make_token("ES256", EC_PRIV, iss="other")) == 401
    assert h.check(make_token("ES256", EC_PRIV, iss="iss ")) == 401
    assert h.check(make_token("ES256", EC_PRIV, iss="ISS")) == 401
    assert h.check(make_token("ES256", EC_PRIV, aud="nope")) == 401
    assert h.check(make_token("ES256", EC_PRIV, aud=["nope", "aud"])) == 200
    assert h.check(make_token("ES256", EC_PRIV, aud=["nope"])) == 401
    assert h.check(make_token("ES256", EC_PRIV, aud=[])) == 401
    assert h.check(make_token("ES256", EC_PRIV, aud=5)) == 401
    assert h.check(make_token("ES256", EC_PRIV, sub="")) == 401
    assert h.check(make_token("ES256", EC_PRIV, sub=None)) == 401
    assert h.check(make_token("ES256", EC_PRIV, iat=None)) == 401  # iat required
    missing_exp = make_token("ES256", EC_PRIV)
    hb, pb, sb = missing_exp.split(".")
    payload = json.loads(base64.urlsafe_b64decode(pb + "=="))
    del payload["exp"]
    assert h.check(assemble(hb, b64u(json.dumps(payload).encode()), "ES256", EC_PRIV)) == 401


def test_header_rejects(make_harness: Callable[..., Harness]) -> None:
    h = make_harness()
    assert h.ready()
    base = {"alg": "ES256", "typ": "at+jwt", "kid": "es"}
    assert h.check(make_token("ES256", EC_PRIV, header=dict(base, crit=["x"]))) == 401
    assert h.check(make_token("ES256", EC_PRIV, header={"typ": "at+jwt", "kid": "es"})) == 401
    assert h.check(make_token("ES256", EC_PRIV, header=dict(base, alg="HS256"))) == 401
    assert h.check(make_token("ES256", EC_PRIV, header=dict(base, alg="RS256"))) == 401
    assert h.check(make_token("ES256", EC_PRIV, header=dict(base, typ="jwt"))) == 401
    assert h.check(make_token("ES256", EC_PRIV, header={"alg": "ES256", "kid": "es"})) == 401
    assert h.check(make_token("ES256", EC_PRIV, header=dict(base, kid=""))) == 401
    assert h.check(make_token("ES256", EC_PRIV, header={"alg": "ES256", "typ": "at+jwt"})) == 401


def test_unknown_kid_waits_for_fetch(make_harness: Callable[..., Harness]) -> None:
    h = make_harness(keys=[JWK_ES])
    assert h.ready()
    token = make_token("EdDSA", ED_PRIV)
    assert h.check(token) == 401  # key genuinely absent; one throttled fetch happened
    h.set_keys([JWK_ES, JWK_ED])
    time.sleep(1.05)  # let the throttle window pass so the check triggers a fresh fetch
    started = time.monotonic()
    status = h.check(token)
    assert status == 200, (status, sorted(h.svc.keystore._store.keys()))
    assert time.monotonic() - started < 2.0  # served by the immediate fetch, not the 5 s cycle


def test_removed_key_refused_within_6s(make_harness: Callable[..., Harness]) -> None:
    h = make_harness(keys=[JWK_ES])
    assert h.ready()
    token = make_token("ES256", EC_PRIV)
    assert h.check(token) == 200
    h.set_keys([])
    deadline = time.monotonic() + 8.0
    status = 200
    while time.monotonic() < deadline:
        status = h.check(token)
        if status == 401:
            break
        time.sleep(0.2)
    assert status == 401


def test_duplicate_kid_unusable(make_harness: Callable[..., Harness]) -> None:
    h = make_harness(keys=[JWK_ES, dict(JWK_ES)])
    assert h.ready()
    assert h.check(make_token("ES256", EC_PRIV)) == 401


def test_bad_keys_do_not_break_others(make_harness: Callable[..., Harness]) -> None:
    h = make_harness(keys=[
        {"kty": "oct", "kid": "oct", "k": "AAA"},
        {"kty": "RSA", "kid": "rubbish", "n": "!!!", "e": "AAA"},
        JWK_SMALL,
        JWK_P384,
        JWK_ES,
    ])
    assert h.ready()
    assert h.check(make_token("ES256", EC_PRIV)) == 200  # the good key still works
    small = make_token("RS256", RSA_SMALL, header={"alg": "RS256", "typ": "at+jwt", "kid": "small"})
    assert h.check(small) == 401                          # under 2048 bits
    p384 = make_token("ES384", EC384_PRIV, header={"alg": "ES256", "typ": "at+jwt", "kid": "p384"})
    assert h.check(p384) == 401                            # wrong curve


def test_jwk_alg_and_use(make_harness: Callable[..., Harness]) -> None:
    h = make_harness(keys=[dict(JWK_ES, alg="RS256")])
    assert h.ready()
    token = make_token("ES256", EC_PRIV)
    assert h.check(token) == 401
    h.set_keys([dict(JWK_ES, alg="ES256", use="sig")])
    probe = make_token("EdDSA", ED_PRIV, header={"alg": "EdDSA", "typ": "at+jwt", "kid": "probe1"})
    assert h.check(probe) == 401  # unknown kid triggers an immediate refresh
    assert h.check(token) == 200
    h.set_keys([dict(JWK_ES, use="enc")])
    time.sleep(1.05)  # throttle window before the next kid-miss fetch
    probe2 = make_token("EdDSA", ED_PRIV, header={"alg": "EdDSA", "typ": "at+jwt", "kid": "probe2"})
    assert h.check(probe2) == 401
    assert h.check(token) == 401


def test_canonical_signature_enforced(make_harness: Callable[..., Harness]) -> None:
    h = make_harness()
    assert h.ready()
    token = make_token("ES256", EC_PRIV)
    hb, pb, sb = token.split(".")
    assert len(sb) % 4 == 2  # 64-byte ES256 signature: last char carries 4 unused bits
    alt = sb[:-1] + ("B" if sb[-1] == "A" else "A")  # same bytes, non-canonical spelling
    assert h.check(hb + "." + pb + "." + alt) == 401
    assert h.check(hb + "==." + pb + "." + sb) == 401
    assert h.check(token) == 200


def test_duplicate_json_names(make_harness: Callable[..., Harness]) -> None:
    h = make_harness()
    assert h.ready()
    hb = b64u(json.dumps({"alg": "ES256", "typ": "at+jwt", "kid": "es"}).encode())
    assert h.check(assemble(hb, b64u(b'{"iss":"iss","iss":"iss"}'), "ES256", EC_PRIV)) == 401
    deep = b64u(b'{"iss":"iss","aud":"aud","sub":"a","iat":1,"exp":2,'
                b'"grants":[{"action":"a","camera":"b","action":"c"}]}')
    assert h.check(assemble(hb, deep, "ES256", EC_PRIV)) == 401


def test_payload_encoding_is_strict_utf8(make_harness: Callable[..., Harness]) -> None:
    """json.loads(bytes) would sniff a BOM (utf-8-sig) and UTF-16/32; both must be refused."""
    h = make_harness()
    assert h.ready()
    hb = b64u(json.dumps({"alg": "ES256", "typ": "at+jwt", "kid": "es"}).encode())
    payload = json.dumps(base_payload()).encode("utf-8")
    assert h.check(assemble(hb, b64u(b"\xef\xbb\xbf" + payload), "ES256", EC_PRIV)) == 401
    assert h.check(assemble(hb, b64u(payload.decode().encode("utf-16")), "ES256", EC_PRIV)) == 401
    assert h.check(assemble(hb, b64u(payload + b"x"), "ES256", EC_PRIV)) == 401
    assert h.check(assemble(hb, b64u(payload + payload), "ES256", EC_PRIV)) == 401
    assert h.check(assemble(hb, b64u(b"[" * 2500), "ES256", EC_PRIV)) == 401
    assert h.check(assemble(hb, b64u(b'{"iss":"iss","sub":"\xff"}'), "ES256", EC_PRIV)) == 401
    assert h.check("x" * 100000) in (400, 401, 413)
    assert h.check(make_token("ES256", EC_PRIV)) == 200


def test_bad_requests(make_harness: Callable[..., Harness]) -> None:
    h = make_harness()
    assert h.ready()
    token = make_token("ES256", EC_PRIV)
    good = {"token": token, "action": "view", "camera": "cam1"}
    assert h.call({"token": token, "action": "view"})[0] == 400          # missing field
    assert h.call({"token": 1, "action": "a", "camera": "c"})[0] == 400  # wrong type
    assert h.call(dict(good, extra="x"))[0] == 400                       # extra field
    assert h.call("not json")[0] == 400
    assert h.call(b"")[0] == 400
    assert h.call(None)[0] == 400
    status, body, _ = h.call({"token": "x", "action": "a", "camera": "c"})
    assert (status, body) == (401, b"{}")
    assert h.call(good, method="GET")[0] == 405
    assert h.call(None, method="PUT")[0] == 405
    assert h.call(None, method="DELETE")[0] == 405
    assert h.call(None, method="OPTIONS")[0] == 405
    assert h.call(None, method="FOOBAR")[0] == 405
    assert h.call(good, path="/nope")[0] == 404
    assert h.call(None, method="GET", path="/")[0] == 404
    assert h.call(good, path="/check/")[0] == 404
    assert h.call(None, method="GET", path="/check?x=1")[0] == 405


def test_clock_errors_give_503(make_harness: Callable[..., Harness]) -> None:
    h = make_harness()
    assert h.ready()
    token = make_token("ES256", EC_PRIV)
    for bad in ("abc", "12.5", "", "-5", "T", str(T) + " x"):
        h.set_clock(bad)
        assert h.check(token) == 503
    h.clock.unlink()
    assert h.check(token) == 503
    h.set_clock("  " + str(T) + "\n")
    assert h.check(token) == 200


def test_no_key_server_503(make_harness: Callable[..., Harness]) -> None:
    h = make_harness(url="http://127.0.0.1:9/jwks")
    assert not h.ready(timeout=1.0)
    assert h.check(make_token("ES256", EC_PRIV)) == 503


def test_invalid_jwks_then_recovery(make_harness: Callable[..., Harness]) -> None:
    h = make_harness(keys=[])
    assert h.jwks is not None
    h.jwks.server.body_override = b"{}"  # 200 but not a valid key set
    assert not h.ready(timeout=1.0)
    assert h.check(make_token("ES256", EC_PRIV)) == 503
    h.jwks.server.body_override = None
    h.set_keys([JWK_ES])
    assert h.ready(timeout=3.0)  # recovers on the 1 s retry path
    assert h.check(make_token("ES256", EC_PRIV)) == 200


def test_failure_keeps_last_good_set(make_harness: Callable[..., Harness]) -> None:
    h = make_harness(keys=[JWK_ES])
    assert h.ready()
    token = make_token("ES256", EC_PRIV)
    assert h.check(token) == 200
    assert h.jwks is not None
    h.jwks.server.fail = True
    time.sleep(1.5)  # a failed refresh has already happened, then retried, still failing
    assert h.check(token) == 200  # cached keys, still fresh
    h.jwks.server.fail = False


def test_truncated_jwks_does_not_replace_keys(make_harness: Callable[..., Harness]) -> None:
    """A key set served with a too-large Content-Length then a close is a failed
    fetch: the last good set must stay, so an attacker cannot cut it in."""
    cut = CutJwksServer()
    try:
        cut.set_response(json.dumps({"keys": [JWK_ES]}).encode())
        h = make_harness(url=cut.url)
        assert h.ready()
        token = make_token("ES256", EC_PRIV)
        assert h.check(token) == 200
        evil = ec.generate_private_key(ec.SECP256R1())
        evil_body = json.dumps({"keys": [jwk_ec(evil, "es", "P-256", 32)]}).encode()
        cut.set_response(evil_body, 50)  # Content-Length 50 bytes larger than the body
        time.sleep(7)  # the 5 s refresh picks the truncated answer up
        assert h.check(token) == 200  # last good set kept, not the attacker's
        assert h.check(make_token("ES256", evil)) == 401  # attacker key never took over
    finally:
        cut.stop()


def test_hanging_key_server_does_not_delay_known_kid(make_harness: Callable[..., Harness]) -> None:
    h = make_harness(keys=[JWK_ES])
    assert h.ready()
    assert h.jwks is not None
    h.jwks.server.delay = 3.0  # longer than the 2 s fetch timeout
    token_ed = make_token("EdDSA", ED_PRIV)
    token_es = make_token("ES256", EC_PRIV)
    threading.Thread(target=lambda: h.check(token_ed), daemon=True).start()
    time.sleep(0.3)  # the kid-miss fetch is now in flight against the hanging server
    started = time.monotonic()
    assert h.check(token_es) == 200
    assert time.monotonic() - started < 1.0
    h.jwks.server.delay = 0.0


def test_all_algs_check_direct(tmp_path: Path) -> None:
    keystore = app.KeyStore("")  # fetcher deliberately not started
    store: dict[str, Any] = {}
    for jwk, kid in ((JWK_RSA, "rs"), (JWK_ES, "es"), (JWK_ED, "ed")):
        key = app.parse_jwk(jwk)
        assert key is not None, kid
        store[kid] = [(jwk, key)]
    keystore._store = store
    clock = tmp_path / "clock"
    clock.write_text(str(T))
    checker = app.Checker("iss", "aud", keystore, str(clock))
    keystore._last_success = time.monotonic()
    for alg, priv in PRIVS.items():
        token = make_token(alg, priv)
        assert checker.check(token, "view", "cam1") == (200, "alice"), alg


def test_freshness_rule_direct(tmp_path: Path) -> None:
    keystore = app.KeyStore("")  # fetcher deliberately not started
    keystore._store = {"es": [(JWK_ES, app.parse_jwk(JWK_ES))]}
    clock = tmp_path / "clock"
    clock.write_text(str(T))
    checker = app.Checker("iss", "aud", keystore, str(clock))
    token = make_token("ES256", EC_PRIV)
    keystore._last_success = time.monotonic()
    assert checker.check(token, "view", "cam1") == (200, "alice")
    assert checker.check(token, "view", "other") == (403, None)
    keystore._last_success = None
    assert checker.check(token, "view", "cam1") == (503, None)
    keystore._last_success = time.monotonic() - 25
    assert checker.check(token, "view", "cam1") == (503, None)


def test_key_parse_and_verify_roundtrip() -> None:
    for jwk, alg, priv in (
        (JWK_RSA, "RS256", RSA_PRIV),
        (JWK_ES, "ES256", EC_PRIV),
        (JWK_ED, "EdDSA", ED_PRIV),
    ):
        key = app.parse_jwk(jwk)
        assert key is not None, alg
        assert app.key_matches(key, alg), alg
        msg = b"header.payload"
        assert app.verify_signature(alg, key, msg, sign(alg, priv, msg)), alg


def test_b64url_canonical_only() -> None:
    assert app.b64url_decode("AA") == b"\x00"
    assert app.b64url_decode("AB") is None       # unused bits set
    assert app.b64url_decode("AA=") is None      # padded
    assert app.b64url_decode("") is None
    assert app.b64url_decode("A+B") is None      # not url-safe alphabet
    assert app.b64url_decode("A_B-CQ") == base64.urlsafe_b64decode("A_B-CQ==")


def test_strict_json() -> None:
    with pytest.raises(ValueError):
        app.strict_json(b'{"a":1,"a":2}')
    with pytest.raises(ValueError):
        app.strict_json(b'{"a":1,"b":{"c":1,"c":2}}')
    with pytest.raises(ValueError):
        app.strict_json(b'{"a":NaN}')
    with pytest.raises(ValueError):
        app.strict_json(b'{"a":Infinity}')
    with pytest.raises(ValueError):
        app.strict_json(b"\xef\xbb\xbf" + b'{"a":1}')     # BOM: plain json.loads strips it
    with pytest.raises(ValueError):
        app.strict_json('{"a":1}'.encode("utf-16"))       # not UTF-8 text
    with pytest.raises(ValueError):
        app.strict_json(b"[" * 2500)                      # deep nesting must not crash
    with pytest.raises(ValueError):
        app.strict_json(b'{"a":"\xff"}')                  # invalid UTF-8 byte
    assert app.strict_json(b'{"a":[1,{"b":2}]}') == {"a": [1, {"b": 2}]}


def test_claim_num() -> None:
    assert app.claim_num(5) == 5.0
    assert app.claim_num(1.5) == 1.5
    assert app.claim_num(True) is None
    assert app.claim_num("5") is None
    assert app.claim_num(-1) is None
    assert app.claim_num(float("inf")) is None
    assert app.claim_num(10**400) is None
