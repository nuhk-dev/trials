"""Shared test helpers: key generation, raw token building, a fake JWKS server,
and an app server wired to it."""

from __future__ import annotations

import base64
import json
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Iterator, Optional

import http.client

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

import app

ISSUER = "iss-1"
AUDIENCE = "aud-1"


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_int(n: int) -> str:
    return b64u(n.to_bytes((n.bit_length() + 7) // 8, "big"))


def rsa_jwk(key: rsa.RSAPrivateKey, kid: str, **extra: Any) -> dict[str, Any]:
    pub = key.public_key().public_numbers()
    d: dict[str, Any] = {"kty": "RSA", "kid": kid, "n": b64u_int(pub.n), "e": b64u_int(pub.e)}
    d.update(extra)
    return d


def ec_jwk(key: ec.EllipticCurvePrivateKey, kid: str, **extra: Any) -> dict[str, Any]:
    pub = key.public_key().public_numbers()
    bits = key.curve.key_size
    crv = {256: "P-256", 384: "P-384", 521: "P-521"}[bits]
    ln = (bits + 7) // 8
    d: dict[str, Any] = {
        "kty": "EC", "kid": kid, "crv": crv,
        "x": b64u(pub.x.to_bytes(ln, "big")), "y": b64u(pub.y.to_bytes(ln, "big")),
    }
    d.update(extra)
    return d


def okp_jwk(key: ed25519.Ed25519PrivateKey, kid: str, **extra: Any) -> dict[str, Any]:
    raw = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    d: dict[str, Any] = {"kty": "OKP", "kid": kid, "crv": "Ed25519", "x": b64u(raw)}
    d.update(extra)
    return d


def es256_signer(priv: ec.EllipticCurvePrivateKey) -> Callable[[bytes], bytes]:
    def sign(msg: bytes) -> bytes:
        der = priv.sign(msg, ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der)
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return sign


def rs256_signer(priv: rsa.RSAPrivateKey) -> Callable[[bytes], bytes]:
    def sign(msg: bytes) -> bytes:
        return priv.sign(msg, padding.PKCS1v15(), hashes.SHA256())
    return sign


def ed_signer(priv: ed25519.Ed25519PrivateKey) -> Callable[[bytes], bytes]:
    def sign(msg: bytes) -> bytes:
        return priv.sign(msg)
    return sign


def token_raw(header: bytes, payload: bytes, signer: Callable[[bytes], bytes]) -> str:
    hb = b64u(header)
    pb = b64u(payload)
    sig = signer(f"{hb}.{pb}".encode("ascii"))
    return f"{hb}.{pb}.{b64u(sig)}"


def token_es256(priv: ec.EllipticCurvePrivateKey, header: dict[str, Any],
                payload: dict[str, Any]) -> str:
    return token_raw(json.dumps(header).encode("utf-8"),
                     json.dumps(payload).encode("utf-8"), es256_signer(priv))


def token_ec(priv: ec.EllipticCurvePrivateKey, header: dict[str, Any],
             payload: dict[str, Any]) -> str:
    """ECDSA over SHA-256 with raw r||s padded to the curve size (works for any curve)."""
    byte_len = (priv.curve.key_size + 7) // 8

    def sign(msg: bytes) -> bytes:
        der = priv.sign(msg, ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der)
        return r.to_bytes(byte_len, "big") + s.to_bytes(byte_len, "big")
    return token_raw(json.dumps(header).encode("utf-8"),
                     json.dumps(payload).encode("utf-8"), sign)


def token_rs256(priv: rsa.RSAPrivateKey, header: dict[str, Any],
                payload: dict[str, Any]) -> str:
    return token_raw(json.dumps(header).encode("utf-8"),
                     json.dumps(payload).encode("utf-8"), rs256_signer(priv))


def token_eddsa(priv: ed25519.Ed25519PrivateKey, header: dict[str, Any],
                payload: dict[str, Any]) -> str:
    return token_raw(json.dumps(header).encode("utf-8"),
                     json.dumps(payload).encode("utf-8"), ed_signer(priv))


def hdr(kid: str = "k1", alg: str = "ES256", typ: str = "at+jwt") -> dict[str, Any]:
    return {"alg": alg, "typ": typ, "kid": kid}


def pl(clock: int, **over: Any) -> dict[str, Any]:
    p: dict[str, Any] = {
        "iss": ISSUER, "aud": AUDIENCE, "sub": "user-1",
        "iat": clock, "exp": clock + 300,
        "grants": [{"action": "view", "camera": "cam1"}],
    }
    p.update(over)
    return p


class JwksState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.keys: list[dict[str, Any]] = []
        self.status: int = 200
        self.delay: float = 0.0
        self.body: Optional[bytes] = None
        self.count: int = 0
        self.port: int = 0
        self.hang: bool = False   # accept the connection, never answer
        self.drip: float = 0.0    # seconds per byte sent


class _JwksHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:
        return None

    def do_GET(self) -> None:
        st: JwksState = self.server.state  # type: ignore[attr-defined]
        with st.lock:
            st.count += 1
            status, delay, body, keys = st.status, st.delay, st.body, list(st.keys)
            hang, drip = st.hang, st.drip
        data = body if body is not None else json.dumps({"keys": keys}).encode("utf-8")
        if hang:
            while True:  # answer nothing, ever
                time.sleep(0.5)
        if delay:
            time.sleep(delay)
        if drip > 0.0:
            raw = (
                f"HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\n"
                f"Content-Length: {len(data)}\r\nConnection: close\r\n\r\n"
            ).encode("ascii") + data
            self.close_connection = True
            try:
                for i in range(len(raw)):
                    self.connection.sendall(raw[i:i + 1])
                    time.sleep(drip)
            except OSError:
                pass
            return
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@dataclass
class ServeInfo:
    port: int
    server: ThreadingHTTPServer
    manager: app.JwksManager
    jwks: JwksState
    clock_path: str


def start_fake_jwks() -> tuple[JwksState, ThreadingHTTPServer]:
    st = JwksState()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _JwksHandler)
    srv.daemon_threads = True
    srv.state = st  # type: ignore[attr-defined]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    st.port = srv.server_address[1]
    return st, srv


def make_app_server(st: JwksState, clock: str, url: Optional[str] = None,
                    refresh: float = 1.0, kid_min: float = 0.2,
                    stale_after: float = 3.0, http_timeout: float = 0.8,
                    retry: float = 0.2) -> ServeInfo:
    if url is None:
        url = f"http://127.0.0.1:{st.port}/jwks.json"
    mgr = app.JwksManager(url, refresh=refresh, retry=retry,
                          kid_min_interval=kid_min,
                          stale_after=stale_after, http_timeout=http_timeout)
    cfg = app.Config(issuer=ISSUER, audience=AUDIENCE, clock_file=clock)
    srv = app.create_server(cfg, mgr, port=0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return ServeInfo(port=srv.server_address[1], server=srv, manager=mgr, jwks=st,
                     clock_path=clock)


def stop_app_server(info: ServeInfo) -> None:
    info.server.shutdown()
    info.server.server_close()
    info.manager.stop()


def use_keys(info: ServeInfo, keys: list[dict[str, Any]],
             fresh: bool = True) -> None:
    """Publish a key set on the fake server and make it live at once."""
    with info.jwks.lock:
        info.jwks.keys = keys
    if fresh:
        info.manager.refresh_now()
        assert info.manager.wait_good(timeout=3.0)


def post(info: ServeInfo, body: Any, path: str = "/check",
         method: str = "POST") -> tuple[int, dict[str, Any]]:
    data = body if isinstance(body, str) else json.dumps(body)
    conn = http.client.HTTPConnection("127.0.0.1", info.port, timeout=15)
    try:
        conn.request(method, path, body=data,
                     headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8")
        status = resp.status
    finally:
        conn.close()
    try:
        doc = json.loads(raw)
    except ValueError:
        doc = {}
    return status, doc


def check_token(info: ServeInfo, token: str, action: str = "view",
                camera: str = "cam1") -> tuple[int, dict[str, Any]]:
    return post(info, {"token": token, "action": action, "camera": camera})


def clock_file(tmp_path: Path, value: str) -> str:
    p = tmp_path / "clock"
    p.write_text(value)
    return str(p)


@pytest.fixture(scope="session")
def keys() -> SimpleNamespace:
    return SimpleNamespace(
        rsa=rsa.generate_private_key(public_exponent=65537, key_size=2048),
        rsa_small=rsa.generate_private_key(public_exponent=65537, key_size=1024),
        ec=ec.generate_private_key(ec.SECP256R1()),
        ec2=ec.generate_private_key(ec.SECP256R1()),
        ec384=ec.generate_private_key(ec.SECP384R1()),
        ed=ed25519.Ed25519PrivateKey.generate(),
    )


@pytest.fixture
def jwks_server() -> Iterator[tuple[JwksState, ThreadingHTTPServer]]:
    st, srv = start_fake_jwks()
    yield st, srv
    srv.shutdown()
    srv.server_close()


@pytest.fixture
def clock(tmp_path: Path) -> str:
    p = tmp_path / "clock"
    p.write_text(str(int(time.time())))
    return str(p)


@pytest.fixture
def serve(jwks_server: tuple[JwksState, ThreadingHTTPServer],
          clock: str) -> Iterator[ServeInfo]:
    st, _ = jwks_server
    info = make_app_server(st, clock)
    assert info.manager.wait_good(timeout=5.0), "JWKS server never answered"
    yield info
    stop_app_server(info)
