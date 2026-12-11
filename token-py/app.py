"""Token check service: strict JWS validation against a live JWKS, deny-by-default."""

from __future__ import annotations

import base64
import dataclasses
import json
import math
import os
import re
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa, utils
from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15

MAX_TOKEN_LEN = 8192
MAX_JWKS_BYTES = 256 * 1024
MAX_BODY_BYTES = 1 << 16
FETCH_TIMEOUT = 2.0
REFRESH_OK = 5.0
REFRESH_FAIL = 1.0
STALE_AFTER = 20.0
CLOCK_SKEW = 30
MAX_TTL = 3600
MISS_THROTTLE = 1.0
MISS_WAIT = 2.5
ALLOWED_ALGS = frozenset({"RS256", "ES256", "EdDSA"})
_B64_RE = re.compile(r"[A-Za-z0-9_-]+")
_CLOCK_RE = re.compile(r"[0-9]+")


class StrictJSONError(ValueError):
    """Duplicate name at any depth, or a non-finite number."""


def _no_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise StrictJSONError("duplicate name: " + key)
        out[key] = value
    return out


def _reject_constant(value: str) -> Any:
    raise StrictJSONError("non-finite number: " + value)


def strict_json(data: bytes) -> Any:
    """Parse JSON rejecting repeated names at any depth and NaN/Infinity.

    The bytes are decoded as strict UTF-8 by hand first: json.loads() given
    bytes sniffs BOMs and UTF-16/32 (a BOM-prefixed document parses as if the
    BOM were not there), but JSON text here is UTF-8 per RFC 8259 §8.1 with no
    BOM, so a leading U+FEFF or any non-UTF-8 byte must be refused.
    """
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise StrictJSONError("invalid UTF-8") from exc
    try:
        return json.loads(text, object_pairs_hook=_no_dup_pairs, parse_constant=_reject_constant)
    except RecursionError as exc:  # deeply nested input can exhaust the scanner stack
        raise StrictJSONError("too deeply nested") from exc


def b64url_decode(s: str) -> bytes | None:
    """Decode base64url only in the one canonical spelling: no padding, zeroed unused bits."""
    if not _B64_RE.fullmatch(s):
        return None
    try:
        raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except ValueError:
        return None
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != s:
        return None
    return raw


def parse_jwk(entry: dict[str, Any]) -> Any | None:
    """Parse one JWK into a public key, or None if it cannot be used."""
    kty = entry.get("kty")
    try:
        if kty == "RSA":
            n_raw = b64url_decode(entry["n"]) if isinstance(entry.get("n"), str) else None
            e_raw = b64url_decode(entry["e"]) if isinstance(entry.get("e"), str) else None
            if not n_raw or not e_raw:
                return None
            n = int.from_bytes(n_raw, "big")
            e = int.from_bytes(e_raw, "big")
            return rsa.RSAPublicNumbers(e, n).public_key()
        if kty == "EC":
            if entry.get("crv") != "P-256":
                return None
            x_raw = b64url_decode(entry["x"]) if isinstance(entry.get("x"), str) else None
            y_raw = b64url_decode(entry["y"]) if isinstance(entry.get("y"), str) else None
            if not x_raw or not y_raw:
                return None
            x = int.from_bytes(x_raw, "big")
            y = int.from_bytes(y_raw, "big")
            return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
        if kty == "OKP":
            if entry.get("crv") != "Ed25519":
                return None
            x_raw = b64url_decode(entry["x"]) if isinstance(entry.get("x"), str) else None
            if not x_raw or len(x_raw) != 32:
                return None
            return ed25519.Ed25519PublicKey.from_public_bytes(x_raw)
    except Exception:
        return None
    return None


def key_matches(key: Any, alg: str) -> bool:
    if alg == "RS256":
        return isinstance(key, rsa.RSAPublicKey) and key.key_size >= 2048
    if alg == "ES256":
        return isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1)
    if alg == "EdDSA":
        return isinstance(key, ed25519.Ed25519PublicKey)
    return False


def verify_signature(alg: str, key: Any, signing_input: bytes, sig: bytes) -> bool:
    try:
        if alg == "RS256":
            key.verify(sig, signing_input, PKCS1v15(), hashes.SHA256())
        elif alg == "ES256":
            if len(sig) != 64:
                return False
            r = int.from_bytes(sig[:32], "big")
            s = int.from_bytes(sig[32:], "big")
            key.verify(utils.encode_dss_signature(r, s), signing_input, ec.ECDSA(hashes.SHA256()))
        elif alg == "EdDSA":
            # cryptography >= 44: Ed25519 verify takes only (signature, data)
            key.verify(sig, signing_input)
        else:
            return False
        return True
    except Exception:
        return False


def claim_num(value: Any) -> float | None:
    """A JSON number, finite and >= 0, or None."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        num = float(value)
    except (ValueError, OverflowError):
        return None
    if not math.isfinite(num) or num < 0:
        return None
    return num


class KeyStore:
    """Live JWKS: fetch at start and every 5 s, 1 s retry on failure, kid-miss
    fetches at most 1/s in total, and checks for unknown kids wait for that fetch."""

    def __init__(self, url: str) -> None:
        self._url = url
        self._cond = threading.Condition()
        self._wake = False
        self._inflight = False
        self._store: dict[str, list[tuple[dict[str, Any], Any]]] = {}
        self._fetch_seq = 0
        self._last_success: float | None = None
        self._last_miss = 0.0
        self._next_due = 0.0

    def start(self) -> None:
        threading.Thread(target=self._loop, daemon=True, name="jwks-fetch").start()

    def ready(self) -> bool:
        with self._cond:
            return self._last_success is not None

    def fresh(self) -> bool:
        with self._cond:
            last = self._last_success
        return last is not None and (time.monotonic() - last) < STALE_AFTER

    def resolve(self, kid: str, alg: str) -> Any | None:
        with self._cond:
            key = self._lookup(kid, alg)
            if key is not None:
                return key
            if kid in self._store:
                return None  # present but unusable: duplicate or bad key
            seq = self._fetch_seq
            now = time.monotonic()
            if now - self._last_miss >= MISS_THROTTLE:
                self._last_miss = now
                self._wake = True
                self._cond.notify_all()
            elif not (self._inflight or self._wake):
                return None
            self._cond.wait_for(lambda: self._fetch_seq != seq, timeout=MISS_WAIT)
            return self._lookup(kid, alg)

    def _lookup(self, kid: str, alg: str) -> Any | None:
        entries = self._store.get(kid)
        if entries is None or len(entries) != 1:
            return None
        entry, key = entries[0]
        if key is None or not key_matches(key, alg):
            return None
        if entry.get("alg") not in (None, alg):
            return None
        if entry.get("use") not in (None, "sig"):
            return None
        return key

    def _loop(self) -> None:
        while True:
            with self._cond:
                timeout = max(0.0, self._next_due - time.monotonic())
                self._cond.wait_for(lambda: self._wake, timeout)
                if not self._wake and time.monotonic() < self._next_due:
                    continue
                self._wake = False
                self._inflight = True
            store = self._fetch()
            now = time.monotonic()
            with self._cond:
                self._inflight = False
                self._fetch_seq += 1
                if store is not None:
                    self._store = store
                    self._last_success = now
                    self._next_due = now + REFRESH_OK
                else:
                    self._next_due = now + REFRESH_FAIL
                self._cond.notify_all()

    def _fetch(self) -> dict[str, list[tuple[dict[str, Any], Any]]] | None:
        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req: Any, fp: Any, code: int, msg: str,
                                 headers: Any, newurl: str) -> Any:
                return None

        opener = urllib.request.build_opener(_NoRedirect)
        try:
            with opener.open(self._url, timeout=FETCH_TIMEOUT) as resp:
                if resp.getcode() != 200:
                    return None
                body = self._read_exact(resp)
        except Exception:
            return None
        if body is None:
            return None
        try:
            doc = json.loads(body)
        except ValueError:
            return None
        if not isinstance(doc, dict):
            return None
        keys = doc.get("keys")
        if not isinstance(keys, list):
            return None
        store: dict[str, list[tuple[dict[str, Any], Any]]] = {}
        for entry in keys:
            if not isinstance(entry, dict):
                continue
            kid = entry.get("kid")
            if not isinstance(kid, str) or not kid:
                continue
            store.setdefault(kid, []).append((entry, parse_jwk(entry)))
        return store

    @staticmethod
    def _read_exact(resp: Any) -> bytes | None:
        """Read a response body, refusing one whose length does not match the
        declared Content-Length: http.client.read() returns silently truncated
        data (no IncompleteRead) when the peer overstates the length and closes."""
        raw = resp.headers.get("Content-Length")
        want: int | None = None
        if raw is not None:
            try:
                want = int(raw.strip())
            except ValueError:
                return None
            if want < 0 or want > MAX_JWKS_BYTES:
                return None  # absent, malformed, or beyond 256 KB: not a valid key set
        data = bytearray()
        while len(data) <= MAX_JWKS_BYTES:
            chunk = resp.read(min(65536, MAX_JWKS_BYTES + 1 - len(data)))
            if not chunk:
                break
            data += chunk
        if want is not None and len(data) != want:
            return None  # truncated or longer than declared
        if len(data) > MAX_JWKS_BYTES:
            return None
        return bytes(data)


class Checker:
    def __init__(self, issuer: str, audience: str, keys: KeyStore, clock_file: str) -> None:
        self._issuer = issuer
        self._audience = audience
        self._keys = keys
        self._clock_file = clock_file

    def read_clock(self) -> int | None:
        try:
            with open(self._clock_file, "r", encoding="ascii", errors="strict") as fh:
                text = fh.read(64).strip()
        except (OSError, UnicodeDecodeError):
            return None
        if not _CLOCK_RE.fullmatch(text):
            return None
        return int(text)

    def check(self, token: str, action: str, camera: str) -> tuple[int, str | None]:
        now = self.read_clock()
        if now is None or not self._keys.fresh():
            return 503, None
        claims = self._verify(token, now)
        if claims is None:
            return 401, None
        for grant in claims["grants"]:
            if grant["action"] == action and grant["camera"] in (camera, "*"):
                return 200, claims["sub"]
        return 403, None

    def _verify(self, token: str, now: int) -> dict[str, Any] | None:
        if len(token) > MAX_TOKEN_LEN:
            return None
        parts = token.split(".")
        if len(parts) != 3:
            return None
        h_b64, p_b64, s_b64 = parts
        h_raw = b64url_decode(h_b64)
        p_raw = b64url_decode(p_b64)
        s_raw = b64url_decode(s_b64)
        if h_raw is None or p_raw is None or s_raw is None:
            return None
        try:
            header = strict_json(h_raw)
            payload = strict_json(p_raw)
        except ValueError:
            return None
        if not isinstance(header, dict) or not isinstance(payload, dict):
            return None
        if "crit" in header:
            return None
        alg = header.get("alg")
        if not isinstance(alg, str) or alg not in ALLOWED_ALGS:
            return None
        typ = header.get("typ")
        if not isinstance(typ, str) or typ.lower() != "at+jwt":
            return None
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            return None
        if not self._claims_ok(payload, now):
            return None
        key = self._keys.resolve(kid, alg)
        if key is None:
            return None
        signing_input = (h_b64 + "." + p_b64).encode("ascii")
        if not verify_signature(alg, key, signing_input, s_raw):
            return None
        return payload

    def _claims_ok(self, claims: dict[str, Any], now: int) -> bool:
        iss = claims.get("iss")
        if not isinstance(iss, str) or iss != self._issuer:
            return False
        aud = claims.get("aud")
        if isinstance(aud, str):
            if aud != self._audience:
                return False
        elif isinstance(aud, list):
            if not all(isinstance(item, str) for item in aud):
                return False
            if self._audience not in aud:
                return False
        else:
            return False
        sub = claims.get("sub")
        if not isinstance(sub, str) or not sub:
            return False
        exp = claim_num(claims.get("exp"))
        iat = claim_num(claims.get("iat"))
        if exp is None or iat is None:
            return False
        if exp > iat + MAX_TTL:
            return False
        now_f = float(now)
        if now_f >= exp + CLOCK_SKEW:
            return False
        if iat > now_f + CLOCK_SKEW:
            return False
        if "nbf" in claims:
            nbf = claim_num(claims["nbf"])
            if nbf is None:
                return False
            if now_f < nbf - CLOCK_SKEW:
                return False
        grants = claims.get("grants")
        if not isinstance(grants, list):
            return False
        for grant in grants:
            if not isinstance(grant, dict) or set(grant) != {"action", "camera"}:
                return False
            if not isinstance(grant["action"], str) or not isinstance(grant["camera"], str):
                return False
        return True


@dataclasses.dataclass(frozen=True)
class Env:
    port: int
    issuer: str
    audience: str
    jwks_url: str
    clock_file: str

    @staticmethod
    def from_env() -> "Env":
        try:
            port = int(os.environ.get("PORT", "8080"))
        except ValueError:
            port = 8080
        return Env(
            port=port,
            issuer=os.environ.get("ISSUER", ""),
            audience=os.environ.get("AUDIENCE", ""),
            jwks_url=os.environ.get("JWKS_URL", ""),
            clock_file=os.environ.get("CLOCK_FILE", ""),
        )


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 256

    service: "Service"


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 15
    _responded: bool = False

    def log_message(self, fmt: str, *args: Any) -> None:
        return None

    def log_request(self, code: Any = 0, size: Any = 0) -> None:
        return None

    def __getattr__(self, name: str) -> Any:
        if name.startswith("do_"):
            method = name[3:]
            return lambda: self._route(method)
        raise AttributeError(name)

    def do_POST(self) -> None:
        self._route("POST")

    def do_GET(self) -> None:
        self._route("GET")

    def do_PUT(self) -> None:
        self._route("PUT")

    def do_DELETE(self) -> None:
        self._route("DELETE")

    def do_HEAD(self) -> None:
        self._route("HEAD")

    def do_OPTIONS(self) -> None:
        self._route("OPTIONS")

    def do_PATCH(self) -> None:
        self._route("PATCH")

    def _route(self, method: str) -> None:
        try:
            self._dispatch(method)
        except Exception:
            self.close_connection = True
            if not self._responded:
                self._send(401, b"{}")

    def _dispatch(self, method: str) -> None:
        path = urllib.parse.urlsplit(self.path).path
        if path != "/check":
            self._drain_body()
            self._send(404, b"{}")
            return
        if method != "POST":
            self._drain_body()
            self._send(405, b"{}")
            return
        body = self._read_body()
        if body is None:
            self._send(400, b"{}")
            return
        try:
            request = strict_json(body)
        except ValueError:
            self._send(400, b"{}")
            return
        if not isinstance(request, dict) or set(request) != {"token", "action", "camera"}:
            self._send(400, b"{}")
            return
        if not all(isinstance(request[k], str) for k in ("token", "action", "camera")):
            self._send(400, b"{}")
            return
        status, sub = self.server.service.checker.check(
            request["token"], request["action"], request["camera"]
        )
        if status == 200 and sub is not None:
            self._send(200, json.dumps({"sub": sub}, ensure_ascii=False).encode("utf-8"))
        else:
            self._send(status, b"{}")

    def _content_length(self) -> int | None:
        raw = self.headers.get("Content-Length")
        if raw is None:
            return None
        try:
            size = int(raw)
        except ValueError:
            return -1
        return size

    def _read_body(self) -> bytes | None:
        size = self._content_length()
        if size is None or size < 0 or size > MAX_BODY_BYTES:
            self._drain_body()
            self.close_connection = True
            return None
        data = self.rfile.read(size)
        if len(data) != size:
            self.close_connection = True
            return None
        return data

    def _drain_body(self) -> None:
        size = self._content_length()
        if size is None or size < 0:
            return
        if size > MAX_BODY_BYTES:
            self.close_connection = True
            return
        remaining = size
        while remaining > 0:
            chunk = self.rfile.read(min(remaining, 65536))
            if not chunk:
                self.close_connection = True
                return
            remaining -= len(chunk)

    def _send(self, code: int, body: bytes) -> None:
        self._responded = True
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD" and body:
                self.wfile.write(body)
        except OSError:
            self.close_connection = True


class Service:
    def __init__(self, env: Env) -> None:
        self.env = env
        self.keystore = KeyStore(env.jwks_url)
        self.checker = Checker(env.issuer, env.audience, self.keystore, env.clock_file)

    def start_server(self, port: int | None = None) -> Server:
        server = Server(("127.0.0.1", self.env.port if port is None else port), Handler)
        server.service = self
        return server


def main() -> None:
    env = Env.from_env()
    service = Service(env)
    server = service.start_server()
    service.keystore.start()
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
