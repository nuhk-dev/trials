"""HTTP service that validates signed access tokens.

Run as ``python app.py`` with PORT, ISSUER, AUDIENCE, JWKS_URL and
CLOCK_FILE set in the environment.
"""

from __future__ import annotations

import base64
import binascii
import functools
import http.client
import json
import math
import os
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, NamedTuple
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, utils

_ALGS: tuple[str, ...] = ("RS256", "ES256", "EdDSA")
_MAX_TOKEN_CHARS: int = 8192
_MAX_BODY_BYTES: int = 1_048_576
_MAX_JWKS_BYTES: int = 256 * 1024
_MAX_CLOCK_BYTES: int = 1_000_000
_FETCH_TIMEOUT: float = 2.0
_FRESH_SECONDS: float = 20.0
_PERIODIC_SECONDS: float = 5.0
_RETRY_SECONDS: float = 1.0
_UNKNOWN_FETCH_INTERVAL: float = 1.0
_REQUEST_TIMEOUT: float = 10.0

_B64U_BYTES_RE = re.compile(rb"[A-Za-z0-9_-]*")
_B64U_STR_RE = re.compile(r"[A-Za-z0-9_-]*")
_CLOCK_RE = re.compile(rb"-?[0-9]+")


class _DuplicateName(ValueError):
    """A JSON object repeated a member name."""


class _ParsedToken(NamedTuple):
    payload: dict[str, Any]
    signing_input: bytes
    signature: bytes
    alg: str
    kid: str


# ---------------------------------------------------------------------------
# JSON and base64url


def _pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise _DuplicateName(key)
        obj[key] = value
    return obj


def _reject_constant(value: str) -> Any:
    raise ValueError("non-finite JSON number")


def _parse_json_object(raw: bytes) -> dict[str, Any] | None:
    try:
        obj: Any = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_pairs_hook,
            parse_constant=_reject_constant,
        )
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(obj, dict):
        return None
    return obj


def _b64u_canonical(part: bytes) -> bytes | None:
    """Decode a JWS part only if it is the unique canonical spelling."""
    if _B64U_BYTES_RE.fullmatch(part) is None:
        return None
    if len(part) % 4 == 1:
        return None
    padded = part + b"=" * ((4 - len(part) % 4) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded)
    except (binascii.Error, ValueError):
        return None
    if base64.urlsafe_b64encode(raw).rstrip(b"=") != part:
        return None
    return raw


def _b64u_field(value: Any) -> bytes | None:
    """Decode a base64url field from a JWK (unused bits are not policed)."""
    if not isinstance(value, str):
        return None
    if _B64U_STR_RE.fullmatch(value) is None:
        return None
    if len(value) % 4 == 1:
        return None
    padded = value + "=" * ((4 - len(value) % 4) % 4)
    try:
        return base64.urlsafe_b64decode(padded)
    except (binascii.Error, ValueError):
        return None


def _jwk_bytes(value: Any) -> bytes | None:
    return _b64u_field(value)


def _jwk_int(value: Any) -> int | None:
    raw = _b64u_field(value)
    if raw is None or len(raw) == 0:
        return None
    return int.from_bytes(raw, "big")


# ---------------------------------------------------------------------------
# Token parsing and claim checks


def _parse_token(token: str) -> _ParsedToken | None:
    if len(token) > _MAX_TOKEN_CHARS:
        return None
    try:
        raw = token.encode("utf-8")
    except UnicodeEncodeError:
        return None
    parts = raw.split(b".")
    if len(parts) != 3:
        return None
    header_raw = _b64u_canonical(parts[0])
    payload_raw = _b64u_canonical(parts[1])
    signature = _b64u_canonical(parts[2])
    if header_raw is None or payload_raw is None or signature is None:
        return None
    header = _parse_json_object(header_raw)
    payload = _parse_json_object(payload_raw)
    if header is None or payload is None:
        return None
    alg = header.get("alg")
    if not isinstance(alg, str) or alg not in _ALGS:
        return None
    typ = header.get("typ")
    if not isinstance(typ, str) or typ.lower() != "at+jwt":
        return None
    kid = header.get("kid")
    if not isinstance(kid, str) or kid == "":
        return None
    if "crit" in header:
        return None
    return _ParsedToken(
        payload=payload,
        signing_input=parts[0] + b"." + parts[1],
        signature=signature,
        alg=alg,
        kid=kid,
    )


def _is_time_number(value: Any) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return value >= 0
    if isinstance(value, float):
        return math.isfinite(value) and value >= 0
    return False


def _claims_valid(
    payload: dict[str, Any], issuer: str, audience: str, now: int
) -> bool:
    iss = payload.get("iss")
    if not isinstance(iss, str) or iss != issuer:
        return False

    aud = payload.get("aud")
    if isinstance(aud, str):
        if aud != audience:
            return False
    elif isinstance(aud, list):
        if not all(isinstance(item, str) for item in aud):
            return False
        if audience not in aud:
            return False
    else:
        return False

    sub = payload.get("sub")
    if not isinstance(sub, str) or sub == "":
        return False

    if "exp" not in payload or "iat" not in payload:
        return False
    exp = payload["exp"]
    iat = payload["iat"]
    if not _is_time_number(exp) or not _is_time_number(iat):
        return False
    if now >= exp + 30:
        return False
    if iat > now + 30:
        return False
    if exp > iat + 3600:
        return False

    if "nbf" in payload:
        nbf = payload["nbf"]
        if not _is_time_number(nbf):
            return False
        if now < nbf - 30:
            return False

    grants = payload.get("grants")
    if not isinstance(grants, list):
        return False
    for grant in grants:
        if not isinstance(grant, dict):
            return False
        if set(grant.keys()) != {"action", "camera"}:
            return False
        if not isinstance(grant.get("action"), str):
            return False
        if not isinstance(grant.get("camera"), str):
            return False
    return True


def _authorized(grants: list[Any], action: str, camera: str) -> bool:
    for grant in grants:
        if not isinstance(grant, dict):
            continue
        if grant.get("action") != action:
            continue
        grant_camera = grant.get("camera")
        if grant_camera == camera or grant_camera == "*":
            return True
    return False


# ---------------------------------------------------------------------------
# Clock


def _read_clock(path: str) -> int | None:
    try:
        with open(path, "rb") as handle:
            data = handle.read(_MAX_CLOCK_BYTES + 1)
    except OSError:
        return None
    if len(data) > _MAX_CLOCK_BYTES:
        return None
    text = data.strip()
    if _CLOCK_RE.fullmatch(text) is None:
        return None
    try:
        return int(text)
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# Signature verification


def _verify_signature(parsed: _ParsedToken, key: Any) -> bool:
    try:
        if parsed.alg == "RS256":
            key.verify(
                parsed.signature,
                parsed.signing_input,
                padding.PKCS1v15(),
                hashes.SHA256(),
            )
            return True
        if parsed.alg == "ES256":
            if len(parsed.signature) != 64:
                return False
            r = int.from_bytes(parsed.signature[:32], "big")
            s = int.from_bytes(parsed.signature[32:], "big")
            if r == 0 or s == 0:
                return False
            der = utils.encode_dss_signature(r, s)
            key.verify(der, parsed.signing_input, ec.ECDSA(hashes.SHA256()))
            return True
        if parsed.alg == "EdDSA":
            if len(parsed.signature) != 64:
                return False
            key.verify(parsed.signature, parsed.signing_input)
            return True
        return False
    except InvalidSignature:
        return False
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Key parsing


def _parse_jwk(entry: dict[str, Any], alg: str) -> Any | None:
    if "alg" in entry and entry.get("alg") != alg:
        return None
    if "use" in entry and entry.get("use") != "sig":
        return None
    kty = entry.get("kty")
    try:
        if alg == "RS256":
            if kty != "RSA":
                return None
            n = _jwk_int(entry.get("n"))
            e = _jwk_int(entry.get("e"))
            if n is None or e is None:
                return None
            if n.bit_length() < 2048:
                return None
            return rsa.RSAPublicNumbers(e, n).public_key()
        if alg == "ES256":
            if kty != "EC" or entry.get("crv") != "P-256":
                return None
            x_bytes = _jwk_bytes(entry.get("x"))
            y_bytes = _jwk_bytes(entry.get("y"))
            if x_bytes is None or y_bytes is None:
                return None
            if len(x_bytes) != 32 or len(y_bytes) != 32:
                return None
            point = ec.EllipticCurvePublicNumbers(
                int.from_bytes(x_bytes, "big"),
                int.from_bytes(y_bytes, "big"),
                ec.SECP256R1(),
            )
            return point.public_key()
        if alg == "EdDSA":
            if kty != "OKP" or entry.get("crv") != "Ed25519":
                return None
            x_bytes = _jwk_bytes(entry.get("x"))
            if x_bytes is None or len(x_bytes) != 32:
                return None
            return ed25519.Ed25519PublicKey.from_public_bytes(x_bytes)
    except Exception:
        return None
    return None


def _parse_jwks(
    data: bytes,
) -> tuple[dict[str, dict[str, Any]], frozenset[str]] | None:
    try:
        document: Any = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(document, dict):
        return None
    raw_keys = document.get("keys")
    if not isinstance(raw_keys, list):
        return None

    grouped: dict[str, list[dict[str, Any]]] = {}
    for item in raw_keys:
        if not isinstance(item, dict):
            continue
        kid = item.get("kid")
        if isinstance(kid, str) and kid != "":
            grouped.setdefault(kid, []).append(item)

    usable: dict[str, dict[str, Any]] = {}
    for kid, entries in grouped.items():
        if len(entries) != 1:
            continue
        entry = entries[0]
        per_alg: dict[str, Any] = {}
        for alg in _ALGS:
            key = _parse_jwk(entry, alg)
            if key is not None:
                per_alg[alg] = key
        if per_alg:
            usable[kid] = per_alg
    return usable, frozenset(grouped)


# ---------------------------------------------------------------------------
# Key store


class _KeyStore:
    def __init__(self, jwks_url: str) -> None:
        self._url = jwks_url
        self._cond = threading.Condition()
        self._keys: dict[str, dict[str, Any]] = {}
        self._known: frozenset[str] = frozenset()
        self._last_good: float | None = None
        self._fetch_seq = 0
        self._fetch_in_progress = False
        self._immediate = False
        self._last_fetch_start: float = -math.inf
        self._next_start: float = -math.inf

    def start(self) -> None:
        thread = threading.Thread(target=self._run, name="jwks", daemon=True)
        thread.start()

    def is_fresh(self, now: float) -> bool:
        with self._cond:
            last = self._last_good
            return last is not None and (now - last) < _FRESH_SECONDS

    def lookup(self, kid: str, alg: str) -> tuple[Any | None, bool]:
        with self._cond:
            known = kid in self._known
            by_alg = self._keys.get(kid)
            if by_alg is None:
                return None, known
            return by_alg.get(alg), known

    def request_fetch_and_wait(self) -> None:
        with self._cond:
            if self._fetch_in_progress:
                seq = self._fetch_seq
                self._cond.wait_for(lambda: self._fetch_seq != seq, timeout=2.5)
                return
            self._immediate = True
            self._cond.notify_all()
            seq = self._fetch_seq
            self._cond.wait_for(lambda: self._fetch_seq != seq, timeout=3.5)

    def _run(self) -> None:
        while True:
            try:
                with self._cond:
                    while True:
                        now = time.monotonic()
                        target = self._next_start
                        if self._immediate:
                            throttle = (
                                self._last_fetch_start + _UNKNOWN_FETCH_INTERVAL
                            )
                            if throttle < now:
                                throttle = now
                            if throttle < target:
                                target = throttle
                        if target <= now:
                            break
                        self._cond.wait(target - now)
                    self._immediate = False
                    self._fetch_in_progress = True
                    start = time.monotonic()
                    self._last_fetch_start = start

                result = self._fetch()
                finished = time.monotonic()

                with self._cond:
                    self._fetch_in_progress = False
                    if result is None:
                        self._next_start = start + _RETRY_SECONDS
                    else:
                        self._keys, self._known = result
                        self._last_good = finished
                        self._next_start = start + _PERIODIC_SECONDS
                    self._fetch_seq += 1
                    self._cond.notify_all()
            except Exception:
                with self._cond:
                    self._fetch_in_progress = False
                    self._next_start = time.monotonic() + _RETRY_SECONDS
                    self._fetch_seq += 1
                    self._cond.notify_all()
                time.sleep(_RETRY_SECONDS)

    def _fetch(
        self,
    ) -> tuple[dict[str, dict[str, Any]], frozenset[str]] | None:
        try:
            parsed = urlsplit(self._url)
            scheme = parsed.scheme.lower()
            host = parsed.hostname
            if scheme not in ("http", "https") or not host:
                return None
            port = parsed.port
            if port is None:
                port = 443 if scheme == "https" else 80
            target = parsed.path or "/"
            if parsed.query:
                target += "?" + parsed.query
            deadline = time.monotonic() + _FETCH_TIMEOUT

            if scheme == "https":
                connection: http.client.HTTPConnection = (
                    http.client.HTTPSConnection(
                        host, port, timeout=_FETCH_TIMEOUT
                    )
                )
            else:
                connection = http.client.HTTPConnection(
                    host, port, timeout=_FETCH_TIMEOUT
                )

            try:
                connection.request(
                    "GET",
                    target,
                    headers={
                        "Accept": "application/json",
                        "Connection": "close",
                    },
                )
                if connection.sock is not None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        return None
                    connection.sock.settimeout(remaining)

                response = connection.getresponse()
                if response.status != 200:
                    return None

                length_header = response.getheader("Content-Length")
                announced: int | None = None
                if length_header is not None:
                    stripped = length_header.strip()
                    if not stripped.isascii() or not stripped.isdigit():
                        return None
                    announced = int(stripped)
                    if announced > _MAX_JWKS_BYTES:
                        return None

                chunks: list[bytes] = []
                total = 0
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        return None
                    sock = connection.sock
                    if sock is not None:
                        try:
                            sock.settimeout(remaining)
                        except OSError:
                            return None
                    chunk = response.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > _MAX_JWKS_BYTES:
                        return None
                    chunks.append(chunk)
                # A body cut short of its announced length is a failed answer,
                # even if the bytes received happen to parse as JSON.
                if (
                    not response.chunked
                    and announced is not None
                    and total != announced
                ):
                    return None
                data = b"".join(chunks)
            finally:
                try:
                    connection.close()
                except Exception:
                    pass
            return _parse_jwks(data)
        except Exception:
            return None


# ---------------------------------------------------------------------------
# HTTP handler


class _Handler(BaseHTTPRequestHandler):
    protocol_version: str = "HTTP/1.1"
    timeout: float = _REQUEST_TIMEOUT
    server_version: str = "token-check/1"
    sys_version: str = ""

    def __init__(
        self,
        request: Any,
        client_address: Any,
        server: Any,
        *,
        store: _KeyStore,
        issuer: str,
        audience: str,
        clock_file: str,
    ) -> None:
        self._store: _KeyStore = store
        self._issuer: str = issuer
        self._audience: str = audience
        self._clock_file: str = clock_file
        super().__init__(request, client_address, server)

    def __getattr__(self, name: str) -> Any:
        if name.startswith("do_"):
            return self._handle_any
        raise AttributeError(name)

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(
        self,
        status: int,
        obj: dict[str, Any],
        *,
        allow: str | None = None,
    ) -> None:
        body = json.dumps(
            obj, ensure_ascii=True, separators=(",", ":")
        ).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if allow is not None:
            self.send_header("Allow", allow)
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _read_body(self) -> bytes | None:
        if self.headers.get("Transfer-Encoding") is not None:
            self.close_connection = True
            return None
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            self.close_connection = True
            return None
        try:
            length = int(raw_length.strip())
        except (AttributeError, ValueError):
            self.close_connection = True
            return None
        if length < 0 or length > _MAX_BODY_BYTES:
            self.close_connection = True
            return None
        try:
            data = self.rfile.read(length)
        except (OSError, ValueError):
            self.close_connection = True
            return None
        if len(data) != length:
            self.close_connection = True
            return None
        return data

    def _check(
        self, token: str, action: str, camera: str
    ) -> tuple[int, dict[str, Any]]:
        now = _read_clock(self._clock_file)
        if now is None:
            return 503, {}
        if not self._store.is_fresh(time.monotonic()):
            return 503, {}

        parsed = _parse_token(token)
        if parsed is None:
            return 401, {}
        if not _claims_valid(
            parsed.payload, self._issuer, self._audience, now
        ):
            return 401, {}

        key, known = self._store.lookup(parsed.kid, parsed.alg)
        if not known:
            self._store.request_fetch_and_wait()
            if not self._store.is_fresh(time.monotonic()):
                return 503, {}
            now = _read_clock(self._clock_file)
            if now is None:
                return 503, {}
            if not _claims_valid(
                parsed.payload, self._issuer, self._audience, now
            ):
                return 401, {}
            key, known = self._store.lookup(parsed.kid, parsed.alg)

        if key is None:
            return 401, {}
        if not _verify_signature(parsed, key):
            return 401, {}

        grants = parsed.payload["grants"]
        if not _authorized(grants, action, camera):
            return 403, {}
        return 200, {"sub": parsed.payload["sub"]}

    def _handle_any(self) -> None:
        try:
            if self.path != "/check":
                self.close_connection = True
                self._send_json(404, {})
                return
            if self.command != "POST":
                self.close_connection = True
                self._send_json(405, {}, allow="POST")
                return

            body = self._read_body()
            if body is None:
                self.close_connection = True
                self._send_json(400, {})
                return

            request = _parse_json_object(body)
            if request is None:
                self._send_json(400, {})
                return
            if set(request.keys()) != {"token", "action", "camera"}:
                self._send_json(400, {})
                return
            token = request["token"]
            action = request["action"]
            camera = request["camera"]
            if (
                not isinstance(token, str)
                or not isinstance(action, str)
                or not isinstance(camera, str)
            ):
                self._send_json(400, {})
                return

            try:
                status, payload = self._check(token, action, camera)
            except Exception:
                status, payload = 503, {}
            self._send_json(status, payload)
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        except Exception:
            self.close_connection = True
            try:
                self._send_json(400, {})
            except Exception:
                pass


class _Server(ThreadingHTTPServer):
    daemon_threads: bool = True
    allow_reuse_address: bool = True
    request_queue_size: int = 128

    def handle_error(self, request: Any, client_address: Any) -> None:
        return


def main() -> None:
    port_text = os.environ.get("PORT")
    issuer = os.environ.get("ISSUER")
    audience = os.environ.get("AUDIENCE")
    jwks_url = os.environ.get("JWKS_URL")
    clock_file = os.environ.get("CLOCK_FILE")
    if (
        port_text is None
        or issuer is None
        or audience is None
        or jwks_url is None
        or clock_file is None
    ):
        raise SystemExit("missing environment variable")

    port = int(port_text)
    store = _KeyStore(jwks_url)
    handler = functools.partial(
        _Handler,
        store=store,
        issuer=issuer,
        audience=audience,
        clock_file=clock_file,
    )
    server = _Server(("127.0.0.1", port), handler)
    store.start()
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
