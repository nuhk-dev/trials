"""Token check service.

A small HTTP service that verifies signed access tokens against a remote JWKS.
"""

from __future__ import annotations

import base64
import binascii
import http.client
import json
import math
import os
import re
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, cast
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

MAX_TOKEN_CHARS = 8192
MAX_BODY_BYTES = 1024 * 1024
MAX_JWKS_BYTES = 256 * 1024
FETCH_TIMEOUT_SECONDS = 2.0
PERIODIC_FETCH_SECONDS = 5.0
RETRY_SECONDS = 1.0
UNKNOWN_FETCH_SECONDS = 1.0
STALE_SECONDS = 20.0
CLOCK_SKEW_SECONDS = 30
MAX_TOKEN_LIFETIME_SECONDS = 3600
ALLOWED_ALGORITHMS = frozenset({"RS256", "ES256", "EdDSA"})

_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]*$")
_CLOCK_RE = re.compile(r"^[+-]?[0-9]+$")
_CONTENT_LENGTH_RE = re.compile(r"^[0-9]+$")


class _DuplicateName(ValueError):
    """Raised when a JSON object repeats a member name."""


def _reject_constant(value: str) -> None:
    raise ValueError("non-finite JSON number")


def _parse_float(value: str) -> float:
    result = float(value)
    if not math.isfinite(result):
        raise ValueError("non-finite JSON number")
    return result


def _object_no_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateName(key)
        result[key] = value
    return result


def _contains_surrogate(value: object) -> bool:
    if isinstance(value, str):
        return any(0xD800 <= ord(character) <= 0xDFFF for character in value)
    if isinstance(value, list):
        return any(_contains_surrogate(item) for item in value)
    if isinstance(value, dict):
        return any(
            _contains_surrogate(key) or _contains_surrogate(item)
            for key, item in value.items()
        )
    return False


def _parse_json_object(data: bytes) -> dict[str, object] | None:
    try:
        text = data.decode("utf-8")
        value = json.loads(
            text,
            object_pairs_hook=_object_no_duplicates,
            parse_constant=_reject_constant,
            parse_float=_parse_float,
        )
        if not isinstance(value, dict):
            return None
        if _contains_surrogate(value):
            return None
        return value
    except (UnicodeDecodeError, ValueError, RecursionError, TypeError):
        return None


def _b64url_decode(segment: str) -> bytes | None:
    if _B64URL_RE.fullmatch(segment) is None:
        return None
    padding_length = (-len(segment)) % 4
    try:
        raw = base64.urlsafe_b64decode(segment + ("=" * padding_length))
    except (ValueError, binascii.Error):
        return None
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != segment:
        return None
    return raw


@dataclass(frozen=True)
class ParsedJWS:
    header: dict[str, object]
    payload: dict[str, object]
    signing_input: bytes
    signature: bytes


@dataclass(frozen=True)
class VerificationKey:
    kid: str
    kty: str
    declared_alg: str | None
    public_key: rsa.RSAPublicKey | ec.EllipticCurvePublicKey | ed25519.Ed25519PublicKey


@dataclass(frozen=True)
class KeySet:
    keys: dict[str, VerificationKey]
    kids: frozenset[str]


@dataclass(frozen=True)
class Config:
    issuer: str
    audience: str
    clock_file: str
    key_manager: KeyManager


def _parse_jws(token: str) -> ParsedJWS | None:
    if len(token) > MAX_TOKEN_CHARS:
        return None
    parts = token.split(".")
    if len(parts) != 3:
        return None
    header_raw = _b64url_decode(parts[0])
    payload_raw = _b64url_decode(parts[1])
    signature = _b64url_decode(parts[2])
    if header_raw is None or payload_raw is None or signature is None:
        return None
    header = _parse_json_object(header_raw)
    payload = _parse_json_object(payload_raw)
    if header is None or payload is None:
        return None
    signing_input = (parts[0] + "." + parts[1]).encode("ascii")
    return ParsedJWS(header, payload, signing_input, signature)


def _header_alg_kid(header: dict[str, object]) -> tuple[str, str] | None:
    alg = header.get("alg")
    typ = header.get("typ")
    kid = header.get("kid")
    if not isinstance(alg, str) or alg not in ALLOWED_ALGORITHMS:
        return None
    if not isinstance(typ, str) or typ.casefold() != "at+jwt":
        return None
    if not isinstance(kid, str) or kid == "":
        return None
    if "crit" in header:
        return None
    return alg, kid


def _jwk_bytes(value: object) -> bytes | None:
    if not isinstance(value, str):
        return None
    return _b64url_decode(value)


def _parse_jwk(obj: dict[str, object], kid: str) -> VerificationKey | None:
    if "use" in obj and obj.get("use") != "sig":
        return None

    declared_alg: str | None = None
    if "alg" in obj:
        alg_value = obj.get("alg")
        if not isinstance(alg_value, str) or alg_value not in ALLOWED_ALGORITHMS:
            return None
        declared_alg = alg_value

    kty = obj.get("kty")
    if not isinstance(kty, str):
        return None

    if kty == "RSA":
        n_raw = _jwk_bytes(obj.get("n"))
        e_raw = _jwk_bytes(obj.get("e"))
        if n_raw is None or e_raw is None or not n_raw or not e_raw:
            return None
        modulus = int.from_bytes(n_raw, "big")
        exponent = int.from_bytes(e_raw, "big")
        if modulus.bit_length() < 2048 or modulus % 2 == 0:
            return None
        if exponent < 3 or exponent % 2 == 0:
            return None
        public_key = rsa.RSAPublicNumbers(exponent, modulus).public_key()
        return VerificationKey(kid, kty, declared_alg, public_key)

    if kty == "EC":
        if obj.get("crv") != "P-256":
            return None
        x_raw = _jwk_bytes(obj.get("x"))
        y_raw = _jwk_bytes(obj.get("y"))
        if x_raw is None or y_raw is None:
            return None
        if len(x_raw) != 32 or len(y_raw) != 32:
            return None
        point = b"\x04" + x_raw + y_raw
        public_key = ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256R1(), point
        )
        return VerificationKey(kid, kty, declared_alg, public_key)

    if kty == "OKP":
        if obj.get("crv") != "Ed25519":
            return None
        x_raw = _jwk_bytes(obj.get("x"))
        if x_raw is None or len(x_raw) != 32:
            return None
        public_key = ed25519.Ed25519PublicKey.from_public_bytes(x_raw)
        return VerificationKey(kid, kty, declared_alg, public_key)

    return None


def _parse_jwks(raw: bytes) -> KeySet | None:
    if len(raw) > MAX_JWKS_BYTES:
        return None
    try:
        text = raw.decode("utf-8")
        document: object = json.loads(
            text,
            parse_constant=_reject_constant,
            parse_float=_parse_float,
        )
    except (UnicodeDecodeError, ValueError, RecursionError, TypeError):
        return None
    if not isinstance(document, dict):
        return None
    keys_value = document.get("keys")
    if not isinstance(keys_value, list):
        return None

    grouped: dict[str, list[dict[str, object]]] = {}
    for item in keys_value:
        if not isinstance(item, dict):
            continue
        kid_value = item.get("kid")
        if not isinstance(kid_value, str) or kid_value == "":
            continue
        grouped.setdefault(kid_value, []).append(item)

    usable: dict[str, VerificationKey] = {}
    for kid, items in grouped.items():
        if len(items) != 1:
            continue
        try:
            parsed = _parse_jwk(items[0], kid)
        except Exception:
            parsed = None
        if parsed is not None:
            usable[kid] = parsed
    return KeySet(usable, frozenset(grouped.keys()))


def _verify_signature(
    key: VerificationKey,
    alg: str,
    signing_input: bytes,
    signature: bytes,
) -> bool:
    if key.declared_alg is not None and key.declared_alg != alg:
        return False
    try:
        if alg == "RS256":
            if key.kty != "RSA":
                return False
            public_key = cast(rsa.RSAPublicKey, key.public_key)
            public_key.verify(
                signature,
                signing_input,
                padding.PKCS1v15(),
                hashes.SHA256(),
            )
            return True
        if alg == "ES256":
            if key.kty != "EC" or len(signature) != 64:
                return False
            r_value = int.from_bytes(signature[:32], "big")
            s_value = int.from_bytes(signature[32:], "big")
            der_signature = encode_dss_signature(r_value, s_value)
            public_key = cast(ec.EllipticCurvePublicKey, key.public_key)
            public_key.verify(
                der_signature,
                signing_input,
                ec.ECDSA(hashes.SHA256()),
            )
            return True
        if alg == "EdDSA":
            if key.kty != "OKP":
                return False
            public_key = cast(ed25519.Ed25519PublicKey, key.public_key)
            public_key.verify(signature, signing_input)
            return True
        return False
    except (InvalidSignature, ValueError, TypeError):
        return False
    except Exception:
        return False


def _nonnegative_number(value: object) -> int | float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, float):
        if not math.isfinite(value) or value < 0:
            return None
        return value
    return None


def _valid_time_claims(payload: dict[str, object], now: int) -> bool:
    exp = _nonnegative_number(payload.get("exp"))
    iat = _nonnegative_number(payload.get("iat"))
    if exp is None or iat is None:
        return False
    if "nbf" in payload:
        nbf = _nonnegative_number(payload.get("nbf"))
        if nbf is None:
            return False
    else:
        nbf = None

    if now >= exp + CLOCK_SKEW_SECONDS:
        return False
    if nbf is not None and now < nbf - CLOCK_SKEW_SECONDS:
        return False
    if iat > now + CLOCK_SKEW_SECONDS:
        return False
    if exp > iat + MAX_TOKEN_LIFETIME_SECONDS:
        return False
    return True


def _claims_valid(
    payload: dict[str, object],
    issuer: str,
    audience: str,
    now: int,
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

    if not _valid_time_claims(payload, now):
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


def _read_clock(path: str) -> int | None:
    try:
        with open(path, "rb") as handle:
            raw = handle.read(4097)
            if len(raw) > 4096 or handle.read(1):
                return None
    except OSError:
        return None
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    text = text.strip()
    if _CLOCK_RE.fullmatch(text) is None:
        return None
    try:
        return int(text, 10)
    except ValueError:
        return None


def _evaluate_token(
    token: str,
    action: str,
    camera: str,
    config: Config,
    now: int,
) -> tuple[int, str | None]:
    parsed = _parse_jws(token)
    if parsed is None:
        return 401, None
    header_info = _header_alg_kid(parsed.header)
    if header_info is None:
        return 401, None
    alg, kid = header_info

    key = config.key_manager.lookup(kid)
    if key is None:
        return 401, None
    if not _verify_signature(key, alg, parsed.signing_input, parsed.signature):
        return 401, None

    payload = parsed.payload
    if not _claims_valid(payload, config.issuer, config.audience, now):
        return 401, None
    sub = cast(str, payload["sub"])
    grants = cast(list[dict[str, object]], payload["grants"])
    for grant in grants:
        if grant["action"] == action and (
            grant["camera"] == camera or grant["camera"] == "*"
        ):
            return 200, sub
    return 403, None


def _check_request(
    config: Config,
    token: str,
    action: str,
    camera: str,
) -> tuple[int, dict[str, object]]:
    now = _read_clock(config.clock_file)
    if now is None:
        return 503, {}
    if not config.key_manager.is_fresh():
        return 503, {}

    status, sub = _evaluate_token(token, action, camera, config, now)
    if not config.key_manager.is_fresh():
        return 503, {}
    if status == 200 and sub is not None:
        return 200, {"sub": sub}
    return status, {}


def _fetch_jwks(url: str) -> KeySet | None:
    try:
        parsed_url = urlsplit(url)
        if parsed_url.scheme != "http" or not parsed_url.hostname:
            return None
        port_value = parsed_url.port
        port = 80 if port_value is None else port_value
        path = parsed_url.path or "/"
        if parsed_url.query:
            path = path + "?" + parsed_url.query
        deadline = time.monotonic() + FETCH_TIMEOUT_SECONDS
        connection = http.client.HTTPConnection(
            parsed_url.hostname,
            port,
            timeout=FETCH_TIMEOUT_SECONDS,
        )
        try:
            connection.request(
                "GET",
                path,
                headers={
                    "Host": parsed_url.netloc,
                    "Accept": "application/json",
                    "Connection": "close",
                    "User-Agent": "token-check/1.0",
                },
            )
            if connection.sock is None:
                return None
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                return None
            connection.sock.settimeout(remaining)
            response = connection.getresponse()
            if response.status != 200:
                return None

            content_length_header = response.getheader("Content-Length")
            expected_length: int | None = None
            if content_length_header is not None:
                content_length_header = content_length_header.strip()
                if _CONTENT_LENGTH_RE.fullmatch(content_length_header) is None:
                    return None
                expected_length = int(content_length_header, 10)
                if expected_length > MAX_JWKS_BYTES:
                    return None

            chunks: list[bytes] = []
            total = 0
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    return None
                if connection.sock is not None:
                    connection.sock.settimeout(remaining)
                chunk = response.read1(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_JWKS_BYTES:
                    return None
                chunks.append(chunk)
            if expected_length is not None and total != expected_length:
                return None
            return _parse_jwks(b"".join(chunks))
        finally:
            connection.close()
    except Exception:
        return None


class KeyManager:
    def __init__(self, url: str) -> None:
        self._url: str = url
        self._condition: threading.Condition = threading.Condition()
        self._keyset: KeySet = KeySet({}, frozenset())
        self._last_good: float | None = None
        self._generation: int = 0
        self._fetch_in_progress: bool = False
        self._pending_fetch: bool = False
        self._last_unknown_trigger: float = float("-inf")
        self._next_periodic: float = time.monotonic()
        self._stopped: bool = False
        self._thread: threading.Thread = threading.Thread(
            target=self._run,
            name="jwks-fetch",
            daemon=True,
        )

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        with self._condition:
            self._stopped = True
            self._condition.notify_all()
        self._thread.join(timeout=2.0)

    def is_fresh(self) -> bool:
        with self._condition:
            last_good = self._last_good
        if last_good is None:
            return False
        return time.monotonic() - last_good < STALE_SECONDS

    def lookup(self, kid: str) -> VerificationKey | None:
        with self._condition:
            keyset = self._keyset
        key = keyset.keys.get(kid)
        if key is not None:
            return key
        if kid in keyset.kids:
            return None
        self._request_unknown_fetch()
        with self._condition:
            keyset = self._keyset
        return keyset.keys.get(kid)

    def _request_unknown_fetch(self) -> None:
        with self._condition:
            now = time.monotonic()
            if now - self._last_unknown_trigger >= UNKNOWN_FETCH_SECONDS:
                self._last_unknown_trigger = now
                if not self._fetch_in_progress and not self._pending_fetch:
                    self._pending_fetch = True
                    self._condition.notify_all()
                wait_generation = self._generation
            elif self._fetch_in_progress or self._pending_fetch:
                wait_generation = self._generation
            else:
                return

            deadline = time.monotonic() + 3.0
            while self._generation == wait_generation and not self._stopped:
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    break
                self._condition.wait(remaining)

    def _run(self) -> None:
        while True:
            with self._condition:
                while True:
                    if self._stopped:
                        return
                    now = time.monotonic()
                    if self._pending_fetch or now >= self._next_periodic:
                        break
                    self._condition.wait(self._next_periodic - now)
                self._pending_fetch = False
                self._fetch_in_progress = True
                started = time.monotonic()

            keyset = _fetch_jwks(self._url)
            finished = time.monotonic()

            with self._condition:
                if keyset is not None:
                    self._keyset = keyset
                    self._last_good = finished
                    self._next_periodic = max(
                        finished,
                        started + PERIODIC_FETCH_SECONDS,
                    )
                else:
                    self._next_periodic = finished + RETRY_SECONDS
                self._fetch_in_progress = False
                self._generation += 1
                self._condition.notify_all()


def _parse_request_body(data: bytes) -> tuple[str, str, str] | None:
    value = _parse_json_object(data)
    if value is None:
        return None
    if set(value.keys()) != {"token", "action", "camera"}:
        return None
    token = value.get("token")
    action = value.get("action")
    camera = value.get("camera")
    if (
        not isinstance(token, str)
        or not isinstance(action, str)
        or not isinstance(camera, str)
    ):
        return None
    return token, action, camera


class CheckHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "token-check"
    sys_version = ""
    timeout = 10.0
    disable_nagle_algorithm = True

    def log_message(self, format: str, *args: object) -> None:
        return

    def __getattr__(self, name: str) -> Any:
        if name.startswith("do_"):
            return self._other_method
        raise AttributeError(name)

    def do_POST(self) -> None:
        if self._request_path() != "/check":
            self.close_connection = True
            self._send_json(404, {})
            return
        body = self._read_body()
        if body is None:
            self.close_connection = True
            self._send_json(400, {})
            return
        request = _parse_request_body(body)
        if request is None:
            self._send_json(400, {})
            return
        token, action, camera = request
        config = cast(Config, cast(AppServer, self.server).config)
        status, payload = _check_request(config, token, action, camera)
        self._send_json(status, payload)

    def _other_method(self) -> None:
        self.close_connection = True
        if self._request_path() == "/check":
            self._send_json(405, {}, allow_post=True)
        else:
            self._send_json(404, {})

    def _request_path(self) -> str:
        try:
            return urlsplit(self.path).path
        except ValueError:
            return ""

    def _read_body(self) -> bytes | None:
        transfer_encodings = self.headers.get_all("Transfer-Encoding", [])
        if transfer_encodings:
            return None
        lengths = self.headers.get_all("Content-Length", [])
        if lengths is None or len(lengths) != 1:
            return None
        length_text = lengths[0].strip()
        if _CONTENT_LENGTH_RE.fullmatch(length_text) is None:
            return None
        length = int(length_text, 10)
        if length > MAX_BODY_BYTES:
            return None
        try:
            data = self.rfile.read(length)
        except (OSError, TimeoutError):
            return None
        if len(data) != length:
            return None
        return data

    def _send_json(
        self,
        status: int,
        payload: dict[str, object],
        allow_post: bool = False,
    ) -> None:
        body = json.dumps(
            payload,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if allow_post:
            self.send_header("Allow", "POST")
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                self.close_connection = True


class AppServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128
    block_on_close = False

    config: Config

    def __init__(
        self,
        server_address: tuple[str, int],
        handler: type[BaseHTTPRequestHandler],
        config: Config,
    ) -> None:
        super().__init__(server_address, handler)
        self.config = config


def main() -> None:
    port = int(os.environ["PORT"], 10)
    issuer = os.environ["ISSUER"]
    audience = os.environ["AUDIENCE"]
    jwks_url = os.environ["JWKS_URL"]
    clock_file = os.environ["CLOCK_FILE"]

    key_manager = KeyManager(jwks_url)
    config = Config(issuer, audience, clock_file, key_manager)
    server = AppServer(("127.0.0.1", port), CheckHandler, config)
    key_manager.start()
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        key_manager.stop()


if __name__ == "__main__":
    main()
