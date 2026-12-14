"""Token check service.

POST /check {token, action, camera} -> 200 {"sub": ...} | 401 {} | 403 {} | 503 {}.
A body that is not that is 400; any other path 404; any other method 405.
When anything is wrong or unclear the answer is no.
"""

from __future__ import annotations

import base64
import binascii
import http.client
import io
import json
import math
import os
import re
import socket
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Optional, Union
from urllib.parse import urlparse

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

MAX_TOKEN_CHARS: int = 8192
MAX_JWKS_BYTES: int = 262144
MAX_BODY_BYTES: int = 65536
# Integers: claim numbers are compared in int arithmetic so that huge JSON
# integers (hundreds of digits) never touch float conversion.
CLOCK_SKEW_SECONDS: int = 30
MAX_LIFETIME_SECONDS: int = 3600
ALLOWED_ALGS: tuple[str, ...] = ("RS256", "ES256", "EdDSA")
REQUIRED_BODY_KEYS: frozenset[str] = frozenset({"token", "action", "camera"})
GRANT_KEYS: frozenset[str] = frozenset({"action", "camera"})

_B64_CHARS = re.compile(r"\A[A-Za-z0-9_-]+\Z")
_CLOCK_INT = re.compile(r"\A[+-]?[0-9]+\Z")


class StrictJSONError(ValueError):
    """Raised for JSON that breaks the strict token rules."""


def _b64url_decode_canonical(seg: str) -> Optional[bytes]:
    """Decode one base64url segment: no padding, allowed alphabet only,
    and the one canonical spelling (unused bits zero)."""
    if not _B64_CHARS.match(seg):
        return None
    try:
        raw = base64.urlsafe_b64decode(seg + "=" * ((-len(seg)) % 4))
    except (binascii.Error, ValueError):
        return None
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != seg:
        return None
    return raw


def _reject_constant(_name: str) -> Any:
    raise StrictJSONError("non-finite JSON constant")


def _no_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [k for k, _ in pairs]
    if len(set(keys)) != len(keys):
        raise StrictJSONError("repeated name")
    return dict(pairs)


def parse_strict_json_object(data: bytes) -> Optional[dict[str, Any]]:
    """UTF-8 JSON object with no name repeated at any depth, no NaN/Infinity."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    try:
        obj = json.loads(text, object_pairs_hook=_no_dup_pairs,
                         parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        return None
    if not isinstance(obj, dict):
        return None
    return obj


def read_clock_int(path: str) -> Optional[int]:
    """The clock file holds the current Unix time in whole seconds."""
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return None
    try:
        text = data.decode("utf-8").strip()
    except UnicodeDecodeError:
        return None
    if not _CLOCK_INT.match(text):
        return None
    try:
        return int(text)
    except ValueError:
        return None


@dataclass(frozen=True)
class Config:
    issuer: str
    audience: str
    clock_file: str


@dataclass(frozen=True)
class JwkEntry:
    alg: str                # JWS alg this key's kind can serve: RS256/ES256/EdDSA
    verify_key: Any         # cryptography public key
    key_alg: Optional[str]  # the key's own "alg" member, if it states one


def _jwk_bytes(value: Any) -> Optional[bytes]:
    if not isinstance(value, str):
        return None
    return _b64url_decode_canonical(value)


def _jwk_int(value: Any) -> Optional[int]:
    raw = _jwk_bytes(value)
    if raw is None:
        return None
    return int.from_bytes(raw, "big")


def verify_signature(alg: str, key: Any, signing_input: bytes,
                     signature: bytes) -> bool:
    """Signature over the signing input, under this key, for this alg."""
    try:
        if alg == "RS256":
            key.verify(signature, signing_input, padding.PKCS1v15(),
                       hashes.SHA256())
        elif alg == "ES256":
            if len(signature) != 64:
                return False
            r = int.from_bytes(signature[:32], "big")
            s = int.from_bytes(signature[32:], "big")
            key.verify(encode_dss_signature(r, s), signing_input,
                       ec.ECDSA(hashes.SHA256()))
        elif alg == "EdDSA":
            key.verify(signature, signing_input)
        else:
            return False
    except Exception:
        return False
    return True


class KidState:
    """All keys published for one kid. Published immutable."""

    __slots__ = ("entries", "poisoned")

    def __init__(self) -> None:
        self.entries: list[JwkEntry] = []
        self.poisoned: bool = False  # two parsed keys share this kid: unusable


def parse_jwk_item(item: dict[str, Any]) -> Optional[JwkEntry]:
    """Parse one JWK into a usable entry, or None if it breaks the rules."""
    use = item.get("use")
    if use is not None and use != "sig":
        return None
    key_alg_member = item.get("alg")
    if key_alg_member is not None and not isinstance(key_alg_member, str):
        return None
    kty = item.get("kty")
    key_alg: str
    try:
        if kty == "RSA":
            n = _jwk_int(item.get("n"))
            e = _jwk_int(item.get("e"))
            if n is None or e is None:
                return None
            if n.bit_length() < 2048:
                return None
            key = rsa.RSAPublicNumbers(e, n).public_key()
            key_alg = "RS256"
        elif kty == "EC":
            if item.get("crv") != "P-256":
                return None
            x_raw = _jwk_bytes(item.get("x"))
            y_raw = _jwk_bytes(item.get("y"))
            if x_raw is None or y_raw is None:
                return None
            if len(x_raw) > 32 or len(y_raw) > 32:
                return None
            x = int.from_bytes(x_raw, "big")
            y = int.from_bytes(y_raw, "big")
            key = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
            key_alg = "ES256"
        elif kty == "OKP":
            if item.get("crv") != "Ed25519":
                return None
            x = _jwk_bytes(item.get("x"))
            if x is None or len(x) != 32:
                return None
            key = ed25519.Ed25519PublicKey.from_public_bytes(x)
            key_alg = "EdDSA"
        else:
            return None
    except Exception:
        return None
    return JwkEntry(alg=key_alg, verify_key=key, key_alg=key_alg_member)


def parse_jwks_doc(doc: Any) -> Optional[dict[str, KidState]]:
    """Parse a JSON Web Key Set into per-kid state; None if it is not a key set."""
    if not isinstance(doc, dict):
        return None
    raw = doc.get("keys")
    if not isinstance(raw, list):
        return None
    out: dict[str, KidState] = {}
    for item in raw:
        if not isinstance(item, dict):
            continue
        kid = item.get("kid")
        if not isinstance(kid, str) or not kid:
            continue
        state = out.get(kid)
        if state is None:
            state = KidState()
            out[kid] = state
        entry = parse_jwk_item(item)
        if entry is None:
            continue
        state.entries.append(entry)
    for state in out.values():
        if len(state.entries) >= 2:
            state.poisoned = True
    return out


class _BufferedSocket:
    """Feed an already-received HTTP response buffer to http.client's
    response parser (it only speaks to objects with makefile())."""

    def __init__(self, data: bytes) -> None:
        self._data = data

    def makefile(self, mode: str = "rb", bufsize: int = -1) -> io.BytesIO:
        return io.BytesIO(self._data)


def _chunked_complete(data: bytes) -> bool:
    """True when a transfer-encoded chunk stream (RFC 9112 §7.1) is complete:
    the zero-size terminator chunk is fully present."""
    pos = 0
    while True:
        nl = data.find(b"\r\n", pos)
        if nl < 0:
            return False
        try:
            size = int(data[pos:nl].split(b";")[0].strip(), 16)
        except ValueError:
            return True  # malformed: stop reading; the parse will fail
        if size == 0:
            return True  # terminator chunk header seen
        end = nl + 2 + size + 2
        if len(data) < end:
            return False
        pos = end


class JwksManager:
    """Fetches and keeps the signing key set, per the rules: fetch at start,
    every 5 s (1 s after a failure), unknown kids trigger an immediate fetch
    (at most one per second), 20 s without a good fetch means unavailable."""

    def __init__(self, url: str, refresh: float = 5.0, retry: float = 1.0,
                 kid_min_interval: float = 1.0, stale_after: float = 20.0,
                 http_timeout: float = 2.0, max_bytes: int = MAX_JWKS_BYTES,
                 start: bool = True) -> None:
        self._url = url
        self._refresh = refresh
        self._retry = retry
        self._kid_min = kid_min_interval
        self._stale_after = stale_after
        self._http_timeout = http_timeout
        self._max_bytes = max_bytes
        self._cv = threading.Condition()
        self._keys: dict[str, KidState] = {}
        self._last_good: Optional[float] = None
        self._gen = 0
        self._next_due = 0.0
        self._urgent = False
        self._last_urgent = 0.0
        self._stop = threading.Event()
        if start:
            threading.Thread(target=self._loop, name="jwks-refresh", daemon=True).start()

    def stale(self) -> bool:
        """True when there has been no good fetch within stale_after seconds."""
        with self._cv:
            last = self._last_good
        return last is None or (time.monotonic() - last) > self._stale_after

    def state_for(self, kid: str) -> Optional[KidState]:
        with self._cv:
            return self._keys.get(kid)

    def ensure_kid(self, kid: str, max_wait: float = 3.0) -> bool:
        """If kid is unknown, trigger an immediate fetch and wait for it.
        Returns True when the kid is in the current set."""
        with self._cv:
            if kid in self._keys:
                return True
            my_gen = self._gen
            self._urgent = True
            self._cv.notify_all()
            deadline = time.monotonic() + max_wait
            while (self._gen == my_gen
                   and self._last_good is not None
                   and (time.monotonic() - self._last_good) <= self._stale_after
                   and time.monotonic() < deadline):
                self._cv.wait(0.25)
            return kid in self._keys

    def set_keys_from_doc(self, doc: Any) -> bool:
        """Install a parsed key set (used by tests and as the fetch sink)."""
        keys = parse_jwks_doc(doc)
        if keys is None:
            return False
        with self._cv:
            self._keys = keys
            self._last_good = time.monotonic()
            self._gen += 1
            self._next_due = time.monotonic() + self._refresh
            self._cv.notify_all()
        return True

    def refresh_now(self) -> None:
        with self._cv:
            self._next_due = 0.0
            self._cv.notify_all()

    def wait_good(self, timeout: float = 2.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if not self.stale():
                return True
            time.sleep(0.02)
        return not self.stale()

    def stop(self) -> None:
        self._stop.set()
        with self._cv:
            self._cv.notify_all()

    def _loop(self) -> None:
        while not self._stop.is_set():
            with self._cv:
                while True:
                    if self._stop.is_set():
                        return
                    now = time.monotonic()
                    if self._urgent and (now - self._last_urgent) >= self._kid_min:
                        self._urgent = False
                        self._last_urgent = now
                        break
                    if now >= self._next_due:
                        break
                    wake = self._next_due
                    if self._urgent:
                        wake = min(wake, self._last_urgent + self._kid_min)
                    self._cv.wait(max(0.05, wake - now))
            keys = self._fetch()
            with self._cv:
                self._gen += 1
                if keys is not None:
                    self._keys = keys
                    self._last_good = time.monotonic()
                    self._next_due = time.monotonic() + self._refresh
                else:
                    self._next_due = time.monotonic() + self._retry
                self._cv.notify_all()

    def _message_state(self, buf: bytearray) -> str:
        """'complete' when a whole HTTP response (body framing included) is in
        buf, 'over' when the body exceeds the cap, else 'reading'. Framing is
        checked so a keep-alive server that has answered fully is not waited
        on; a body that never completes hits the wall-clock deadline."""
        idx = buf.find(b"\r\n\r\n")
        if idx < 0:
            return "over" if len(buf) > self._max_bytes + 8192 else "reading"
        try:
            headers = http.client.parse_headers(io.BytesIO(bytes(buf[:idx + 4])))
        except Exception:
            return "complete"  # unparseable: stop reading, the parse fails
        if len(buf) > self._max_bytes + idx + 4:
            return "over"
        if "chunked" in headers.get("Transfer-Encoding", "").lower():
            return ("complete" if _chunked_complete(bytes(buf[idx + 4:]))
                    else "reading")
        raw_len = headers.get("Content-Length")
        if raw_len is not None:
            try:
                need = int(raw_len)
            except ValueError:
                return "complete"
            return "complete" if len(buf) >= idx + 4 + need else "reading"
        return "reading"  # no length: the body runs to EOF

    def _fetch(self) -> Optional[dict[str, KidState]]:
        """One fetch, fully bounded: connect, headers and body together get
        http_timeout seconds of wall clock, no redirects, at most max_bytes.
        A per-operation socket timeout (requests' float) never fires against
        a server dribbling bytes; the deadline here shrinks every recv, so a
        slow or hanging key server can never tie up this thread for long.
        Response parsing is stdlib http.client. Any failure is None."""
        parsed = urlparse(self._url)
        if parsed.scheme != "http" or not parsed.hostname:
            return None
        host = parsed.hostname
        port = parsed.port or 80
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Accept: application/json\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        deadline = time.monotonic() + self._http_timeout
        buf = bytearray()
        try:
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                return None
            with socket.create_connection((host, port),
                                          timeout=remaining) as sock:
                sock.sendall(request)
                while True:
                    state = self._message_state(buf)
                    if state == "complete":
                        break
                    if state == "over":
                        return None
                    remaining = deadline - time.monotonic()
                    if remaining <= 0.0:
                        return None  # no complete answer within the timeout
                    sock.settimeout(remaining)
                    chunk = sock.recv(65536)
                    if not chunk:
                        break  # EOF
                    buf += chunk
        except OSError:
            return None
        if not buf:
            return None
        try:
            resp = http.client.HTTPResponse(_BufferedSocket(bytes(buf)))
            resp.begin()
            if resp.status != 200:
                return None
            body = resp.read()
        except Exception:
            return None
        if len(body) > self._max_bytes:
            return None
        try:
            doc = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None
        return parse_jwks_doc(doc)


def _num(value: Any) -> Optional[Union[int, float]]:
    """A JSON number, finite, 0 or more. Integers stay integers: a 400-digit
    int must not be converted to float (that raises OverflowError), the int
    comparisons below are exact."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, float):
        if math.isinf(value) or math.isnan(value) or value < 0:
            return None
        return value
    return None


def decide(cfg: Config, jwks: JwksManager, token: str, action: str,
           camera: str) -> tuple[int, dict[str, str]]:
    """Full check: (status, json body)."""
    now = read_clock_int(cfg.clock_file)
    if now is None:
        return 503, {}
    # Fail closed on keys first: with no good fetch within stale_after
    # (or ever) every check is 503, even for a garbage token.
    if jwks.stale():
        return 503, {}
    if len(token) > MAX_TOKEN_CHARS:
        return 401, {}
    parts = token.split(".")
    if len(parts) != 3:
        return 401, {}
    header_bytes = _b64url_decode_canonical(parts[0])
    payload_bytes = _b64url_decode_canonical(parts[1])
    signature = _b64url_decode_canonical(parts[2])
    if header_bytes is None or payload_bytes is None or signature is None:
        return 401, {}
    header = parse_strict_json_object(header_bytes)
    payload = parse_strict_json_object(payload_bytes)
    if header is None or payload is None:
        return 401, {}
    if "crit" in header:
        return 401, {}
    alg = header.get("alg")
    if alg not in ALLOWED_ALGS:
        return 401, {}
    typ = header.get("typ")
    if not isinstance(typ, str) or typ.lower() != "at+jwt":
        return 401, {}
    kid = header.get("kid")
    if not isinstance(kid, str) or not kid:
        return 401, {}
    if jwks.stale():
        return 503, {}
    jwks.ensure_kid(kid)
    if jwks.stale():
        return 503, {}
    state = jwks.state_for(kid)
    entries: list[JwkEntry] = [] if state is None or state.poisoned else list(state.entries)
    signing_input = (parts[0] + "." + parts[1]).encode("ascii")
    verified = False
    for entry in entries:
        if entry.alg != alg:
            continue
        if entry.key_alg is not None and entry.key_alg != alg:
            continue
        if verify_signature(alg, entry.verify_key, signing_input, signature):
            verified = True
            break
    if not verified:
        return 401, {}

    iss = payload.get("iss")
    if not isinstance(iss, str) or iss != cfg.issuer:
        return 401, {}
    aud = payload.get("aud")
    if isinstance(aud, str):
        if aud != cfg.audience:
            return 401, {}
    elif isinstance(aud, list):
        # a list of strings only; any non-string element makes it invalid
        if not all(isinstance(x, str) for x in aud):
            return 401, {}
        if cfg.audience not in aud:
            return 401, {}
    else:
        return 401, {}
    sub = payload.get("sub")
    if not isinstance(sub, str) or not sub:
        return 401, {}

    exp = _num(payload.get("exp"))
    iat = _num(payload.get("iat"))
    if exp is None or iat is None:
        return 401, {}
    if "nbf" in payload:
        nbf = _num(payload["nbf"])
        if nbf is None:
            return 401, {}
        if now < nbf - CLOCK_SKEW_SECONDS:
            return 401, {}
    if exp > iat + MAX_LIFETIME_SECONDS:
        return 401, {}
    if now >= exp + CLOCK_SKEW_SECONDS:
        return 401, {}
    if iat > now + CLOCK_SKEW_SECONDS:
        return 401, {}

    grants = payload.get("grants")
    if not isinstance(grants, list):
        return 401, {}
    for grant in grants:
        if not isinstance(grant, dict) or set(grant.keys()) != GRANT_KEYS:
            return 401, {}
        if not isinstance(grant.get("action"), str) or not isinstance(grant.get("camera"), str):
            return 401, {}
    for grant in grants:
        if grant["action"] == action and (grant["camera"] == camera or grant["camera"] == "*"):
            return 200, {"sub": sub}
    return 403, {}


def make_handler(cfg: Config, jwks: JwksManager) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 60.0
        server_version = "tok-check/1.0"

        def log_message(self, fmt: str, *args: Any) -> None:
            return None

        def _send(self, code: int, obj: dict[str, str]) -> None:
            data = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        def _read_body(self) -> Optional[bytes]:
            """Return the full body, or None after sending 400 (and closing)."""
            if (self.headers.get("Transfer-Encoding") or "identity").lower() != "identity":
                self._send(400, {})
                self.close_connection = True
                return None
            raw = self.headers.get("Content-Length")
            if raw is None:
                return b""
            try:
                n = int(raw)
            except ValueError:
                self._send(400, {})
                self.close_connection = True
                return None
            if n < 0 or n > MAX_BODY_BYTES:
                self._send(400, {})
                self.close_connection = True
                return None
            try:
                data = self.rfile.read(n)
            except Exception:
                self.close_connection = True
                return None
            if len(data) != n:
                self.close_connection = True
                return None
            return data

        def _not_post(self) -> None:
            """Any method other than POST: the path decides 404 vs 405."""
            body = self._read_body()
            if body is None:
                return
            if urlparse(self.path).path == "/check":
                self._send(405, {})
            else:
                self._send(404, {})

        def do_GET(self) -> None:
            self._not_post()

        do_HEAD = do_GET
        do_PUT = do_GET
        do_DELETE = do_GET
        do_PATCH = do_GET
        do_OPTIONS = do_GET

        def __getattr__(self, name: str) -> Callable[[], None]:
            if name.startswith("do_"):
                return self._not_post
            raise AttributeError(name)

        def do_POST(self) -> None:
            body = self._read_body()
            if body is None:
                return
            if urlparse(self.path).path != "/check":
                self._send(404, {})
                return
            try:
                doc = json.loads(body)
            except (ValueError, UnicodeDecodeError):
                self._send(400, {})
                return
            if not isinstance(doc, dict) or set(doc.keys()) != REQUIRED_BODY_KEYS:
                self._send(400, {})
                return
            token = doc["token"]
            act = doc["action"]
            cam = doc["camera"]
            if not (isinstance(token, str) and isinstance(act, str) and isinstance(cam, str)):
                self._send(400, {})
                return
            try:
                code, out = decide(cfg, jwks, token, act, cam)
            except Exception:
                # never answer with a dead connection: an unexplained token
                # is a no (and the service keeps running)
                code, out = 401, {}
            self._send(code, out)

    return Handler


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    # default is 5: 30 simultaneous clients overflow the accept queue and
    # the kernel drops SYNs, retransmitting ~1 s later (a ~1 s check stall)
    request_queue_size = 256


def create_server(cfg: Config, jwks: JwksManager, host: str = "127.0.0.1",
                  port: int = 0) -> ThreadingHTTPServer:
    return _Server((host, port), make_handler(cfg, jwks))


def main() -> None:
    cfg = Config(
        issuer=os.environ.get("ISSUER", ""),
        audience=os.environ.get("AUDIENCE", ""),
        clock_file=os.environ.get("CLOCK_FILE", ""),
    )
    jwks = JwksManager(os.environ.get("JWKS_URL", ""))
    try:
        port = int(os.environ.get("PORT", "8080"))
    except ValueError:
        port = 8080
    httpd = create_server(cfg, jwks, port=port)
    print(f"listening on 127.0.0.1:{port}", flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
