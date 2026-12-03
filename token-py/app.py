"""Token check service: verifies signed access tokens against a remote JWKS."""

from __future__ import annotations

import asyncio
import base64
import json
import math
import os
import re
import time
from dataclasses import dataclass
from fractions import Fraction
from typing import Any, Final

import aiohttp
from aiohttp import web
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

MAX_TOKEN_LEN: Final[int] = 8192
MAX_BODY: Final[int] = 64 * 1024
MAX_JWKS: Final[int] = 256 * 1024
FETCH_TIMEOUT: Final[float] = 2.0
REFRESH_OK: Final[float] = 5.0
REFRESH_FAIL: Final[float] = 1.0
UNKNOWN_KID_GAP: Final[float] = 1.0
UNKNOWN_KID_MAX_WAIT: Final[float] = 5.0
STALE_AFTER: Final[float] = 20.0
SKEW: Final[int] = 30
MAX_LIFETIME: Final[int] = 3600
ALGS: Final[frozenset[str]] = frozenset({"RS256", "ES256", "EdDSA"})

_B64_RE: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9_-]*")
_CLOCK_RE: Final[re.Pattern[str]] = re.compile(r"\s*([0-9]{1,30})\s*")


# ---------------------------------------------------------------- JSON helpers


class _JsonReject(ValueError):
    pass


class _Invalid:
    """Marker for a JSON value that broke the strict rules (lenient parsing)."""


_INVALID: Final[_Invalid] = _Invalid()


def _strict_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise _JsonReject("duplicate name")
        out[k] = v
    return out


def _strict_const(_s: str) -> Any:
    raise _JsonReject("non-finite constant")


def _lenient_pairs(pairs: list[tuple[str, Any]]) -> Any:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            return _INVALID
        out[k] = v
    return out


def _lenient_const(_s: str) -> Any:
    return _INVALID


def _has_surrogate(s: str) -> bool:
    for ch in s:
        if 0xD800 <= ord(ch) <= 0xDFFF:
            return True
    return False


def _clean(v: Any) -> bool:
    """True if no string (key or value) anywhere contains a lone surrogate."""
    if isinstance(v, str):
        return not _has_surrogate(v)
    if isinstance(v, dict):
        for k, x in v.items():
            if _has_surrogate(k) or not _clean(x):
                return False
        return True
    if isinstance(v, list):
        return all(_clean(x) for x in v)
    return True


def strict_json(data: bytes) -> Any:
    """Parse UTF-8 JSON, refusing duplicate names, NaN/Infinity and lone surrogates."""
    text = data.decode("utf-8")
    val = json.loads(text, object_pairs_hook=_strict_pairs, parse_constant=_strict_const)
    if not _clean(val):
        raise _JsonReject("surrogate")
    return val


def b64url_strict(s: str) -> bytes | None:
    """Decode unpadded base64url, only accepting the single canonical spelling."""
    if _B64_RE.fullmatch(s) is None or len(s) % 4 == 1:
        return None
    try:
        raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except Exception:
        return None
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != s:
        return None
    return raw


def _is_num(v: Any) -> bool:
    if isinstance(v, bool):
        return False
    if isinstance(v, int):
        return v >= 0
    if isinstance(v, float):
        return math.isfinite(v) and v >= 0
    return False


# ---------------------------------------------------------------- keys

PublicKey = rsa.RSAPublicKey | ec.EllipticCurvePublicKey | Ed25519PublicKey


@dataclass(frozen=True, slots=True)
class KeyEntry:
    kind: str  # the only alg this key can serve
    key: PublicKey
    stated_alg: str | None
    sig_len: int


def _b64_key_field(obj: dict[str, Any], name: str) -> bytes | None:
    v = obj.get(name)
    if not isinstance(v, str) or v == "":
        return None
    return b64url_strict(v.rstrip("="))


def parse_jwk(obj: Any) -> KeyEntry | None:
    try:
        if not isinstance(obj, dict):
            return None
        if "use" in obj and obj["use"] != "sig":
            return None
        stated: str | None = None
        if "alg" in obj:
            a = obj["alg"]
            if not isinstance(a, str):
                return None
            stated = a
        kty = obj.get("kty")
        if kty == "RSA":
            n_b = _b64_key_field(obj, "n")
            e_b = _b64_key_field(obj, "e")
            if n_b is None or e_b is None:
                return None
            n = int.from_bytes(n_b, "big")
            e = int.from_bytes(e_b, "big")
            if n.bit_length() < 2048 or e < 3 or e % 2 == 0:
                return None
            rkey = rsa.RSAPublicNumbers(e, n).public_key()
            return KeyEntry("RS256", rkey, stated, (n.bit_length() + 7) // 8)
        if kty == "EC":
            if obj.get("crv") != "P-256":
                return None
            x_b = _b64_key_field(obj, "x")
            y_b = _b64_key_field(obj, "y")
            if x_b is None or y_b is None or len(x_b) != 32 or len(y_b) != 32:
                return None
            ekey = ec.EllipticCurvePublicNumbers(
                int.from_bytes(x_b, "big"), int.from_bytes(y_b, "big"), ec.SECP256R1()
            ).public_key()
            return KeyEntry("ES256", ekey, stated, 64)
        if kty == "OKP":
            if obj.get("crv") != "Ed25519":
                return None
            x_b = _b64_key_field(obj, "x")
            if x_b is None or len(x_b) != 32:
                return None
            okey = Ed25519PublicKey.from_public_bytes(x_b)
            return KeyEntry("EdDSA", okey, stated, 64)
        return None
    except Exception:
        return None


def parse_jwks(data: bytes) -> dict[str, KeyEntry | None] | None:
    """Parse a key set. None means the set as a whole is invalid.

    A kid mapped to None is present in the set but unusable.
    """
    try:
        doc = json.loads(
            data.decode("utf-8"), object_pairs_hook=_lenient_pairs, parse_constant=_lenient_const
        )
    except Exception:
        return None
    if not isinstance(doc, dict):
        return None
    keys = doc.get("keys")
    if not isinstance(keys, list):
        return None
    counts: dict[str, int] = {}
    entries: dict[str, KeyEntry | None] = {}
    for item in keys:
        if not isinstance(item, dict):
            continue
        kid = item.get("kid")
        if not isinstance(kid, str) or kid == "":
            continue
        counts[kid] = counts.get(kid, 0) + 1
        entries[kid] = parse_jwk(item)
    for kid, c in counts.items():
        if c > 1:
            entries[kid] = None
    return entries


def verify_signature(entry: KeyEntry, alg: str, data: bytes, sig: bytes) -> bool:
    if entry.kind != alg:
        return False
    if entry.stated_alg is not None and entry.stated_alg != alg:
        return False
    if len(sig) != entry.sig_len:
        return False
    key = entry.key
    try:
        if alg == "RS256":
            if not isinstance(key, rsa.RSAPublicKey):
                return False
            key.verify(sig, data, padding.PKCS1v15(), hashes.SHA256())
            return True
        if alg == "ES256":
            if not isinstance(key, ec.EllipticCurvePublicKey):
                return False
            r = int.from_bytes(sig[:32], "big")
            s = int.from_bytes(sig[32:], "big")
            if r == 0 or s == 0:
                return False
            key.verify(encode_dss_signature(r, s), data, ec.ECDSA(hashes.SHA256()))
            return True
        if alg == "EdDSA":
            if not isinstance(key, Ed25519PublicKey):
                return False
            key.verify(sig, data)
            return True
    except Exception:
        return False
    return False


class KeyStore:
    def __init__(self, url: str) -> None:
        self.url: str = url
        self.keys: dict[str, KeyEntry | None] = {}
        self.last_good: float | None = None
        self.session: aiohttp.ClientSession | None = None
        self._inflight: asyncio.Task[bool] | None = None
        self._inflight_start: float = 0.0
        self._last_unknown_fetch: float = -math.inf

    def is_stale(self) -> bool:
        lg = self.last_good
        return lg is None or time.monotonic() - lg >= STALE_AFTER

    async def _do_fetch(self) -> bool:
        session = self.session
        if session is None:
            return False
        try:
            buf = bytearray()
            async with asyncio.timeout(FETCH_TIMEOUT):
                async with session.get(self.url, allow_redirects=False) as resp:
                    if resp.status != 200:
                        return False
                    async for chunk in resp.content.iter_chunked(65536):
                        buf += chunk
                        if len(buf) > MAX_JWKS:
                            return False
            keys = parse_jwks(bytes(buf))
            if keys is None:
                return False
            self.keys = keys
            self.last_good = time.monotonic()
            return True
        except Exception:
            return False

    def _shared_fetch(self) -> asyncio.Task[bool]:
        t = self._inflight
        if t is None or t.done():
            self._inflight_start = time.monotonic()
            t = asyncio.create_task(self._do_fetch())
            self._inflight = t
        return t

    async def run(self) -> None:
        while True:
            start = time.monotonic()
            try:
                ok = await asyncio.shield(self._shared_fetch())
            except asyncio.CancelledError:
                raise
            except Exception:
                ok = False
            interval = REFRESH_OK if ok else REFRESH_FAIL
            delay = start + interval - time.monotonic()
            if delay > 0:
                await asyncio.sleep(delay)

    async def _await_kid(self, kid: str, arrival: float) -> bool:
        while True:
            if kid in self.keys:
                return True
            t = self._inflight
            if t is not None and not t.done():
                started = self._inflight_start
                await asyncio.shield(t)
                if started >= arrival:
                    return kid in self.keys
                continue
            now = time.monotonic()
            nxt = self._last_unknown_fetch + UNKNOWN_KID_GAP
            if now < nxt:
                await asyncio.sleep(nxt - now)
                continue
            self._last_unknown_fetch = now
            await asyncio.shield(self._shared_fetch())
            return kid in self.keys

    async def await_kid(self, kid: str) -> bool:
        """Wait for a fresh fetch (rate-limited) and report whether kid is now known."""
        arrival = time.monotonic()
        try:
            async with asyncio.timeout(UNKNOWN_KID_MAX_WAIT):
                return await self._await_kid(kid, arrival)
        except TimeoutError:
            return kid in self.keys
        except asyncio.CancelledError:
            raise
        except Exception:
            return kid in self.keys


# ---------------------------------------------------------------- tokens


@dataclass(frozen=True, slots=True)
class ParsedToken:
    alg: str
    kid: str
    signing_input: bytes
    signature: bytes
    sub: str
    grants: list[tuple[str, str]]


def parse_token(
    token: str, now: int, issuer: str | None, audience: str | None
) -> ParsedToken | None:
    """Structural, header and claim checks. Returns None if not acceptable."""
    try:
        if issuer is None or audience is None:
            return None
        if len(token) > MAX_TOKEN_LEN or not token.isascii():
            return None
        parts = token.split(".")
        if len(parts) != 3:
            return None
        h_raw = b64url_strict(parts[0])
        p_raw = b64url_strict(parts[1])
        sig = b64url_strict(parts[2])
        if h_raw is None or p_raw is None or sig is None:
            return None
        header = strict_json(h_raw)
        payload = strict_json(p_raw)
        if not isinstance(header, dict) or not isinstance(payload, dict):
            return None

        # header
        alg = header.get("alg")
        if not isinstance(alg, str) or alg not in ALGS:
            return None
        typ = header.get("typ")
        if not isinstance(typ, str) or not typ.isascii() or typ.lower() != "at+jwt":
            return None
        kid = header.get("kid")
        if not isinstance(kid, str) or kid == "":
            return None
        if "crit" in header:
            return None

        # claims
        if payload.get("iss") != issuer or not isinstance(payload.get("iss"), str):
            return None
        aud = payload.get("aud")
        if isinstance(aud, str):
            if aud != audience:
                return None
        elif isinstance(aud, list):
            if not all(isinstance(a, str) for a in aud) or audience not in aud:
                return None
        else:
            return None
        sub = payload.get("sub")
        if not isinstance(sub, str) or sub == "":
            return None

        if "exp" not in payload or "iat" not in payload:
            return None
        exp = payload["exp"]
        iat = payload["iat"]
        if not _is_num(exp) or not _is_num(iat):
            return None
        if now - SKEW >= exp:
            return None
        if iat > now + SKEW:
            return None
        if "nbf" in payload:
            nbf = payload["nbf"]
            if not _is_num(nbf):
                return None
            if now + SKEW < nbf:
                return None
        if Fraction(exp) - Fraction(iat) > MAX_LIFETIME:
            return None

        grants_raw = payload.get("grants")
        if not isinstance(grants_raw, list):
            return None
        grants: list[tuple[str, str]] = []
        for g in grants_raw:
            if not isinstance(g, dict) or len(g) != 2:
                return None
            ga = g.get("action")
            gc = g.get("camera")
            if not isinstance(ga, str) or not isinstance(gc, str):
                return None
            grants.append((ga, gc))

        signing_input = (parts[0] + "." + parts[1]).encode("ascii")
        return ParsedToken(alg, kid, signing_input, sig, sub, grants)
    except Exception:
        return None


# ---------------------------------------------------------------- HTTP


def _reply(status: int, obj: dict[str, Any]) -> web.Response:
    return web.Response(
        status=status, body=json.dumps(obj).encode("utf-8"), content_type="application/json"
    )


def read_clock(path: str | None) -> int | None:
    if not path:
        return None
    try:
        with open(path, "rb") as f:
            data = f.read(256)
        m = _CLOCK_RE.fullmatch(data.decode("ascii"))
        if m is None:
            return None
        return int(m.group(1))
    except Exception:
        return None


class Service:
    def __init__(self) -> None:
        self.issuer: str | None = os.environ.get("ISSUER")
        self.audience: str | None = os.environ.get("AUDIENCE")
        self.clock_file: str | None = os.environ.get("CLOCK_FILE")
        self.store: KeyStore = KeyStore(os.environ.get("JWKS_URL", ""))
        self._task: asyncio.Task[None] | None = None

    async def on_startup(self, _app: web.Application) -> None:
        self.store.session = aiohttp.ClientSession(
            connector=aiohttp.TCPConnector(force_close=True, limit=8),
            timeout=aiohttp.ClientTimeout(total=FETCH_TIMEOUT + 0.5),
            trust_env=False,
        )
        self._task = asyncio.create_task(self.store.run())

    async def on_cleanup(self, _app: web.Application) -> None:
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except BaseException:
                pass
        if self.store.session is not None:
            await self.store.session.close()

    async def handle(self, request: web.Request) -> web.StreamResponse:
        try:
            if request.path != "/check":
                return _reply(404, {})
            if request.method != "POST":
                return _reply(405, {})
            return await self._check(request)
        except asyncio.CancelledError:
            raise
        except Exception:
            # Fail closed on anything unexpected.
            return _reply(401, {})

    async def _check(self, request: web.Request) -> web.Response:
        try:
            body = await request.read()
        except Exception:
            return _reply(400, {})
        try:
            req = strict_json(body)
        except Exception:
            return _reply(400, {})
        if not isinstance(req, dict):
            return _reply(400, {})
        token = req.get("token")
        action = req.get("action")
        camera = req.get("camera")
        if not isinstance(token, str) or not isinstance(action, str) or not isinstance(camera, str):
            return _reply(400, {})

        now = read_clock(self.clock_file)
        if now is None:
            return _reply(503, {})
        store = self.store
        if store.is_stale():
            return _reply(503, {})

        parsed = parse_token(token, now, self.issuer, self.audience)
        if parsed is None:
            return _reply(401, {})

        if parsed.kid not in store.keys:
            if not await store.await_kid(parsed.kid):
                return _reply(401, {})
            if store.is_stale():
                return _reply(503, {})
        entry = store.keys.get(parsed.kid)
        if entry is None:
            return _reply(401, {})
        if not verify_signature(entry, parsed.alg, parsed.signing_input, parsed.signature):
            return _reply(401, {})

        for ga, gc in parsed.grants:
            if ga == action and (gc == camera or gc == "*"):
                return _reply(200, {"sub": parsed.sub})
        return _reply(403, {})


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    svc = Service()
    app = web.Application(client_max_size=MAX_BODY)
    app.on_startup.append(svc.on_startup)
    app.on_cleanup.append(svc.on_cleanup)
    app.router.add_route("*", "/{tail:.*}", svc.handle)
    web.run_app(app, host="127.0.0.1", port=port, access_log=None, print=None)


if __name__ == "__main__":
    main()
