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
from typing import Any

import aiohttp
from aiohttp import web
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

MAX_TOKEN_LEN = 8192
MAX_JWKS_BYTES = 256 * 1024
MAX_BODY_BYTES = 64 * 1024
FETCH_TIMEOUT = 2.0
REFRESH_OK = 5.0
REFRESH_FAIL = 1.0
STALE_AFTER = 20.0
UNKNOWN_KID_GAP = 1.0
SKEW = 30
MAX_LIFETIME = 3600
ALGS: tuple[str, ...] = ("RS256", "ES256", "EdDSA")

_B64_RE = re.compile(r"[A-Za-z0-9_-]*")
_CLOCK_RE = re.compile(r"[0-9]+")

PublicKey = rsa.RSAPublicKey | ec.EllipticCurvePublicKey | ed25519.Ed25519PublicKey


class Invalid(Exception):
    """Raised when a token (or part of it) is not acceptable."""


# ---------------------------------------------------------------- JSON / base64


def _no_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate name")
        out[key] = value
    return out


def _no_constant(name: str) -> Any:
    raise ValueError("non-finite constant")


_STRICT_DECODER = json.JSONDecoder(object_pairs_hook=_no_dup_pairs, parse_constant=_no_constant)


def strict_json(data: bytes) -> Any:
    """Parse UTF-8 JSON, refusing duplicate names at any depth and NaN/Infinity."""
    text = data.decode("utf-8")  # strict: invalid UTF-8 raises
    return _STRICT_DECODER.decode(text)


def b64u_canonical(part: str) -> bytes:
    """Decode base64url without padding, only accepting the canonical spelling."""
    if len(part) % 4 == 1 or _B64_RE.fullmatch(part) is None:
        raise Invalid("bad base64url")
    raw = base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != part:
        raise Invalid("non-canonical base64url")
    return raw


def b64u_lenient(value: Any) -> bytes:
    """Decode a base64url field of a JWK (padding tolerated)."""
    if not isinstance(value, str):
        raise ValueError("not a string")
    s = value.rstrip("=")
    if len(s) % 4 == 1 or _B64_RE.fullmatch(s) is None:
        raise ValueError("bad base64url")
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


# ---------------------------------------------------------------- keys


@dataclass(frozen=True, slots=True)
class Jwk:
    alg: str
    key: PublicKey


@dataclass(frozen=True, slots=True)
class KeySet:
    usable: dict[str, Jwk]
    known: frozenset[str]


EMPTY_KEYSET = KeySet(usable={}, known=frozenset())


def parse_jwk(entry: dict[str, Any]) -> Jwk | None:
    if "use" in entry and entry["use"] != "sig":
        return None
    kty = entry.get("kty")
    alg: str
    key: PublicKey
    if kty == "RSA":
        alg = "RS256"
        n = int.from_bytes(b64u_lenient(entry.get("n")), "big")
        e = int.from_bytes(b64u_lenient(entry.get("e")), "big")
        if n.bit_length() < 2048 or n.bit_length() > 16384:
            return None
        key = rsa.RSAPublicNumbers(e, n).public_key()
    elif kty == "EC":
        alg = "ES256"
        if entry.get("crv") != "P-256":
            return None
        xb = b64u_lenient(entry.get("x"))
        yb = b64u_lenient(entry.get("y"))
        if len(xb) != 32 or len(yb) != 32:
            return None
        key = ec.EllipticCurvePublicNumbers(
            int.from_bytes(xb, "big"), int.from_bytes(yb, "big"), ec.SECP256R1()
        ).public_key()
    elif kty == "OKP":
        alg = "EdDSA"
        if entry.get("crv") != "Ed25519":
            return None
        xb = b64u_lenient(entry.get("x"))
        if len(xb) != 32:
            return None
        key = ed25519.Ed25519PublicKey.from_public_bytes(xb)
    else:
        return None
    if "alg" in entry and entry["alg"] != alg:
        return None
    return Jwk(alg=alg, key=key)


def parse_jwks(data: bytes) -> KeySet | None:
    """Return a KeySet, or None if the document is not a valid key set."""
    try:
        doc = json.loads(data)
    except Exception:
        return None
    if not isinstance(doc, dict):
        return None
    keys = doc.get("keys")
    if not isinstance(keys, list):
        return None
    counts: dict[str, int] = {}
    for entry in keys:
        if isinstance(entry, dict):
            kid = entry.get("kid")
            if isinstance(kid, str):
                counts[kid] = counts.get(kid, 0) + 1
    usable: dict[str, Jwk] = {}
    for entry in keys:
        if not isinstance(entry, dict):
            continue
        kid = entry.get("kid")
        if not isinstance(kid, str) or kid == "" or counts.get(kid) != 1:
            continue
        try:
            parsed = parse_jwk(entry)
        except Exception:
            parsed = None
        if parsed is not None:
            usable[kid] = parsed
    return KeySet(usable=usable, known=frozenset(counts))


class KeyStore:
    def __init__(self, url: str) -> None:
        self.url = url
        self.current: KeySet = EMPTY_KEYSET
        self.last_good: float | None = None
        self._seq = 0
        self._applied_seq = 0
        self._session: aiohttp.ClientSession | None = None
        self._od_waiting: asyncio.Future[None] | None = None
        self._od_last: float = -1e18
        self._tasks: set[asyncio.Task[None]] = set()

    def fresh(self) -> bool:
        return self.last_good is not None and time.monotonic() - self.last_good <= STALE_AFTER

    def start(self) -> None:
        self._spawn(self._periodic())

    def _spawn(self, coro: Any) -> None:
        task: asyncio.Task[None] = asyncio.get_running_loop().create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(
                connector=aiohttp.TCPConnector(force_close=True, limit=0),
                timeout=aiohttp.ClientTimeout(total=FETCH_TIMEOUT),
            )
        return self._session

    async def _fetch(self) -> KeySet | None:
        try:
            async with asyncio.timeout(FETCH_TIMEOUT):
                session = self._get_session()
                async with session.get(self.url, allow_redirects=False) as resp:
                    if resp.status != 200:
                        return None
                    if resp.content_length is not None and resp.content_length > MAX_JWKS_BYTES:
                        return None
                    buf = bytearray()
                    async for chunk in resp.content.iter_chunked(65536):
                        buf += chunk
                        if len(buf) > MAX_JWKS_BYTES:
                            return None
            return parse_jwks(bytes(buf))
        except Exception:
            return None

    async def refresh(self) -> bool:
        self._seq += 1
        seq = self._seq
        keys = await self._fetch()
        if keys is None:
            return False
        if seq > self._applied_seq:
            self._applied_seq = seq
            self.current = keys
        self.last_good = time.monotonic()
        return True

    async def _periodic(self) -> None:
        while True:
            started = time.monotonic()
            try:
                ok = await self.refresh()
            except Exception:
                ok = False
            interval = REFRESH_OK if ok else REFRESH_FAIL
            await asyncio.sleep(max(0.0, started + interval - time.monotonic()))

    async def refresh_for_unknown(self) -> None:
        """Fetch because of an unknown kid; at most one such fetch per second overall.

        Callers join a pending (not yet started) fetch, so each waits for a fetch
        that begins after it arrived.
        """
        fut = self._od_waiting
        if fut is None:
            fut = asyncio.get_running_loop().create_future()
            self._od_waiting = fut
            self._spawn(self._on_demand(fut))
        await asyncio.shield(fut)

    async def _on_demand(self, fut: asyncio.Future[None]) -> None:
        try:
            wait = self._od_last + UNKNOWN_KID_GAP - time.monotonic()
            if wait > 0:
                await asyncio.sleep(wait)
            if self._od_waiting is fut:
                self._od_waiting = None
            self._od_last = time.monotonic()
            await self.refresh()
        except Exception:
            pass
        finally:
            if self._od_waiting is fut:
                self._od_waiting = None
            if not fut.done():
                fut.set_result(None)


# ---------------------------------------------------------------- token checks


@dataclass(frozen=True, slots=True)
class Token:
    alg: str
    kid: str
    sub: str
    grants: list[tuple[str, str]]
    signing_input: bytes
    signature: bytes


def _number(value: Any) -> int | float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise Invalid("not a number")
    if isinstance(value, float) and not math.isfinite(value):
        raise Invalid("not finite")
    if value < 0:
        raise Invalid("negative")
    return value


def parse_token(token: str, now: int, issuer: str | None, audience: str | None) -> Token:
    if len(token) > MAX_TOKEN_LEN:
        raise Invalid("too long")
    parts = token.split(".")
    if len(parts) != 3:
        raise Invalid("not compact JWS")
    header_raw = b64u_canonical(parts[0])
    payload_raw = b64u_canonical(parts[1])
    signature = b64u_canonical(parts[2])
    try:
        header = strict_json(header_raw)
        payload = strict_json(payload_raw)
    except Exception as exc:
        raise Invalid("bad JSON") from exc
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise Invalid("not objects")

    # Header
    alg = header.get("alg")
    if not isinstance(alg, str) or alg not in ALGS:
        raise Invalid("alg")
    typ = header.get("typ")
    if not isinstance(typ, str) or not typ.isascii() or typ.lower() != "at+jwt":
        raise Invalid("typ")
    kid = header.get("kid")
    if not isinstance(kid, str) or kid == "":
        raise Invalid("kid")
    if "crit" in header:
        raise Invalid("crit")

    # Claims
    iss = payload.get("iss")
    if not isinstance(iss, str) or issuer is None or iss != issuer:
        raise Invalid("iss")
    aud = payload.get("aud")
    if audience is None:
        raise Invalid("aud")
    if isinstance(aud, str):
        if aud != audience:
            raise Invalid("aud")
    elif isinstance(aud, list):
        if not all(isinstance(a, str) for a in aud) or audience not in aud:
            raise Invalid("aud")
    else:
        raise Invalid("aud")
    sub = payload.get("sub")
    if not isinstance(sub, str) or sub == "":
        raise Invalid("sub")

    if "exp" not in payload or "iat" not in payload:
        raise Invalid("exp/iat missing")
    exp = _number(payload["exp"])
    iat = _number(payload["iat"])
    if now - SKEW >= exp:
        raise Invalid("expired")
    if iat > now + SKEW:
        raise Invalid("iat in future")
    if "nbf" in payload:
        nbf = _number(payload["nbf"])
        if now + SKEW < nbf:
            raise Invalid("not yet valid")
    if Fraction(exp) - Fraction(iat) > MAX_LIFETIME:
        raise Invalid("lifetime too long")

    grants_raw = payload.get("grants")
    if not isinstance(grants_raw, list):
        raise Invalid("grants")
    grants: list[tuple[str, str]] = []
    for g in grants_raw:
        if not isinstance(g, dict) or set(g.keys()) != {"action", "camera"}:
            raise Invalid("grant shape")
        ga = g["action"]
        gc = g["camera"]
        if not isinstance(ga, str) or not isinstance(gc, str):
            raise Invalid("grant types")
        grants.append((ga, gc))

    signing_input = (parts[0] + "." + parts[1]).encode("ascii")
    return Token(
        alg=alg, kid=kid, sub=sub, grants=grants, signing_input=signing_input, signature=signature
    )


def verify_signature(jwk: Jwk, tok: Token) -> bool:
    if jwk.alg != tok.alg:
        return False
    sig = tok.signature
    data = tok.signing_input
    try:
        key = jwk.key
        if tok.alg == "RS256":
            if not isinstance(key, rsa.RSAPublicKey):
                return False
            if len(sig) != (key.key_size + 7) // 8:
                return False
            key.verify(sig, data, padding.PKCS1v15(), hashes.SHA256())
            return True
        if tok.alg == "ES256":
            if not isinstance(key, ec.EllipticCurvePublicKey) or len(sig) != 64:
                return False
            if not isinstance(key.curve, ec.SECP256R1):
                return False
            r = int.from_bytes(sig[:32], "big")
            s = int.from_bytes(sig[32:], "big")
            if r == 0 or s == 0:
                return False
            key.verify(encode_dss_signature(r, s), data, ec.ECDSA(hashes.SHA256()))
            return True
        if tok.alg == "EdDSA":
            if not isinstance(key, ed25519.Ed25519PublicKey) or len(sig) != 64:
                return False
            key.verify(sig, data)
            return True
        return False
    except InvalidSignature:
        return False
    except Exception:
        return False


# ---------------------------------------------------------------- HTTP


def reply(status: int, body: dict[str, Any] | None = None, headers: dict[str, str] | None = None) -> web.Response:
    return web.Response(
        status=status,
        body=json.dumps(body if body is not None else {}).encode("utf-8"),
        content_type="application/json",
        headers=headers,
    )


def read_clock(path: str | None) -> int | None:
    if not path:
        return None
    try:
        with open(path, "rb") as fh:
            raw = fh.read(4097)
        if len(raw) > 4096:
            return None
        text = raw.decode("ascii").strip()
        if _CLOCK_RE.fullmatch(text) is None:
            return None
        return int(text)
    except Exception:
        return None


def parse_body(data: bytes) -> tuple[str, str, str] | None:
    try:
        body = strict_json(data)
    except Exception:
        return None
    if not isinstance(body, dict) or set(body.keys()) != {"token", "action", "camera"}:
        return None
    token = body["token"]
    action = body["action"]
    camera = body["camera"]
    if not isinstance(token, str) or not isinstance(action, str) or not isinstance(camera, str):
        return None
    return token, action, camera


class Service:
    def __init__(self, store: KeyStore, issuer: str | None, audience: str | None, clock_file: str | None) -> None:
        self.store = store
        self.issuer = issuer
        self.audience = audience
        self.clock_file = clock_file

    async def handle(self, request: web.Request) -> web.Response:
        try:
            return await self._handle(request)
        except Exception:
            # Fail closed on anything unexpected.
            return reply(503)

    async def _handle(self, request: web.Request) -> web.Response:
        if request.path != "/check":
            return reply(404)
        if request.method != "POST":
            return reply(405, headers={"Allow": "POST"})
        try:
            async with asyncio.timeout(10):
                data = await request.read()
        except Exception:
            return reply(400)
        parsed = parse_body(data)
        if parsed is None:
            return reply(400)
        token, action, camera = parsed

        now = read_clock(self.clock_file)
        if now is None:
            return reply(503)
        if not self.store.fresh():
            return reply(503)

        try:
            tok = parse_token(token, now, self.issuer, self.audience)
        except Invalid:
            return reply(401)
        except Exception:
            return reply(401)

        keys = self.store.current
        if tok.kid not in keys.known:
            await self.store.refresh_for_unknown()
            keys = self.store.current
            if not self.store.fresh():
                return reply(503)
        jwk = keys.usable.get(tok.kid)
        if jwk is None or not verify_signature(jwk, tok):
            return reply(401)

        for g_action, g_camera in tok.grants:
            if g_action == action and (g_camera == camera or g_camera == "*"):
                return reply(200, {"sub": tok.sub})
        return reply(403)


async def main() -> None:
    port = int(os.environ["PORT"])
    store = KeyStore(os.environ.get("JWKS_URL", ""))
    service = Service(
        store,
        os.environ.get("ISSUER"),
        os.environ.get("AUDIENCE"),
        os.environ.get("CLOCK_FILE"),
    )
    app = web.Application(client_max_size=MAX_BODY_BYTES)
    app.router.add_route("*", "/{tail:.*}", service.handle)
    runner = web.AppRunner(app, access_log=None, handle_signals=True)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", port, reuse_address=True)
    await site.start()
    store.start()
    try:
        await asyncio.Event().wait()
    finally:
        await runner.cleanup()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
