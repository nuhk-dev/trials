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
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

MAX_TOKEN_LEN = 8192
MAX_BODY = 64 * 1024
MAX_JWKS = 256 * 1024
FETCH_TIMEOUT = 2.0
REFRESH_OK = 5.0
REFRESH_FAIL = 1.0
STALE_AFTER = 20.0
UNKNOWN_KID_GAP = 1.0
LEEWAY = 30
MAX_LIFETIME = 3600
BODY_READ_TIMEOUT = 10.0

ALGS = frozenset({"RS256", "ES256", "EdDSA"})

_B64_RE = re.compile(r"[A-Za-z0-9_-]*")
_CLOCK_RE = re.compile(rb"[ \t\r\n]*([0-9]{1,30})[ \t\r\n]*")


# ---------------------------------------------------------------- helpers


def b64url_decode(s: str) -> bytes:
    """Strict, canonical base64url without padding. Raises ValueError."""
    if not _B64_RE.fullmatch(s) or len(s) % 4 == 1:
        raise ValueError("bad base64url")
    raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != s:
        raise ValueError("non-canonical base64url")
    return raw


def _reject_constant(name: str) -> Any:
    raise ValueError("non-finite number")


def _strict_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    d: dict[str, Any] = {}
    for k, v in pairs:
        if k in d:
            raise ValueError("duplicate name")
        d[k] = v
    return d


def strict_json(data: bytes) -> Any:
    """Parse UTF-8 JSON, refusing duplicate names and NaN/Infinity. Raises."""
    text = data.decode("utf-8")
    return json.loads(text, object_pairs_hook=_strict_hook, parse_constant=_reject_constant)


class _JDict(dict[str, Any]):
    dup: bool = False


def _marking_hook(pairs: list[tuple[str, Any]]) -> _JDict:
    d = _JDict()
    for k, v in pairs:
        if k in d:
            d.dup = True
        d[k] = v
    return d


def _has_dup(obj: Any) -> bool:
    if isinstance(obj, dict):
        if isinstance(obj, _JDict) and obj.dup:
            return True
        return any(_has_dup(v) for v in obj.values())
    if isinstance(obj, list):
        return any(_has_dup(v) for v in obj)
    return False


def _number(v: Any) -> Fraction | None:
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    if isinstance(v, float) and not math.isfinite(v):
        return None
    if v < 0:
        return None
    return Fraction(v)


def read_clock(path: str | None) -> int | None:
    if not path:
        return None
    try:
        with open(path, "rb") as f:
            data = f.read(4096)
    except Exception:
        return None
    m = _CLOCK_RE.fullmatch(data)
    if m is None:
        return None
    return int(m.group(1))


# ---------------------------------------------------------------- keys

PublicKey = rsa.RSAPublicKey | ec.EllipticCurvePublicKey | Ed25519PublicKey


@dataclass(frozen=True)
class Key:
    kty: str
    alg: str | None
    obj: PublicKey


def parse_jwk(jwk: dict[str, Any]) -> Key | None:
    try:
        alg = jwk.get("alg")
        if alg is not None and not isinstance(alg, str):
            return None
        if "use" in jwk and jwk["use"] != "sig":
            return None
        kty = jwk.get("kty")
        if kty == "RSA":
            n_s, e_s = jwk.get("n"), jwk.get("e")
            if not isinstance(n_s, str) or not isinstance(e_s, str):
                return None
            n = int.from_bytes(b64url_decode(n_s), "big")
            e = int.from_bytes(b64url_decode(e_s), "big")
            if n.bit_length() < 2048 or n.bit_length() > 16384:
                return None
            if e < 3 or e % 2 == 0 or e.bit_length() > 64:
                return None
            obj: PublicKey = rsa.RSAPublicNumbers(e, n).public_key()
            return Key("RSA", alg, obj)
        if kty == "EC":
            if jwk.get("crv") != "P-256":
                return None
            x_s, y_s = jwk.get("x"), jwk.get("y")
            if not isinstance(x_s, str) or not isinstance(y_s, str):
                return None
            xb, yb = b64url_decode(x_s), b64url_decode(y_s)
            if len(xb) != 32 or len(yb) != 32:
                return None
            obj = ec.EllipticCurvePublicNumbers(
                int.from_bytes(xb, "big"), int.from_bytes(yb, "big"), ec.SECP256R1()
            ).public_key()
            return Key("EC", alg, obj)
        if kty == "OKP":
            if jwk.get("crv") != "Ed25519":
                return None
            x_s = jwk.get("x")
            if not isinstance(x_s, str):
                return None
            xb = b64url_decode(x_s)
            if len(xb) != 32:
                return None
            obj = Ed25519PublicKey.from_public_bytes(xb)
            return Key("OKP", alg, obj)
    except Exception:
        return None
    return None


def parse_jwks(body: bytes) -> dict[str, Key | None] | None:
    """Return kid -> usable key (None means the kid is known but unusable)."""
    try:
        doc = json.loads(
            body.decode("utf-8"), object_pairs_hook=_marking_hook, parse_constant=_reject_constant
        )
    except Exception:
        return None
    if not isinstance(doc, _JDict) or doc.dup:
        return None
    entries = doc.get("keys")
    if not isinstance(entries, list):
        return None
    counts: dict[str, int] = {}
    for e in entries:
        if isinstance(e, dict):
            kid = e.get("kid")
            if isinstance(kid, str):
                counts[kid] = counts.get(kid, 0) + 1
    result: dict[str, Key | None] = {}
    for e in entries:
        if not isinstance(e, dict):
            continue
        kid = e.get("kid")
        if not isinstance(kid, str):
            continue
        if counts[kid] > 1 or _has_dup(e):
            result[kid] = None
            continue
        result[kid] = parse_jwk(e)
    return result


def verify_signature(alg: str, key: Key, data: bytes, sig: bytes) -> bool:
    if key.alg is not None and key.alg != alg:
        return False
    try:
        if alg == "RS256":
            if key.kty != "RSA" or not isinstance(key.obj, rsa.RSAPublicKey):
                return False
            if len(sig) != (key.obj.key_size + 7) // 8:
                return False
            key.obj.verify(sig, data, padding.PKCS1v15(), hashes.SHA256())
            return True
        if alg == "ES256":
            if key.kty != "EC" or not isinstance(key.obj, ec.EllipticCurvePublicKey):
                return False
            if len(sig) != 64:
                return False
            r = int.from_bytes(sig[:32], "big")
            s = int.from_bytes(sig[32:], "big")
            if r == 0 or s == 0:
                return False
            key.obj.verify(encode_dss_signature(r, s), data, ec.ECDSA(hashes.SHA256()))
            return True
        if alg == "EdDSA":
            if key.kty != "OKP" or not isinstance(key.obj, Ed25519PublicKey):
                return False
            if len(sig) != 64:
                return False
            key.obj.verify(sig, data)
            return True
    except InvalidSignature:
        return False
    except Exception:
        return False
    return False


class KeyStore:
    def __init__(self, url: str, session: aiohttp.ClientSession) -> None:
        self.url = url
        self.session = session
        self.keys: dict[str, Key | None] = {}
        self.last_good: float | None = None
        self.inflight: asyncio.Task[bool] | None = None
        self.last_unknown: float = -math.inf

    def fresh(self) -> bool:
        return self.last_good is not None and time.monotonic() - self.last_good < STALE_AFTER

    async def _fetch(self) -> bool:
        try:
            body = bytearray()
            async with asyncio.timeout(FETCH_TIMEOUT):
                async with self.session.get(self.url, allow_redirects=False) as resp:
                    if resp.status != 200:
                        return False
                    async for chunk in resp.content.iter_chunked(65536):
                        body += chunk
                        if len(body) > MAX_JWKS:
                            return False
            keys = parse_jwks(bytes(body))
            if keys is None:
                return False
            self.keys = keys
            self.last_good = time.monotonic()
            return True
        except Exception:
            return False

    def _start(self) -> asyncio.Task[bool]:
        task = self.inflight
        if task is None or task.done():
            task = asyncio.get_running_loop().create_task(self._fetch())
            self.inflight = task
        return task

    async def run(self) -> None:
        while True:
            started = time.monotonic()
            try:
                ok = await asyncio.shield(self._start())
            except asyncio.CancelledError:
                raise
            except Exception:
                ok = False
            delay = REFRESH_OK if ok else REFRESH_FAIL
            await asyncio.sleep(max(0.0, started + delay - time.monotonic()))

    async def refresh_for_unknown(self) -> None:
        task = self.inflight
        if task is not None and not task.done():
            try:
                await asyncio.shield(task)
            except Exception:
                pass
            return
        now = time.monotonic()
        if now - self.last_unknown < UNKNOWN_KID_GAP:
            return
        self.last_unknown = now
        try:
            await asyncio.shield(self._start())
        except Exception:
            pass


# ---------------------------------------------------------------- check


@dataclass(frozen=True)
class Parsed:
    alg: str
    kid: str
    signing_input: bytes
    signature: bytes
    sub: str
    grants: list[tuple[str, str]]


def parse_token(token: str, now: int, issuer: str, audience: str) -> Parsed | None:
    """Everything except the signature. None means not genuine."""
    if len(token) > MAX_TOKEN_LEN or not token.isascii():
        return None
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        hdr_raw = b64url_decode(parts[0])
        pay_raw = b64url_decode(parts[1])
        sig = b64url_decode(parts[2])
        header = strict_json(hdr_raw)
        payload = strict_json(pay_raw)
    except Exception:
        return None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None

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
    exp = _number(payload["exp"])
    iat = _number(payload["iat"])
    if exp is None or iat is None:
        return None
    nbf: Fraction | None = None
    if "nbf" in payload:
        nbf = _number(payload["nbf"])
        if nbf is None:
            return None
    t = Fraction(now)
    if t >= exp + LEEWAY:
        return None
    if nbf is not None and t < nbf - LEEWAY:
        return None
    if iat > t + LEEWAY:
        return None
    if exp - iat > MAX_LIFETIME:
        return None

    grants_raw = payload.get("grants")
    if not isinstance(grants_raw, list):
        return None
    grants: list[tuple[str, str]] = []
    for g in grants_raw:
        if not isinstance(g, dict) or set(g.keys()) != {"action", "camera"}:
            return None
        a, c = g["action"], g["camera"]
        if not isinstance(a, str) or not isinstance(c, str):
            return None
        grants.append((a, c))

    signing_input = (parts[0] + "." + parts[1]).encode("ascii")
    return Parsed(alg, kid, signing_input, sig, sub, grants)


class Service:
    def __init__(
        self, store: KeyStore, issuer: str, audience: str, clock_file: str | None
    ) -> None:
        self.store = store
        self.issuer = issuer
        self.audience = audience
        self.clock_file = clock_file

    async def check(self, token: str, action: str, camera: str) -> tuple[int, dict[str, Any]]:
        now = read_clock(self.clock_file)
        if now is None:
            return 503, {}
        if not self.store.fresh():
            return 503, {}
        parsed = parse_token(token, now, self.issuer, self.audience)
        if parsed is None:
            return 401, {}
        keys = self.store.keys
        if parsed.kid not in keys:
            await self.store.refresh_for_unknown()
            if not self.store.fresh():
                return 503, {}
            keys = self.store.keys
            if parsed.kid not in keys:
                return 401, {}
        key = keys[parsed.kid]
        if key is None:
            return 401, {}
        if not verify_signature(parsed.alg, key, parsed.signing_input, parsed.signature):
            return 401, {}
        for a, c in parsed.grants:
            if a == action and (c == camera or c == "*"):
                return 200, {"sub": parsed.sub}
        return 403, {}

    async def handle(self, request: web.BaseRequest) -> web.StreamResponse:
        try:
            path = request.raw_path.split("?", 1)[0]
            if path != "/check":
                return web.json_response({}, status=404)
            if request.method != "POST":
                return web.json_response({}, status=405)
            body = await self._read_body(request)
            if body is None:
                return web.json_response({}, status=400)
            try:
                doc = strict_json(body)
            except Exception:
                return web.json_response({}, status=400)
            if not isinstance(doc, dict) or set(doc.keys()) != {"token", "action", "camera"}:
                return web.json_response({}, status=400)
            token, action, camera = doc["token"], doc["action"], doc["camera"]
            if not isinstance(token, str) or not isinstance(action, str) or not isinstance(camera, str):
                return web.json_response({}, status=400)
            try:
                status, out = await self.check(token, action, camera)
            except Exception:
                status, out = 401, {}
            return web.json_response(out, status=status)
        except asyncio.CancelledError:
            raise
        except Exception:
            return web.json_response({}, status=400)

    @staticmethod
    async def _read_body(request: web.BaseRequest) -> bytes | None:
        buf = bytearray()
        try:
            async with asyncio.timeout(BODY_READ_TIMEOUT):
                while True:
                    chunk = await request.content.read(65536)
                    if not chunk:
                        break
                    buf += chunk
                    if len(buf) > MAX_BODY:
                        return None
        except Exception:
            return None
        return bytes(buf)


async def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    issuer = os.environ.get("ISSUER", "")
    audience = os.environ.get("AUDIENCE", "")
    jwks_url = os.environ.get("JWKS_URL", "")
    clock_file = os.environ.get("CLOCK_FILE")

    session = aiohttp.ClientSession(
        connector=aiohttp.TCPConnector(force_close=True),
        timeout=aiohttp.ClientTimeout(total=FETCH_TIMEOUT + 1),
        trust_env=False,
    )
    store = KeyStore(jwks_url, session)
    service = Service(store, issuer, audience, clock_file)

    server = web.Server(service.handle)
    runner = web.ServerRunner(server)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", port)
    await site.start()

    refresher = asyncio.get_running_loop().create_task(store.run())
    try:
        await asyncio.Event().wait()
    finally:
        refresher.cancel()
        await runner.cleanup()
        await session.close()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
