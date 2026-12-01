#!/usr/bin/env python3
"""Token check service: verifies compact JWS access tokens and authorises actions."""

from __future__ import annotations

import asyncio
import base64
import binascii
import contextlib
import json
import math
import os
import re
import time
from typing import Any, Final, NoReturn, cast

import aiohttp
from aiohttp import web
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import (
    ec,
    ed25519,
    padding,
    rsa,
    utils as asym_utils,
)
from cryptography.hazmat.primitives.asymmetric.types import PublicKeyTypes

MAX_TOKEN_LEN: Final[int] = 8192
MAX_JWKS_BYTES: Final[int] = 256 * 1024
MAX_BODY_BYTES: Final[int] = 1024 * 1024
ALLOWED_ALGS: Final[frozenset[str]] = frozenset({"RS256", "ES256", "EdDSA"})
_B64U_RE: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9_-]*")
_CLOCK_RE: Final[re.Pattern[str]] = re.compile(r"[+-]?[0-9]+")


class _JSONError(ValueError):
    """Raised when JSON is ambiguous or not strict."""


def _pairs_no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _JSONError("duplicate name")
        result[key] = value
    return result


def _reject_constant(value: str) -> NoReturn:
    raise _JSONError(f"invalid JSON constant: {value}")


def parse_json_object(raw: bytes) -> dict[str, Any] | None:
    """Parse UTF-8 JSON that must be an object with no repeated names anywhere."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_pairs_no_dups,
            parse_constant=_reject_constant,
        )
    except (ValueError, RecursionError):
        return None
    if not isinstance(parsed, dict):
        return None
    return cast(dict[str, Any], parsed)


def b64u_decode(value: str) -> bytes | None:
    """Decode canonical unpadded base64url, rejecting every other spelling."""
    if _B64U_RE.fullmatch(value) is None:
        return None
    if len(value) % 4 == 1:
        return None
    padded = value + "=" * (-len(value) % 4)
    try:
        raw = base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError):
        return None
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != value:
        return None
    return raw


def parse_compact(token: str) -> tuple[dict[str, Any], dict[str, Any], bytes, bytes] | None:
    if len(token) > MAX_TOKEN_LEN:
        return None
    parts = token.split(".")
    if len(parts) != 3:
        return None
    header_raw = b64u_decode(parts[0])
    payload_raw = b64u_decode(parts[1])
    signature = b64u_decode(parts[2])
    if header_raw is None or payload_raw is None or signature is None:
        return None
    header = parse_json_object(header_raw)
    payload = parse_json_object(payload_raw)
    if header is None or payload is None:
        return None
    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    return header, payload, signature, signing_input


def header_alg_kid(header: dict[str, Any]) -> tuple[str, str] | None:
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
    return alg, kid


def _decode_int(value: object) -> int | None:
    if not isinstance(value, str):
        return None
    raw = b64u_decode(value)
    if raw is None or not raw:
        return None
    return int.from_bytes(raw, "big")


def _decode_fixed(value: object, size: int) -> bytes | None:
    if not isinstance(value, str):
        return None
    raw = b64u_decode(value)
    if raw is None or len(raw) != size:
        return None
    return raw


def build_key(jwk: dict[str, Any], alg: str) -> PublicKeyTypes | None:
    """Build a public key from a JWK, or return None if it may not be used."""
    try:
        if "alg" in jwk and jwk["alg"] != alg:
            return None
        if "use" in jwk and jwk["use"] != "sig":
            return None
        kty = jwk.get("kty")
        if alg == "RS256":
            if kty != "RSA":
                return None
            n = _decode_int(jwk.get("n"))
            e = _decode_int(jwk.get("e"))
            if n is None or e is None:
                return None
            if n.bit_length() < 2048 or e < 3 or e % 2 == 0:
                return None
            return rsa.RSAPublicNumbers(e, n).public_key()
        if alg == "ES256":
            if kty != "EC" or jwk.get("crv") != "P-256":
                return None
            x = _decode_fixed(jwk.get("x"), 32)
            y = _decode_fixed(jwk.get("y"), 32)
            if x is None or y is None:
                return None
            numbers = ec.EllipticCurvePublicNumbers(
                int.from_bytes(x, "big"),
                int.from_bytes(y, "big"),
                ec.SECP256R1(),
            )
            return numbers.public_key()
        if alg == "EdDSA":
            if kty != "OKP" or jwk.get("crv") != "Ed25519":
                return None
            x = _decode_fixed(jwk.get("x"), 32)
            if x is None:
                return None
            return ed25519.Ed25519PublicKey.from_public_bytes(x)
    except Exception:
        return None
    return None


def verify_signature(
    key: PublicKeyTypes,
    alg: str,
    signing_input: bytes,
    signature: bytes,
) -> bool:
    try:
        if alg == "RS256":
            if not isinstance(key, rsa.RSAPublicKey):
                return False
            key.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
            return True
        if alg == "ES256":
            if not isinstance(key, ec.EllipticCurvePublicKey):
                return False
            if len(signature) != 64:
                return False
            r = int.from_bytes(signature[:32], "big")
            s = int.from_bytes(signature[32:], "big")
            key.verify(
                asym_utils.encode_dss_signature(r, s),
                signing_input,
                ec.ECDSA(hashes.SHA256()),
            )
            return True
        if alg == "EdDSA":
            if not isinstance(key, ed25519.Ed25519PublicKey):
                return False
            key.verify(signature, signing_input)
            return True
    except (InvalidSignature, ValueError, TypeError):
        return False
    return False


def _valid_time_number(value: object) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return value >= 0
    if isinstance(value, float):
        return math.isfinite(value) and value >= 0
    return False


def validate_payload(
    payload: dict[str, Any],
    now: int,
    issuer: str,
    audience: str,
) -> tuple[str, list[dict[str, Any]]] | None:
    iss = payload.get("iss")
    if not isinstance(iss, str) or iss != issuer:
        return None

    aud = payload.get("aud")
    if isinstance(aud, str):
        if aud != audience:
            return None
    elif isinstance(aud, list):
        if not all(isinstance(item, str) for item in aud):
            return None
        if audience not in aud:
            return None
    else:
        return None

    sub = payload.get("sub")
    if not isinstance(sub, str) or not sub:
        return None

    if "exp" not in payload or "iat" not in payload:
        return None
    exp_raw = payload["exp"]
    iat_raw = payload["iat"]
    if not _valid_time_number(exp_raw) or not _valid_time_number(iat_raw):
        return None
    exp = cast(int | float, exp_raw)
    iat = cast(int | float, iat_raw)

    nbf: int | float | None = None
    if "nbf" in payload:
        nbf_raw = payload["nbf"]
        if not _valid_time_number(nbf_raw):
            return None
        nbf = cast(int | float, nbf_raw)

    if now >= exp + 30:
        return None
    if nbf is not None and now < nbf - 30:
        return None
    if iat > now + 30:
        return None
    if exp > iat + 3600:
        return None

    grants_raw = payload.get("grants")
    if not isinstance(grants_raw, list):
        return None
    for grant in grants_raw:
        if not isinstance(grant, dict):
            return None
        if set(grant.keys()) != {"action", "camera"}:
            return None
        if not isinstance(grant.get("action"), str):
            return None
        if not isinstance(grant.get("camera"), str):
            return None
    grants = cast(list[dict[str, Any]], grants_raw)
    return sub, grants


def grant_allows(grants: list[dict[str, Any]], action: str, camera: str) -> bool:
    for grant in grants:
        if grant["action"] == action and (
            grant["camera"] == camera or grant["camera"] == "*"
        ):
            return True
    return False


def read_clock(path: str) -> int | None:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read()
    except Exception:
        return None
    text = text.strip()
    if _CLOCK_RE.fullmatch(text) is None:
        return None
    try:
        return int(text)
    except ValueError:
        return None


class KeyStore:
    """Holds the last good key set and refreshes it in the background."""

    def __init__(self, url: str, session: aiohttp.ClientSession) -> None:
        self._url: str = url
        self._session: aiohttp.ClientSession = session
        self._by_kid: dict[str, list[dict[str, Any]]] = {}
        self._last_success: float | None = None
        self._last_unknown_attempt: float | None = None
        self._attempt_gen: int = 0
        self._in_progress: bool = False
        self._in_progress_unknown: bool = False
        self._lock: asyncio.Lock = asyncio.Lock()
        self._first_done: asyncio.Event = asyncio.Event()

    def has_kid(self, kid: str) -> bool:
        return kid in self._by_kid

    def entries(self, kid: str) -> list[dict[str, Any]]:
        return self._by_kid.get(kid, [])

    def is_stale(self) -> bool:
        last = self._last_success
        return last is None or time.monotonic() - last >= 20.0

    async def wait_first(self) -> None:
        await self._first_done.wait()

    async def run(self) -> None:
        loop = asyncio.get_running_loop()
        next_at = loop.time()
        while True:
            now = loop.time()
            if now < next_at:
                await asyncio.sleep(next_at - now)
            started = loop.time()
            async with self._lock:
                ok = await self._attempt(unknown=False)
            self._first_done.set()
            next_at = started + (5.0 if ok else 1.0)

    async def refresh_for_kid(self, kid: str) -> None:
        """Fetch once for an unknown kid, coalescing with any fetch already running."""
        if kid in self._by_kid:
            return
        was_busy = self._in_progress
        was_busy_unknown = self._in_progress_unknown
        seen_gen = self._attempt_gen
        while True:
            delay: float = 0.0
            async with self._lock:
                if kid in self._by_kid:
                    return
                if was_busy and was_busy_unknown:
                    return
                now = time.monotonic()
                last = self._last_unknown_attempt
                if last is not None and now - last < 1.0:
                    delay = 1.0 - (now - last)
                else:
                    self._last_unknown_attempt = now
                    await self._attempt(unknown=True)
                    return
            if self._attempt_gen != seen_gen:
                async with self._lock:
                    pass
                return
            await asyncio.sleep(delay)
            if self._attempt_gen != seen_gen:
                async with self._lock:
                    pass
                return
            was_busy = False
            was_busy_unknown = False
            seen_gen = self._attempt_gen

    async def _attempt(self, unknown: bool) -> bool:
        self._attempt_gen += 1
        self._in_progress = True
        self._in_progress_unknown = unknown
        try:
            return await self._fetch_and_store()
        except Exception:
            return False
        finally:
            self._in_progress = False
            self._in_progress_unknown = False

    async def _fetch_and_store(self) -> bool:
        timeout = aiohttp.ClientTimeout(total=2.0)
        async with self._session.get(
            self._url,
            allow_redirects=False,
            timeout=timeout,
        ) as response:
            if response.status != 200:
                return False
            length = response.content_length
            if length is not None and length > MAX_JWKS_BYTES:
                return False
            body = bytearray()
            while True:
                chunk = await response.content.read(65536)
                if not chunk:
                    break
                body.extend(chunk)
                if len(body) > MAX_JWKS_BYTES:
                    return False
        try:
            document = json.loads(
                body.decode("utf-8"),
                parse_constant=_reject_constant,
            )
        except (UnicodeDecodeError, ValueError, RecursionError):
            return False
        if not isinstance(document, dict):
            return False
        keys = document.get("keys")
        if not isinstance(keys, list):
            return False
        by_kid: dict[str, list[dict[str, Any]]] = {}
        for entry in keys:
            if isinstance(entry, dict):
                kid = entry.get("kid")
                if isinstance(kid, str):
                    by_kid.setdefault(kid, []).append(cast(dict[str, Any], entry))
        self._by_kid = by_kid
        self._last_success = time.monotonic()
        return True


def _json(
    status: int,
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> web.Response:
    return web.json_response(
        {} if payload is None else payload,
        status=status,
        headers=headers,
    )


class CheckService:
    def __init__(
        self,
        store: KeyStore,
        issuer: str,
        audience: str,
        clock_file: str,
    ) -> None:
        self._store: KeyStore = store
        self._issuer: str = issuer
        self._audience: str = audience
        self._clock_file: str = clock_file

    async def handle(self, request: web.Request) -> web.Response:
        try:
            return await self._handle(request)
        except Exception:
            return _json(401)

    async def _handle(self, request: web.Request) -> web.Response:
        if request.path != "/check":
            return _json(404)
        if request.method != "POST":
            return _json(405, headers={"Allow": "POST"})

        try:
            raw = await request.read()
        except Exception:
            return _json(400)
        body = parse_json_object(raw)
        if body is None:
            return _json(400)
        if set(body.keys()) != {"token", "action", "camera"}:
            return _json(400)
        token = body["token"]
        action = body["action"]
        camera = body["camera"]
        if (
            not isinstance(token, str)
            or not isinstance(action, str)
            or not isinstance(camera, str)
        ):
            return _json(400)

        now = read_clock(self._clock_file)
        if now is None:
            return _json(503)
        if self._store.is_stale():
            return _json(503)

        parsed = parse_compact(token)
        if parsed is None:
            return _json(401)
        header, payload, signature, signing_input = parsed

        alg_kid = header_alg_kid(header)
        if alg_kid is None:
            return _json(401)
        alg, kid = alg_kid

        if not self._store.has_kid(kid):
            await self._store.refresh_for_kid(kid)
            if self._store.is_stale():
                return _json(503)
            if not self._store.has_kid(kid):
                return _json(401)

        entries = self._store.entries(kid)
        if len(entries) != 1:
            return _json(401)
        key = build_key(entries[0], alg)
        if key is None:
            return _json(401)
        if not verify_signature(key, alg, signing_input, signature):
            return _json(401)

        claims = validate_payload(payload, now, self._issuer, self._audience)
        if claims is None:
            return _json(401)
        sub, grants = claims

        if grant_allows(grants, action, camera):
            return _json(200, {"sub": sub})
        return _json(403)


async def main() -> None:
    port = int(os.environ["PORT"])
    issuer = os.environ["ISSUER"]
    audience = os.environ["AUDIENCE"]
    jwks_url = os.environ["JWKS_URL"]
    clock_file = os.environ["CLOCK_FILE"]

    timeout = aiohttp.ClientTimeout(total=2.0)
    connector = aiohttp.TCPConnector(limit=4, limit_per_host=4)
    session = aiohttp.ClientSession(
        timeout=timeout,
        connector=connector,
        trust_env=False,
    )
    store = KeyStore(jwks_url, session)
    service = CheckService(store, issuer, audience, clock_file)

    app = web.Application(client_max_size=MAX_BODY_BYTES)
    app.router.add_route("*", "/", service.handle)
    app.router.add_route("*", "/{tail:.*}", service.handle)

    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    fetch_task = asyncio.create_task(store.run(), name="jwks")
    try:
        with contextlib.suppress(asyncio.TimeoutError):
            await asyncio.wait_for(store.wait_first(), timeout=3.0)
        site = web.TCPSite(runner, "127.0.0.1", port)
        await site.start()
        await asyncio.Event().wait()
    finally:
        fetch_task.cancel()
        with contextlib.suppress(asyncio.CancelledError, Exception):
            await fetch_task
        with contextlib.suppress(Exception):
            await runner.cleanup()
        await session.close()


if __name__ == "__main__":
    asyncio.run(main())
