# How it stays correct
- Fail closed: wrong/unclear → 401, clock or key-set unavailable → 503; only a verified token with an exact grant gives 200.
- Signature math is official node:crypto; format layers are hand-written because no library (e.g. jose) enforces the needed strictness.
- base64url accepted only if decode+re-encode reproduces the segment: unpadded, canonical, unused bits zero; fatal TextDecoder forces UTF-8.
- A hand-written JSON parser (none mainstream catches this) rejects repeated names at any depth and numbers like 1e999.
- Keys indexed per kid: two keys with one kid are unusable; broken/non-sig/wrong-kind keys (RSA<2048, EC non-P-256, OKP non-Ed25519, stated alg/use mismatch) are skipped without stopping others; key alg is matched against header alg.
- Clock file re-read and integer-checked per check; exp/nbf/iat ±30 s and exp−iat ≤ 3600 s use that reading only.
- JWKS: 2 s timeout, no redirects, ≤256 KB, 5 s refresh, 1 s retry, last good set kept; unknown kid triggers one shared awaited fetch, ≤1/s; >20 s without good fetch → 503; removed key refused via 5 s refresh + kid fetch (<6 s).
- Known-kid checks never touch the network and all I/O is async, so a hanging key server or silent client delays nothing.
- Env-tunable timers for tests (spec defaults): TTS_FETCH_INTERVAL_MS, TTS_RETRY_MS, TTS_KID_MIN_INTERVAL_MS, TTS_STALE_MS, TTS_FETCH_TIMEOUT_MS.
