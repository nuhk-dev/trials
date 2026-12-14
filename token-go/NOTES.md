# How it stays correct
- Answers no (401) on anything broken: non-canonical base64url (decoded segments are re-encoded and compared), non-object header/payload, repeated JSON names at any depth (token-stream parser), bad header alg/typ/kid, present crit, any claim, time, grant-shape or signature failure.
- jku/jwk/x5u/x5c in a header are never read; keys come only from the JWKS at $JWKS_URL (parsed with lestrrat-go/jwx; signature checks use Go's crypto).
- The JWKS body must be valid UTF-8 as raw bytes (Go's decoder sanitizes invalid bytes, so check first), one strict JSON object with a "keys" array; anything else fails the fetch and keeps the last good set. Within a valid body each entry is screened on its own from its raw JSON: non-objects, a missing/non-string kty, non-string kid/alg/crv, and a stated use that is not the string sig are skipped; one bad entry never rejects the set.
- A key is usable only if its kind matches alg (RSA>=2048 / P-256 EC with crv P-256 and an on-curve point / OKP with crv Ed25519), and its stated alg equals the token's; two keys with one kid make that kid unusable (kept and refused).
- The clock file is read as one integer for every check; exp gets 30 s of leeway, nbf 30 s, iat 30 s of future, and exp-iat is capped at 3600 s.
- Key set: fetched at start, then every 5 s; failures keep the last good set and retry every 1 s; bodies over 256 KB, non-200s, redirects and >2 s responses are failures.
- An unknown kid triggers one fetch (rate-limited to 1/s overall) that the check waits for; a kid known not to work needs no fetch.
- With no good fetch for 20 s (or ever), every check is 503; a slow key server only ever delays checks for unknown kids, never known ones.
- Routing: POST /check only; 400 for any other body, 404 for other paths, 405 for other methods. Nothing is written to disk.
