# Notes

- Python 3.13, aiohttp (async server + JWKS client), cryptography for JWS checks.
- Every `/check` re-reads `CLOCK_FILE`; unreadable or non-integer content is 503.
- Strict token parsing: three canonical unpadded base64url parts, <=8192 chars,
  UTF-8 JSON objects, duplicate names rejected at every depth, `crit` refused.
- Only RS256, ES256 and EdDSA (Ed25519) are accepted; `typ` is compared
  case-insensitively to `at+jwt`; `jku`/`jwk`/`x5u`/`x5c` are ignored.
- JWKS fetched at start, then every 5s; failures keep the last good set and retry
  after 1s. 2s timeout, no redirects, 256 KB cap. No good fetch for 20s => 503.
- Unknown `kid` triggers one coalesced fetch (max one per second); known kids never
  wait on the fetch lock, so a slow key server cannot delay them.
- Duplicate kids, wrong kty/alg/use, short RSA, non-P-256 or non-Ed25519 keys are
  unusable; a bad key does not disable its siblings.
- Claims and grants are deny-by-default; only an exact action/camera match returns 200.
