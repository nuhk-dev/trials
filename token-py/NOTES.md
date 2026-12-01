# Notes

- Standard-library HTTP (thread per connection) plus pinned `cryptography`; nothing is written to disk.
- The listener binds before the first JWKS fetch, so it accepts immediately even when keys are down.
- JWKS fetch: 2 s deadline, no redirects, 256 KiB cap; a body shorter than its Content-Length is a failed answer, and any bad response keeps the last good set.
- Fetch loop: every 5 s after success, every 1 s after failure; unknown kids request an immediate fetch, coalesced and throttled to one per second.
- Checks take a short lock only to copy a key snapshot; network I/O never holds it, so known kids never wait.
- Every check is 503 when the clock is unreadable or the last good fetch is 20 s old or older.
- JWS parts must be canonical base64url (alphabet, no padding, zero unused bits); header and payload must be duplicate-free UTF-8 JSON objects.
- Header rules (alg/typ/kid/crit) and claim rules (iss/aud/sub/times/grants) run before signature work.
- Keys are checked per algorithm (RSA >= 2048 bits, P-256, Ed25519), honoring alg/use; duplicate kids are disabled.
- ES256 raw r||s is converted to DER, EdDSA requires 64-byte signatures, and all crypto failures are 401.
- Authorization requires an exact action match and either the exact camera or "*"; otherwise 403.
- Time checks use the clock file read for each check and the specified 30 s and 3600 s boundaries.
