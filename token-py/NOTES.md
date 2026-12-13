# How the token check stays correct

- Default is no: any parse, key, claim, time, clock or staleness failure gives 401/503, never a grant.
- JWS parsed by hand: at most 8192 chars, exactly 3 parts, canonical base64url (no padding, re-encode
  catches unused bits), header/payload strict JSON in UTF-8, no name repeated at any depth, no NaN/Infinity.
- Header: alg RS256/ES256/EdDSA, typ at+jwt (any case), non-empty kid, crit refused; jku/jwk/x5u/x5c ignored.
- Keys come only from $JWKS_URL via PyJWK/cryptography: kind must match alg (RSA>=2048, EC P-256, Ed25519);
  key's own alg/use checked; two parsed keys under one kid make that kid unusable; bad keys are skipped, not fatal.
- Claims: exact iss; aud string equal or array containing; sub non-empty; exp/iat/nbf finite numbers >= 0;
  30 s skew: refused from exp+30, before nbf-30, when iat > now+30, and when exp > iat+3600.
- grants: array of objects with exactly action and camera (strings); exact action and exact camera or "*" => 200, else 403.
- Time comes only from $CLOCK_FILE, re-read for every check; unreadable clock => 503. Nothing is kept on disk.
- Refresher thread: fetch at start, every 5 s (1 s after failure), 2 s timeout, no redirects, 256 KB cap,
  last good set kept; more than 20 s without a good fetch (or ever) => every check 503.
- Unknown kid triggers an immediate fetch (at most one per second) and the check waits for it; known kids
  never fetch, so a slow key server holds up nothing; a removed key is refused within the 5 s refresh (< 6 s).
- Threading HTTP server with keep-alive and socket timeouts; body/path/method checked before key work.
