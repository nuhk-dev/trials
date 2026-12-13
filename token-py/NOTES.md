# How the token check stays correct
- Default is no: any parse, key, claim, time, clock or staleness failure gives 401/503, never a grant.
- JWS parsed by hand: <=8192 chars, exactly 3 parts, canonical base64url (no padding, re-encode catches
  unused bits); header/payload strict JSON in UTF-8: no name repeated at any depth, no NaN/Infinity.
- Header: alg RS256/ES256/EdDSA, typ at+jwt (any case), non-empty kid, crit refused; jku/jwk/x5u/x5c ignored.
- Keys from $JWKS_URL via cryptography: kind must match alg (RSA>=2048, EC P-256, Ed25519); key's own
  alg/use checked; two parsed keys under one kid make that kid unusable; bad keys skipped, not fatal.
- Claims: exact iss; aud string equal or array containing; sub non-empty; exp/iat/nbf finite numbers >= 0;
  30 s skew: refused from exp+30, before nbf-30, when iat > now+30, and when exp > iat+3600. grants =
  array of objects with exactly action and camera (strings); exact action + exact camera or "*" => 200, else 403.
- Time from $CLOCK_FILE, re-read every check; unreadable => 503. Nothing is kept on disk.
- Refresher: fetch at start, every 5 s (1 s after failure), 2 s timeout, no redirects, 256 KB cap, last
  good set kept; >20 s without a good fetch (or ever) => every check 503.
- Unknown kid => immediate fetch (at most one per second), the check waits for it; known kids never
  fetch, so a slow server blocks nothing; removed keys refused within the 5 s refresh (<6 s).
- Threading HTTP server, keep-alive, socket timeouts; body/path/method checked before any key work.
- JWK parse + verify (RSA-PKCS1, ECDSA raw R||S, Ed25519) via the official cryptography + requests libs.
