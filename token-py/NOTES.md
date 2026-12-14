# How the token check stays correct
- Default is no: any parse, key, claim, time, clock or staleness failure gives 401/503, never a grant.
- No good fetch within 20 s (or ever) => every check answers 503 first, before token parsing, even a
  garbage token; clock file unreadable => 503. Refused answers never crash: decide() is fenced per request.
- JWS parsed by hand: <=8192 chars, exactly 3 parts, canonical base64url (no padding, re-encode catches
  unused bits); header/payload strict JSON in UTF-8: no name repeated at any depth, no NaN/Infinity.
- Header: alg RS256/ES256/EdDSA, typ at+jwt (any case), non-empty kid, crit refused; jku/jwk/x5u/x5c ignored.
- Keys: kind must match alg (RSA>=2048, EC P-256, Ed25519); key's own alg/use checked; two parsed keys under
  one kid make that kid unusable; bad keys skipped, not fatal.
- Claims: exact iss; aud string equal or array of strings containing (any non-string => refuse); sub
  non-empty; exp/iat/nbf numbers >= 0 kept as ints (400-digit ints never touch float math); 30 s skew:
  refused from exp+30, before nbf-30, when iat > now+30, exp > iat+3600. grants = objects with exactly
  action and camera (strings); exact action + exact camera or "*" => 200, else 403.
- Refresher thread: fetch at start, every 5 s (1 s after failure), 2 s total deadline per fetch (raw-socket
  wall-clock, so a byte-dribbling server cannot stall it), no redirects, 256 KB cap, last good set kept.
- Unknown kid => immediate fetch (at most one per second), that check waits for it; known kids never fetch,
  so a hanging key server holds up nothing; removed keys refused within the 5 s refresh (<6 s).
- Threading server, keep-alive, listen backlog 256 (30+ clients overflow the kernel default and stall
  ~1 s); path routed first: non-/check 404, non-POST /check 405, bad body 400. Crypto via cryptography.
