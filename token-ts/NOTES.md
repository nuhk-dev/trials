# How it stays correct

- Deny by default: one verifyToken funnel; any rule failure yields 401.
- Compact JWS checked literally: ≤8192 chars, 3 canonical base64url parts (alphabet,
  length%4≠1, unused bits zero); UTF-8 decode is fatal and keeps a BOM (ignoreBOM) to reject it.
- Hand-written strict JSON parser (header, payload, body) rejects BOM, trailing junk,
  comments, NaN/Infinity/1e999, over-nesting and any name repeated at any depth (escapes
  decoded before comparing); JSON.parse can't. Objects get null prototypes.
- Signature via WebCrypto (jose importJWK); key kind/size/alg/use enforced before import;
  broken keys and duplicate kids mark only that kid unusable.
- jku/jwk/x5u/x5c headers are never used: no token URL is fetched, header key material is
  never trusted; verification uses only the kid's key from the fetched set.
- Time from $CLOCK_FILE, reread per check; 30s leeway (exp+30, nbf−30, iat+30, ≤3600 life).
- Keys: 5s refresh, 1s retry, 2s deadline, 256KB cap, no redirects; last good set kept;
  >20s without a good fetch => 503. Unknown kid: awaited shared fetch, 1/s; a known kid never
  waits on the network. Grant: exact action + (exact camera or "*").
- HTTP: unknown path => 404 for any method; /check with non-POST => 405; strict body => 400.
