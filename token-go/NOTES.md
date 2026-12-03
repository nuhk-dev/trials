# How it stays correct
- Default is no: every check path returns 401/403/503 unless all rules pass; 200 is the last line of `check`.
- Order: bad body 400, clock unreadable 503, no good key fetch in 20 s (or ever) 503, token rules 401, grants 403.
- Base64url parts must contain only `A-Z a-z 0-9 - _`, decode strictly, and re-encode to the same text (canonical).
- JSON (header, payload, body, each JWK) goes through one strict parser: valid UTF-8, one value, no repeated names at any depth.
- Header: alg in {RS256, ES256, EdDSA}, typ `at+jwt` (ASCII case-insensitive), non-empty kid, `crit` refused; jku/jwk/x5u/x5c ignored.
- Times use only the clock file, read per check; numbers must be finite and >= 0; exp/iat/nbf with 30 s leeway, exp - iat <= 3600.
- Keys: each JWK is checked on its own (kind matches alg, RSA >= 2048 bits, P-256 point on curve, Ed25519 32 bytes, alg/use rules);
  a bad key is dropped alone; a kid seen twice is stored as unusable.
- Key set lives in an atomic pointer: checks with known kids never wait on the network.
- Background fetch every 5 s (start to start) after success, 1 s after failure; 2 s timeout, 256 KB cap, no redirects, only 200.
  A set that is not strict JSON, has no `keys` array of objects, or has no usable key is a failed fetch: the last good set stays.
  Newer fetches win (sequence numbers). Removed keys vanish within ~5 s.
- Unknown kid: join or schedule one shared on-demand fetch, started at most once a second overall; the check waits, then rechecks.
- HTTP server has header/read/write timeouts and a 1 MB body cap; one goroutine per connection, so slow clients block nobody. Stdlib only; nothing on disk.
