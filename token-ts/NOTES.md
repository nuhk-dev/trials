# How it stays correct

- Deny by default: every check funnels through one verifyToken; any failure of any rule yields 401.
- Compact JWS is checked literally: ≤8192 chars, 3 parts, each canonical base64url
  (alphabet, length%4≠1, unused bits zero); header/payload decoded as fatal UTF-8.
- A hand-written strict JSON parser rejects trailing junk, bad numbers and any name
  repeated at any depth (JSON.parse cannot). Objects are built with null prototype.
- Signature goes to WebCrypto via jose's importJWK; alg selects the scheme (RSASSA-PKCS1-v1_5,
  ECDSA P-256/SHA-256, Ed25519). Key kind/size/alg/use enforced before import; broken keys and
  duplicate kids mark that kid unusable without touching the others.
- Time rules use only the value read from $CLOCK_FILE on every check; 30s leeway applied as
  specified (exp+30, nbf−30, iat+30, exp−iat≤3600).
- Keys: fetched at start, refreshed every 5s, retried every 1s on failure; fetch has a 2s
  deadline, 256KB stream cap, no redirects, strict JSON. Last good set is kept; >20s without
  a good fetch (or ever) => 503. A 5s refresh is well inside the 6s refusal for removed keys.
- Unknown kid triggers one shared fetch and the check awaits it, rate-limited to 1/s overall;
  known-kid checks never await the network, so a hanging key server never blocks them.
- Grant match: exact action and (exact camera or "*"). HTTP layer: POST /check only,
  strict body typing (400), fixed 404/405 routing, no per-request disk writes.
