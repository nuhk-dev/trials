# NOTES — how the token check stays correct

- Deny-by-default: every failure path answers 400/401/403/404/405/503; only the full happy path gives 200.
- Strict parsing: token ≤8192 chars, three base64url parts, each in the one canonical spelling (re-encoding the decoded bytes must reproduce it exactly); header and payload bytes are decoded as strict UTF-8 by hand — json.loads(bytes) would sniff a BOM or UTF-16/32 and accept them — then parsed with duplicate-name, NaN/Infinity and deep-nesting rejection.
- Header: alg must be RS256/ES256/EdDSA, typ must equal at+jwt case-insensitively, kid must be a non-empty string, any crit is refused; jku/jwk/x5u/x5c are never read for key material.
- Keys: a kid is usable only with exactly one parseable key of the kind alg needs (RSA ≥2048, EC P-256, Ed25519) whose alg/use fields, when present, agree; duplicates or broken keys poison only that kid.
- Time: the clock file is read per check as a non-negative whole number (else 503); 30 s skew leeway on exp/nbf/iat, iat ≤30 s future, exp−iat ≤3600.
- Fetch: background thread; at start and every 5 s; 2 s timeout; ≤256 KB; redirects refused; the body must match its declared Content-Length exactly — http.client.read() returns a truncated response silently, so a cut-off key set counts as a failed fetch; on failure the last good set is kept and retry moves to each second.
- Unknown kid: one immediate fetch, throttled to ≤1/s across all misses; the waiting check uses its result; known-kid checks never touch the network.
- Staleness: no good fetch for 20 s (or ever) makes every check 503; a removed key disappears with the next ≤5 s refresh, so refusal is within 6 s.
- Threaded keep-alive HTTP/1.1 server bound before anything else, so it listens within 10 s no matter the key server; a slow client only holds its own thread.
