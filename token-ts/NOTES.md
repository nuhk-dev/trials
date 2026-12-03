# How it stays correct

- Default is no: every check path returns 401 unless each rule passes; any exception during a check becomes 401.
- Base64url parts are canonical only if re-encoding the decoded bytes gives back the exact input (no padding, unused bits zero).
- Header and payload go through a strict RFC 8259 parser (fatal UTF-8, no BOM, no lone surrogates) that refuses any repeated name at any depth.
- Claims are checked before key lookup, so junk tokens never cause key fetches. Times use only `$CLOCK_FILE`, read on each check; if it is unreadable or not a whole number, the answer is 503.
- Keys come from JWK members only (`n`/`e`, `crv`/`x`/`y`); each key is checked for kind, size (RSA >= 2048 bits, P-256, Ed25519), `alg` and `use`. A `kid` that appears twice is unusable. A bad key is skipped without affecting the others.
- The key set is replaced whole, only after a good fetch: status 200, at most 256 KB, finished within 2 s, valid JSON with a `keys` array. Redirects are never followed (plain `http.get`).
- Fetches run every 5 s, start to start, and every 1 s after a failure. A removed key is gone at the next fetch, within about 5 s.
- If there has been no good fetch for 20 s (monotonic clock), every check is 503.
- An unknown kid waits for an on-demand fetch that starts after the check arrived. These fetches are shared, at most one per second.
- Fetch results carry sequence numbers, so an older fetch never overwrites a newer set.
- A known kid never waits on the network. Server header, request and idle timeouts stop slow clients, and bodies are capped at 64 KB.
