# Token check (TypeScript, Node 24)

- Strict JWS parse: exactly three unpadded canonical base64url parts (unused bits zero, no other characters).
- A hand-written JSON parser rejects duplicate names at any depth, non-object roots, and malformed UTF-8.
- Header is pinned to RS256/ES256/EdDSA, `typ` at+jwt in any case, non-empty `kid`; `crit` is refused; `jku`/`jwk`/`x5u`/`x5c` are ignored.
- JWKS keys are checked per key for kind, curve/size, `alg` match, and `use: sig`; bad keys are skipped, and a kid with more than one usable key is unusable.
- JWKS is fetched at start and every 5 s (start-to-start), with a 2 s timeout, 256 KB cap, and no redirects; failures retry after 1 s and keep the last good set.
- Unknown kids wait for a fetch, limited to one unknown-triggered fetch per second; known kids never wait on the key server.
- No good fetch for 20 s (or ever) makes every check 503.
- The clock file is re-read on every request; its integer value drives the exp/nbf/iat windows.
- Everything else is closed: any parse, key, signature, claim, or grant failure is 401, and no grant match is 403.
