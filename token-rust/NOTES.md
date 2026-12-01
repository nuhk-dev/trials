# Token check

- Strict compact-JWS parse: exactly three parts, canonical unpadded base64url, UTF-8 JSON objects, duplicate names rejected at every depth.
- Header must be RS256/ES256/EdDSA, typ at+jwt in any case, non-empty kid; crit is refused; jku/jwk/x5u/x5c are ignored.
- JWKS is parsed per key: wrong kind/alg/use or duplicate kid makes only that kid unusable. An absent kid triggers at most one fetch per second and the check waits.
- Fetching is immediate at start, then every 5s; failure keeps the last good set and retries after 1s. Redirects are not followed, timeout is 2s, body cap is 256 KiB.
- Known-kid checks never take the fetch lock; they use a short snapshot of an Arc key set, so a slow key server cannot delay them.
- No good fetch for 20s (or ever) makes every check 503. The clock file is read on every check; unreadable means 503.
- exp/iat are required, nbf optional; all are finite non-negative JSON numbers. 30s skew is applied, and exp later than iat+3600 is refused.
- iss, aud and sub are checked exactly. Grants must be objects with exactly action and camera; access needs an exact action and camera or "*".
- Manual HTTP/1.1 accepts Content-Length or chunked bodies, one thread per connection; slow clients only occupy their own thread.
