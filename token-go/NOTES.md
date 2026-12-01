# Notes

- One goroutine owns JWKS fetching; every check reads an immutable snapshot.
- A fetch is good only on HTTP 200 with a valid JWK Set (object, keys array of objects) <=256 KB within 2 s; redirects are not followed.
- Good fetches replace the set atomically; failures keep the last good set and retry after 1 s; success refreshes after 5 s.
- A check with no good fetch in 20 s (or ever) is 503.
- The clock file is read on every request; anything but a whole number is 503.
- Unknown kids share at most one fetch per second and wait for it; known kids never wait on the key server.
- Each JWS part is character-checked and strictly base64url-decoded; header and payload must be UTF-8 JSON objects with no duplicate names at any depth.
- Header requires alg RS256/ES256/EdDSA, typ at+jwt (any case), a non-empty kid, and no crit; jku/jwk/x5u/x5c are ignored.
- Each JWK is validated alone: kind, curve, RSA >=2048 bits, alg/use constraints; duplicate kids are unusable.
- Signature is verified before claims are trusted; iss, aud, sub, exp/iat/nbf windows and exp-iat <= 3600 are enforced.
- Grants must be arrays of exactly {action,camera} string pairs; matching is exact or camera "*".
- Everything defaults to deny: bad body 400, bad token 401, no grant 403, key/clock failure 503.
