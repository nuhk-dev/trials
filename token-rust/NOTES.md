# Notes

- The JWS must split into exactly three parts; each part is checked against the base64url alphabet, decoded, re-encoded, and compared, so padding, non-zero unused bits, and alternate spellings are rejected.
- Header and payload are parsed by a JSON visitor that rejects repeated names at every nesting level; both must be objects.
- Header rules run before key use: alg allow-list, case-insensitive typ, non-empty kid, and any crit field is refused. jku/jwk/x5u/x5c are ignored.
- Signatures use ring: RSASSA-PKCS1-v1_5/SHA-256 for RSA >= 2048 bits, fixed-format ECDSA P-256/SHA-256, and Ed25519.
- JWKS keys are validated one by one; a bad key, unsupported use/alg, or duplicate kid makes only that kid unusable.
- A background thread fetches immediately, every 5s after success, and every 1s after failure; each fetch is abandoned after 2s and a good set is kept for at most 20s.
- Unknown kids trigger at most one on-demand fetch per second and wait for it; known kids never wait on the key server.
- The clock file is read on every check; unreadable or non-integer content is 503.
- Time and claim boundaries are exact, including 30s skew and the 3600s exp-iat limit.
- The server is thread-per-connection with bounded reads, so slow clients and the key server cannot block other checks.
