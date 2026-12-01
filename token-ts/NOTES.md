# Notes

- The listener starts before the first key fetch, so it accepts connections even when the key server is unreachable.
- Every check re-reads CLOCK_FILE and applies exp/nbf/iat to that snapshot; an unreadable clock is 503.
- A strict UTF-8 decoder and custom JSON parser reject bad bytes and duplicate names at every depth.
- Each JWS part must be base64url and re-encode byte-for-byte, so padding and non-zero unused bits are refused.
- Only RS256, ES256 and EdDSA (Ed25519) with typ at+jwt (any case) and a non-empty kid are accepted; crit is refused.
- Keys are validated per kid (kind, curve, RSA bit length, alg, use); bad keys are ignored and duplicate kids are unusable.
- A good fetch replaces the key map atomically; a known kid never waits on the network.
- Fetches are single-flight, capped at 256 KiB, time out after 2 s, do not follow redirects, and retry after 1 s (5 s after success).
- An unknown kid awaits the in-flight fetch, with at most one fetch per second; 20 s without a good fetch means 503.
- Grant matching is exact on action and camera (or camera "*"); responses carry only the required JSON.
