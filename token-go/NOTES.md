# Notes

- Shape errors (path/method/body) get 404/405/400 before any token work; the clock and key freshness are checked next and give 503.
- Every token is parsed strictly: 8192-byte cap, exactly three dot-separated parts, charset-checked canonical unpadded base64url, UTF-8 JSON objects, and duplicate-name rejection at every depth.
- Claims are read once from that parsed tree and checked against $ISSUER/$AUDIENCE, required exp/iat, optional nbf, the 30s skew, and the 3600s exp-iat cap using a fresh $CLOCK_FILE read per request.
- JWKS keys are parsed independently; unparseable, wrong-use, wrong-size, wrong-curve, and duplicate-kid keys are quarantined without blocking the rest.
- Polling starts immediately and repeats every 5s (1s after a failure), with a 2s timeout, no redirects, and a 256KB cap; a bad response leaves the last good set in place.
- A kid absent from the snapshot triggers one coalesced fetch per second and waits for it; present kids are looked up from the immutable snapshot under RLock and never wait on the network.
- Staleness is measured from the last good fetch; after 20s without one every check is 503.
- The process only reads $CLOCK_FILE and $JWKS_URL and writes nothing to disk.
