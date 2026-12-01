# Notes

- Path/method/body shape is checked first (404/405/400), then a fresh $CLOCK_FILE read and key freshness (503); no token work happens before those.
- Tokens are capped at 8192 bytes, split into exactly three parts, and each part must be canonical unpadded base64url; header and payload are strict UTF-8 JSON objects with no repeated names at any depth and no unpaired surrogate escapes.
- Claims are read once: alg/typ/kid/crit rules, exact iss, aud string or string array, non-empty sub, and required exp/iat with optional nbf checked against the per-request clock and the 30s/3600s bounds.
- The signature is verified only with a key from the key set whose type, stated alg, and stated use match; unusable, malformed, and duplicate-kid keys are quarantined without blocking others.
- Keys are fetched at start and at least every 5s (an unknown-kid fetch counts as a refresh), retrying 1s after any failure; each fetch has a 2s deadline, no redirects, and a 256KB cap, and a bad answer leaves the last good snapshot in place.
- Snapshots are immutable maps swapped under one lock; a known kid is answered from the snapshot without any network wait.
- An unknown kid joins or starts one coalesced fetch and waits for it, while unknown-triggered fetches are limited to one per second overall.
- Staleness is measured from the last good fetch; after 20s without one every check is 503. The first check waits at most 500ms for the initial fetch so a fresh process can answer.
- Refusals are empty JSON; the process reads only $CLOCK_FILE and $JWKS_URL and writes nothing to disk.
