# Notes

- Every rejection path returns before any grant is considered; only a fully
  parsed, signed, in-time token with a matching grant reaches `200`.
- Token parts are decoded with a strict base64url engine and re-encoded to
  reject non-canonical spellings; the clock is re-read on every request.
- Header and payload are parsed by a custom serde visitor that rejects a
  repeated object name at any depth.
- JWKs are parsed per key; a bad key is skipped, two valid keys sharing a
  `kid` disable that `kid`, and the remaining keys stay usable.
- A single background scheduler owns all fetches: 5 s refresh, 1 s retry
  after failure, 2 s timeout, no redirects, 256 KB cap.
- Unknown kids enqueue a rate-limited (max one per second) fetch; the request
  waits on a completion signal, while known-kid requests never wait.
- `last_good` older than 20 s (or absent) makes every check `503`.
