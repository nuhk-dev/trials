# Correctness notes

State is one JSON file, `$DATA_DIR/state.json`, holding each camera's holder, expiry, and next token.
Every `200`-returning write (acquire/renew/release) mutates memory then persists the whole state before replying.
Persistence writes a temp file, `fsync`s it, then `rename`s it over the target and `fsync`s the directory; rename is atomic so a `kill -9` never sees a half-written file, and nothing already answered `200` is lost.
`next_token` is persisted and only ever increments, so a camera's tokens rise across restarts and `/write` can compare against the newest ever issued.
Leases store an absolute end time (unix millis); a lease is free once `now >= expiry`, checked lazily on each request, so leases die by the clock even while the process is down.
Restart never touches stored expiries, so it neither lengthens nor shortens a lease.
A single global mutex serializes all decisions, so among many simultaneous acquires exactly one wins.
The server handles each connection in its own thread with read/write timeouts, so slow or silent clients never block others; throughput needs only one fsync per accepted request.
