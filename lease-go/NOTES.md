# Lease service — correctness notes

- One process-wide mutex serialises every lease decision, so an acquire has exactly one winner.
- State is an append-only WAL (`wal.log`); each record is length + CRC32 + JSON, so a torn `kill -9` tail is detected and truncated at startup.
- Every mutation is written and `fsync`ed before the handler returns `200`; no acknowledged state can be lost.
- Records store absolute Unix-millisecond expiry, not a duration, so a restart neither lengthens nor shortens a lease.
- Replay rebuilds leases and sets `lastToken[camera]` to the highest token ever issued, so tokens only rise and `/write` fences stale writers.
- `renew` and `release` require the matching holder and token and an unexpired lease; everything else is `409`.
- `/lease` and `/write` are read-only and take the mutex only briefly.
- Request bodies are decoded and validated before locking; responses are written after unlocking, so slow or silent clients never block the state machine.
- The listener binds after WAL replay, which is linear in the WAL and far under the 10-second startup budget.
