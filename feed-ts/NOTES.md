# Notes

- SQLite (Node's built-in `node:sqlite`) runs in WAL mode with `synchronous=FULL` and `fullfsync=ON`; a 200 is sent only after COMMIT returns.
- Every put/remove, its `present` update and its key record are one transaction, so a rollback leaves no number gap.
- `n` is always the highest existing number plus one; change rows are append-only and are never updated or deleted.
- Successful keys store a SHA-256 of (op,id,data) plus their n. A matching retry returns n; a mismatch is 409; a 404 records no key.
- `since` reads rows from SQLite one at a time, so payloads are never retained in process memory; SQLite cache is capped at 8 MB and mmap is disabled.
- Readers waiting on `wait_ms` are parked in a Set and woken only after a committed change; 150 waiters cost only timers.
- Response writes honour backpressure, so slow clients cannot block the event loop or other requests.
- Disk-full SQLITE_FULL rolls back the transaction and returns 507; the connection remains usable and later writes retry normally.
- WAL auto-checkpoint is off; a best-effort passive checkpoint runs every 64 commits and its errors are ignored.
- On restart SQLite replays committed WAL frames, preserving numbering and key memory without a scan or rebuild.
