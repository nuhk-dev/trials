# How it stays correct

- One asyncio event loop owns all state, so each decision (check + update) is atomic: of simultaneous acquires exactly one sees the camera free.
- Every change (acquire, renew, release) is appended as a JSON line to `$DATA_DIR/leases.log` and fsync'd before the answer is sent.
- Group commit: changes arriving while a write+fsync is in flight are batched into the next one, so a slow disk still serves many acquires a second.
- Every answer (including 409, 404 and GET /lease) first waits until all state it observed is on disk, so nothing reported is lost by `kill -9`.
- Leases store an absolute wall-clock expiry (ms since epoch), so downtime counts and restarts never lengthen or shorten a lease.
- Each camera keeps the highest token ever issued, also persisted; new tokens are that plus one, so tokens only rise for the life of the folder.
- `/write` answers 200 only when the token equals that highest-ever token.
- Startup replays the log, stops at a torn final record (a write never acknowledged), then writes a compact snapshot to a temp file, fsyncs it, renames it over the log and fsyncs the directory.
- The same snapshot-and-rename compaction runs when the log grows large, so startup stays fast.
- If a disk write fails the process exits rather than answer from state that is not durable.
- Slow or silent clients only stall their own connection (per-connection timeouts); bodies over 64 KiB get 413 and the connection is closed.
- Standard library only; no dependencies.
