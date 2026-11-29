# Lease service — correctness notes

- Durable state is one append-only log, `state.log`, in `$DATA_DIR`. Every mutation appends a full snapshot record for that camera as a single JSON line, then `fsync`s before the handler may answer 200.
- On restart the log is replayed; bytes after the last newline are a torn, unacknowledged write and are ignored. The log is then atomically compacted (temp file, fsync, rename, dir fsync).
- One mutex covers every state transition. Acquire's "is it free?", token allocation (`last+1`), append and fsync happen in one critical section, so simultaneous acquires have exactly one winner and tokens only rise.
- Expiry is an absolute Unix-ms deadline persisted with the lease, so downtime neither extends nor shortens it. A lease is live only while `now < expiry`.
- `last` is the highest token ever issued and is persisted even across release/expiry, so `/write` fences on the newest token for the camera's lifetime.
- Bodies are read with a 64 KiB cap before any lock is taken, so a slow or silent client cannot block other clients; `net/http` serves connections concurrently.
