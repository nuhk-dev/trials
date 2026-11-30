# Change feed — how it stays correct
- One append-only `$DATA_DIR/log` with length+CRC32 framing; startup truncates
  the first incomplete/corrupt tail, so n = 1,2,3,... never has gaps.
- Each batch is written and fsynced before publication or a 200, so a change a
  reader saw (or that was acked) is already durable and never altered.
- /since preads committed records via a sparse offset index (one per 128
  records); payloads stay on disk, keeping memory bounded as the feed grows.
- One writer group-commits; on write/fsync failure (disk full) the batch is
  truncated, nothing is published, requests get 507, and later writes retry on
  the same fd once space returns — no restart needed.
- Idempotency is rebuilt at startup: key hash -> (first n, request fingerprint).
  Same key+request returns n; a different request is 409; a 404 remove uses no
  key. Live ids are tracked as hashes so remove knows what exists now.
- Readers snapshot under a mutex, then pread unlocked; waiters block on a
  condvar holding no lock, so 150 waiters and slow clients do not block others.
