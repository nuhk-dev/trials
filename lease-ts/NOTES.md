# Correctness notes

- State is an append-only `$DATA_DIR/lease.log` of length-prefixed JSON records.
- Every successful mutation is written and `fsync`ed before its 200 is sent, so an acknowledged change survives `kill -9`.
- Startup replays records in order, rebuilding leases and each camera's highest token; a torn tail is detected by the length prefix, ignored, and truncated.
- Expiry is an absolute wall-clock timestamp, so downtime neither extends nor shortens a lease.
- A new token is `highest_ever_issued + 1`, and the highest is replayed from disk, so tokens strictly rise across restarts, expiry and release.
- All decisions run in one synchronous queue on Node's single thread, so concurrent acquires are ordered and exactly one wins.
- Decisions in one batch are appended together and share one `fsync` (group commit), keeping acquire throughput up on a slow disk.
- Request bodies are read asynchronously with a 64 KiB cap, so slow or silent clients only hold their own connection.
- Bad shapes are rejected with 400 before the queue; unknown paths are 404, wrong methods 405, oversized bodies 413.
