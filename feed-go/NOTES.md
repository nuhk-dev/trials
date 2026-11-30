# How it stays correct

- One append-only log in `$DATA_DIR`. Each record is `len|CRC32|payload`; recovery stops at the first torn or bad record and truncates that tail, so numbering always resumes at the last valid `n` with no gaps.
- Every put/remove is written and fsynced before its `200` is sent. A single writer goroutine batches concurrent mutations and pays one fsync per batch.
- `n` is assigned only inside that writer, from the last committed record. A failed batch is truncated back to the previous end and answered `507`, so nothing is added and the same numbers are reused.
- Committed bytes are never rewritten, so a change that was answered or read cannot be lost or altered.
- The in-memory index stores only `(offset,size)` per change plus SHA-256 sets/maps for live ids and idempotency keys; bodies stay on disk and `/since` streams them, so memory does not grow with data size.
- Idempotency keys are stored in the log (and indexed by SHA-256) with a fingerprint of the request: the first `n` is returned forever, a different request with the same key is `409`. A remove that finds no id returns `404` without recording the key.
- Long-poll readers wait on a broadcast channel closed at commit; locks are held only for short index copies, so slow or numerous clients cannot block writers.
- On disk-full the writer truncates its uncommitted bytes and answers `507`; reads, restart, and later writes (once space returns) keep working.
