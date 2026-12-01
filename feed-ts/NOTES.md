# Change feed notes

- One append-only WAL in `$DATA_DIR/wal.log`. Each frame has a length and CRC32; every write batch ends with a commit frame holding the batch's absolute end offset.
- A change's number and `last` advance only after the batch is written and fsynced, so every 200 is durable and unacknowledged bytes stay invisible.
- Replay promotes a batch only when its commit frame, every CRC and the exact number sequence validate; otherwise it truncates at the previous commit. A torn power-loss batch is all-or-nothing and numbering stays gap-free.
- Keys are stored in the records, so replay rebuilds idempotency exactly: same key+request returns the first `n`, anything else is 409, and a 404/507 writes nothing so it uses no key.
- Writes are serialised and batched behind one fsync; on write/fsync failure the unacknowledged tail is truncated back and the request gets 507, and later writes retry so writing resumes when space returns.
- Memory is bounded: only one offset per 128 changes is kept (reads scan forward a few frames, skipping commit frames), and the key/id indexes are open-addressed typed arrays holding a hash plus the record number.
- GET responses stream one record at a time with backpressure, so slow readers do not grow memory or block the writer; long-polls are timers, not blocked threads.
- Replay reads hashes from the raw WAL bytes without allocating strings, keeping restart memory and time flat as the feed grows.
