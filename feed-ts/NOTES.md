# Change feed — how it stays correct

- `state.last` (high-water mark) equals the number of committed records; the next change gets `n = last + 1`.
- A put appends `[len][payload][crc32]`, then `fsync`s the file; only after a successful fsync is `last`, the offset index and the dedup table updated and `200` returned.
- Because every `200`'d change is on disk before the reply, it is never lost or altered (append-only, fixed positions).
- On restart the log is replayed; a record whose length/crc cannot be verified is a torn tail from a mid-write failure and is truncated, so numbers never gap.
- `n` is a record's position, which never changes, so a reader that has seen `n` is never later shown a change numbered `n` or below.
- Dedup stores `hash(key) -> {hash(request), n}` inside each record, so retries are safe forever across restarts: same key+request returns the first `n` and adds nothing; a different request is `409`.
- A full disk makes the write fail with `ENOSPC` -> `507` with nothing added; reads and restart still work, and writing resumes when space returns, without a restart.
- Memory holds only an offset index and the compact key map (bytes per change); the stored data is streamed from disk, so memory stays small no matter how long the feed is.
- Requests are fully async and independent; a slow or numerous client cannot hold up others, and waiters are woken only on commit.
