# Correctness notes

- SQLite WAL with `synchronous=FULL` and `fullfsync=ON`; `200` only after commit+fsync.
- One writer assigns `MAX(n)+1` in the change transaction; rollback leaves no gap.
- `keys` stores SHA-256 of `(op,id,data)` plus `n` atomically, for permanent retries.
- A different request with a used key is `409`; a `404` remove does not use the key.
- `current` holds live ids, making remove existence checks exact.
- `SQLITE_FULL`/`SQLITE_IOERR` rolls back and returns `507`; readers never write.
- Space returning lets later commits succeed without a restart.
- Readers stream rows by primary-key range in small batches, bounding memory.
- Waiters use a condition variable; no database lock is held while waiting.
- The writer publishes `last` under that condition atomically with commit.
- One thread per connection keeps slow or silent clients from blocking others.
