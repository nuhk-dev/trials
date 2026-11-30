# Change feed - how it stays correct

- Every change is a row in SQLite; `200` is sent only after `COMMIT` with `synchronous=FULL` (WAL) returns.
- `n` is an explicit `INTEGER PRIMARY KEY` taken from the last committed `n`, so a rolled-back batch uses no numbers: 1,2,3... with no gaps.
- `idem` (key -> request hash, n) and `present` (live ids) change in the same transaction as the change row.
- Same key + same hash returns the stored `n`; same key + different hash is 409. A 404 remove writes nothing and uses no key.
- SQLITE_FULL (and any commit error) rolls the batch back and answers 507; writes resume when space returns, without restart.
- Reads stream batches of `n > cursor ORDER BY n LIMIT` with backpressure, so memory and slow clients stay bounded.
- Waiting readers are in-memory timers woken only by committed numbers; they hold no DB lock and 150 can wait.
- Writers arriving in one event-loop turn share one transaction and one fsync.
