# How it stays correct
- SQLite in $DATA_DIR, WAL, `synchronous=FULL`: COMMIT fsyncs before a `200`,
  so a power cut only loses requests never answered. Disk full fails the
  commit; the writer rolls back and reopens, `507` is returned and nothing
  added, while readers (separate read transactions) and restarts still work.
- All writes run in one `BEGIN IMMEDIATE` transaction under one writer lock,
  with `n = MAX(n)+1`; aborts release `n`, so numbers are gap-free forever.
- Idempotency: a `keys` table maps key -> (n, sha256 of request): same key +
  same body returns the stored `n`, different body is `409`; all on disk, so
  it survives restarts. A `present` table tracks existing ids; a `404`
  remove records nothing, so a retried remove can still succeed later.
- Only the highest `n` and a condition variable are in RAM; the log, indexes
  and key map stay on disk, so memory is constant however large the feed.
- Long-poll readers wait on a condition variable, not the database, so 150
  waiters are just parked threads and never block the writer.
