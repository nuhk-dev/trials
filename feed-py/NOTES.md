# How it stays correct
- SQLite in $DATA_DIR, rollback journal (never WAL), `synchronous=FULL`: a
  commit fsyncs the journal then the database before a `200`, so a power cut
  only loses requests never answered. Writes run one `BEGIN IMMEDIATE`
  transaction under one writer lock, `n = MAX(n)+1` inside it; a failed
  commit rolls back, so numbers never skip, even after crashes or 507s.
- Full disk: the journal or database cannot be written, so the commit fails;
  the writer rolls back (unlinking the journal always works) and reopens,
  `507` is returned and nothing added. Readers never write anything — no WAL
  wal-index or shm file exists to fail them — so reads and a restart on the
  still-full folder (opening is reads only, with a short retry) keep working;
  writing resumes as soon as space returns, without a restart.
- Idempotency: a `keys` table maps key -> (n, sha256 of request): same key +
  same body returns the stored `n`, different body is `409`; durable across
  restarts. A `present` table tracks live ids; a `404` remove records nothing.
