# How it stays correct
- SQLite in $DATA_DIR, WAL, `synchronous=FULL`: COMMIT fsyncs before a `200`,
  so a power cut only loses requests never answered. On a full disk the commit
  fails, rolls back in place and answers `507`; writes resume when space back.
- Auto-checkpoints off (a checkpoint extends the main DB, so on a full disk
  it must never ride a commit or read); the writer folds the WAL back
  best-effort every 64 successful commits and at startup.
- A pinned reader connection stays open forever: SQLite deletes -wal/-shm
  only when the last connection closes, and those cannot be recreated on a
  full disk; the writer connection is reused after rollback, not closed.
- Writes: one `BEGIN IMMEDIATE` transaction under one lock, `n = MAX(n)+1`;
  aborts release `n`, so numbers stay gap-free. `keys` maps key to
  (n, sha256(body)); same key + same body answers the old `n` even while
  full, different body `409`. Only the highest `n` is in RAM; waiting
  readers use a condition variable, never a database lock.
