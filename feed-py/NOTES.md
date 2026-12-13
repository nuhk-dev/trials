# How it stays correct
- Storage is one SQLite db in $DATA_DIR (stdlib sqlite3, WAL); nothing is written elsewhere.
- synchronous=FULL: a commit's fsync completes before the 200 is sent, so any change answered 200
  is on the disk and a restart replays the WAL and finds it unchanged.
- n = last+1 is computed inside the same transaction as the INSERT under a process-wide write lock:
  numbers rise by exactly 1, uncommitted numbers are never handed out, so crashes leave no gaps.
- Key map (key -> op, request fingerprint, n) is durable: same key + same request replays the
  stored n and appends nothing; same key + different request is 409; a 404 writes no key row.
- Disk full: a free-space pre-check plus mapping SQLite ENOSPC/IOERR to 507 rolls the write back,
  adds nothing, leaves the db readable and restartable; writes resume when space returns.
- Memory: log on disk, readers range-scan by primary key, responses stream in chunks -> O(one row).
- Threads: one thread per connection, 256-deep backlog, long-pollers wait on a condition variable
  (150 idle readers cost only a blocked thread); WAL keeps readers live during writes.
