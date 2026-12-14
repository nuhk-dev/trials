# How it stays correct
- One SQLite db in $DATA_DIR (stdlib sqlite3, WAL, synchronous=FULL): a commit's fsync completes before the 200 goes out, so any change answered 200 is on the disk; a kill -9 replays the WAL.
- Startup creates no file and opens no connection (it only unlinks a stale feed.db-shm, pure cache, a call a full disk cannot fail): the port binds in milliseconds on any disk.
- Reads use one persistent read-only connection opened with mode=ro&readonly_shm=1 (SQLite >=3.22): SQLite reads the WAL via a private in-memory wal-index, never mapping, creating or rebuilding -shm, so reads survive kill -9 on a full (or read-only) disk.
- The writer opens lazily, only behind the free-space pre-check, and is dropped after any failure, so -shm is touched only with room and writes resume the moment space returns.
- n = last+1 is computed inside the same transaction as the INSERT, under a process-wide lock: numbers rise by exactly 1 and crashes leave no gaps, not even for killed half-commits.
- Key map (key -> op, request fingerprint, n) is durable: exact retry returns the stored n and adds nothing; same key with a different request is 409; a 404 remove writes no key row.
- Disk full: a free-space pre-check answers 507 before touching the db; SQLite ENOSPC/IOERR/CANTOPEN/READONLY map to 507 with the transaction rolled back; SIGXFSZ is ignored so size limits report EFBIG/507. Writes resume without a restart.
- Memory: 256 KB page cache per connection, responses stream in chunks: RSS stays O(one page).
- Threads: one per connection, 256-deep backlog; long-pollers sleep on a condition variable woken at commit, so 150 idle readers cost only a blocked thread and never delay the rest.
