# How it stays correct
- One SQLite db in $DATA_DIR (stdlib sqlite3, WAL, synchronous=FULL): a commit's fsync completes
  before the 200 goes out, so any change answered 200 is on the disk; a kill -9 replays the WAL.
- Startup opens and writes nothing (no db open, no schema, no meta row): the port is bound in
  milliseconds, even on a full disk; the schema is created inside the first write transaction.
- Reads use read-only connections: WAL recovery runs in memory and no -shm file is created, so
  reading works on a full disk. The writer opens lazily, only behind the free-space pre-check,
  and is dropped after any failure, so writes resume the moment space returns (no restart).
- n = last+1 is computed inside the same transaction as the INSERT, under a process-wide lock:
  numbers rise by exactly 1 and crashes leave no gaps, not even for killed half-commits.
- Key map (key -> op, request fingerprint, n) is durable: exact retry returns the stored n and
  adds nothing; same key with a different request is 409; a 404 remove writes no key row.
- Disk full: a free-space pre-check answers 507 before touching the db; SQLite
  ENOSPC/IOERR/CANTOPEN/READONLY errors also map to 507 with the transaction rolled back.
- Memory: 256 KB page cache per connection, responses stream in chunks: RSS stays O(one page).
- Threads: one per connection, 256-deep backlog; long-pollers sleep on a condition variable
  woken at commit, so 150 idle readers cost only a blocked thread and never delay the rest.
