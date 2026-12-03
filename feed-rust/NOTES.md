# How it stays correct
- One append-only file `$DATA_DIR/feed.log`; each record is `[len][crc32][n, op, key, id, data]`.
- One writer thread owns all changes. It takes a batch of queued requests, numbers them, writes them in one `pwrite` at the known end, then `fdatasync`s. Only after that are the numbers published to readers and `200` sent (group commit: one fsync per batch).
- If a write or fsync fails (e.g. disk full) the batch is undone in memory (numbers, keys, live ids), the file is truncated back to the last committed length, and its requests get `507`. The truncate is retried before the next write, so numbers never skip and writing resumes by itself when space returns.
- On start the log is scanned; it stops at the first short, bad-crc or out-of-sequence record and truncates the torn tail. Everything acknowledged or shown to a reader was fsynced first, so it survives power loss.
- Readers see only published (fsynced) records, so a number once seen is never reused.
- Keys: in-memory map of 128-bit key hash -> (n, 64-bit hash of op+id+data), rebuilt from the log on start, so retries are idempotent forever; mismatch is `409`. A `404` remove stores no key.
- Live ids are a set of 128-bit id hashes, used for remove's `404`.
- Memory: data is never kept in memory; per change only an 8-byte file offset plus the hash entries. `/since` reads records from disk with `pread` and streams large answers in chunks.
- Each connection has its own thread; `/since` waits on a condvar without holding locks, so slow or idle clients block no one.
