# How it stays correct
- One append-only file `$DATA_DIR/feed.log`; each record is `magic|len|crc32|n,op,key,id,data`.
- A single writer thread owns numbering. It drains queued requests into a batch, writes each record with pwrite, then one fdatasync (group commit), and only then answers 200 and raises `durable_last`.
- Readers (`/since`) only ever see records `<= durable_last`, so anything seen or acknowledged is on disk (rules 2, 3).
- If a write or fsync fails (disk full), the file is truncated back, in-memory maps are undone, numbers are not consumed, and the client gets 507. Next batch simply tries again, so writing resumes when space returns (rules 1, 5).
- Startup scans the log, stops at the first bad magic/crc/length or out-of-sequence `n`, truncates that torn tail and fsyncs. The port is bound before the scan.
- Keys are stored inside their record, so idempotency survives restarts. Memory keeps only key-hash -> n and id-hash -> latest n; a hit is confirmed by reading the record (exact compare of key, op, id, data -> same n or 409). Real hash collisions go to a small exact-string overflow map.
- A remove that finds no live id answers 404 before writing, so the key is not used up.
- Memory: 8-byte offset per record plus two small hash maps; record data stays on disk. Each `/since` answer is also capped near 1 MB of records (fewer than `limit` is allowed).
- Thread per connection with read/write timeouts and a 30 s per-request deadline; long polls wait on a condvar, so slow or idle clients only hold their own thread.
