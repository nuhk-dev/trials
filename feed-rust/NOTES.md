# How it stays correct
- One append-only log `feed.log` in `$DATA_DIR`; each record = magic, length, CRC32, then n/op/key/id/data.
- A single writer thread does group commit: it takes a batch of requests, assigns consecutive numbers, writes them in one `pwrite` at the known end offset, then `fdatasync`. Only after the sync succeeds are the records published to readers and answered `200`.
- If the write or sync fails (disk full), the file is cut back to the last good end (`set_len` + sync), nothing is published, every waiting request gets `507`, and the next number is reused. The next batch simply tries again, so writing resumes when space returns.
- Readers only ever see synced records, so anything seen or acknowledged is on disk; numbers never go backwards or skip.
- On start the log is scanned; the first torn/corrupt/out-of-sequence record and everything after it is truncated (it was never acknowledged nor shown). No writes happen at startup except that truncation, so restart works on a full disk.
- Memory: only an offset per record plus hash maps (key hash -> n, live id hash -> n). Data is read from disk with `pread` on demand; `/since` responses are capped at ~1 MB of data.
- Keys: a key hash hit is verified by reading the stored record (key, op, id, data) from disk: same -> old `n`, different -> `409`. Keys are rebuilt from the log, so they last forever across restarts. A `404` remove writes nothing, so the key stays unused.
- Long polls wait on a condvar notified after each commit; one thread per connection with timeouts, so slow clients only hold their own thread.
- Known limit: a 64-bit hash collision between two different ids could make a remove answer 404 wrongly (probability negligible).
