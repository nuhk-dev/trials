# How it stays correct

- One append-only file, `$DATA_DIR/feed.log`. Each record has a header (magic, CRC32, n, op, lengths), then id, key and data as UTF-8.
- Writes go through one queue. A batch is checked in order, written at the known end offset, then `fdatasync`ed. Only then is it answered and shown to readers. Group commit keeps throughput up with 16 writers.
- Numbers are given out only inside the batch. If the write or sync fails, every in-memory change is undone, the number is rewound and the file is truncated back. So there are no gaps, and a full disk gives `507` and adds nothing. The next batch simply tries again.
- Readers only see records up to `committedLast` (fsynced), so whatever they have seen is on disk (rule 2), and they never see a number reused (rule 3).
- At startup the log is scanned. The first bad record (magic, CRC, size or n not exactly prev+1) ends it: that torn or unacknowledged tail is truncated. The file is then fsynced before serving, because a killed process may leave data only in the page cache.
- Retries: the key index maps hash(key) to the record numbers, and each match is checked against the record itself. Same op, id and data give the old n; anything else gives `409`. The keys live in the log, so they last for ever. A `404` writes nothing, so it uses no key.
- Live ids: hash(id) maps to the latest put of each live id, checked against the id on disk. A remove takes it out.
- Memory stays small: per record only 8 bytes of offset plus two small integer-keyed map entries. Data is never held. `/since` streams from disk in chunks of 128 KB or less, with backpressure.
- Waiting readers are just callbacks, woken on commit, by their timer or when they disconnect. All I/O is async, so slow clients hold up nobody.
- Strings that are not well-formed Unicode (lone surrogates) and bodies that are not valid UTF-8 are `400`, so stored data is never changed by re-encoding. Lengths are counted in code points.
