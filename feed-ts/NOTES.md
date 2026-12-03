# How it stays correct

- One append-only file `feed.log`; each record is `len, crc32, n, op, id, key, data`. Writes use positional `pwrite` at the durable end.
- Writes go through one queue, processed in batches by a single writer (group commit): decide each request, number it, write the whole batch, `fdatasync`, and only then answer `200` and move `last`/`size`.
- Readers only ever see records up to the durable `last`, so anything a reader saw is on disk (rules 2, 3).
- If the write or fsync fails, the batch's index changes are undone from an undo log, the file is truncated back, and its numbers are reused: no gaps (rule 1). `ENOSPC`/`EDQUOT` gives `507`; the next batch simply tries again, so writing resumes when space returns.
- On start the log is scanned; the first record with a bad length, bad crc or non-consecutive `n` marks a torn tail, which is truncated. Startup needs no free space.
- Idempotency: a map from a 30-bit hash of the key to record numbers; a hit is checked against the record on disk (or in the batch), so the key survives restarts for ever. Same request returns the first `n`, otherwise `409`. `404` writes nothing, so the key is not used.
- Live ids: a hash of id -> number of the latest put, verified on disk; used only to decide `404` on remove.
- Memory: data never stays in memory. Per change only a Float64 file offset plus two small integer map entries.
- `/since` reads the byte range from disk asynchronously and caps an answer at about 4 MB (always at least one change).
- Long polls are timers in a set, woken after each commit and dropped when the client goes away; nothing blocks the event loop except short page-cache reads in the writer.
- Strings must be well-formed UTF-16 (lone surrogates are `400`) so UTF-8 storage round-trips exactly; lengths count code points.
