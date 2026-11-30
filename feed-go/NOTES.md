# How it stays correct

- One append-only `feed.log`: each record is length, CRC32C, n, op, id, key, data.
- A batch is written and `fsync`ed before any `200`; n rises by exactly 1.
- A torn tail fails length/CRC or the n sequence and is truncated at startup.
- Replay rebuilds last, offsets, id liveness and key -> n, so retries survive
  power loss and restarts on any port.
- Idempotency compares the stored record's op/id/key/data exactly; a different
  request is `409`, and a `404` never records the key.
- One writer goroutine group-commits a single `fsync` per batch; readers use
  `ReadAt` on immutable offsets, so slow clients and long-polls never lock.
- `ENOSPC`/`EDQUOT` truncates the batch back, answers `507`, adds nothing, and
  later writes resume when space returns.
- Compact open-addressed indexes keep memory bounded.
