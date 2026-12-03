# How it stays correct

- One append-only file `feed.log` in `$DATA_DIR`; each record is `len, crc32c, {op, n, key, id, data}`.
- One writer goroutine group-commits: it numbers a batch, writes it at the committed end with one `WriteAt`, then `fsync`.
- Only after `fsync` succeeds are the records published to readers and answered `200`, so nothing seen or acknowledged can be lost.
- Any write/fsync failure (e.g. ENOSPC) answers `507` and truncates the file back to the committed end; numbers are not used, so no gaps.
  If that truncate fails, no new write happens until it succeeds, so stale bytes can never be revived. Space returning just works.
- Startup scans the log, keeps the longest valid prefix with CRC-checked, consecutively numbered records, and cuts the torn tail.
- Keys are remembered for ever as a 16-byte hash -> n; a repeat is compared with the stored record on disk: same -> old n, else `409`.
  A second use of a key inside one batch waits for the next batch, so its answer depends on the first one's real outcome.
- `remove` checks a set of live id hashes; `404` writes nothing and does not record the key.
- Memory holds only an 8-byte offset per change plus the key/id hash maps; data is read from disk with `ReadAt` per request.
- `/since` answers are capped near 1 MB of raw records (always at least one), so a reader with `limit=1000` cannot blow memory.
- Waiting readers block on a broadcast channel replaced on each commit, with a timer and request cancellation; no shared locks held.
- Request bodies are read fully in the handler before queueing, and server timeouts drop slow or silent clients.
- The listener is opened before the log scan, so connections are accepted at once after a restart.
