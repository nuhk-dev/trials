# Notes

- The feed is one append-only `feed.log` in `$DATA_DIR`; every record has a magic, length, payload and CRC.
- A put/remove is written and `fsync`ed before its `200`; numbering is assigned under one mutex.
- On startup the log is scanned from the start; the first partial or bad record truncates the tail, so numbering has no gaps.
- Replay rebuilds the last number, record offsets, current id set, and the forever key map; no change data is kept in memory.
- Keys map to their first successful record; retries read that record and return its `n`, while a different request gets `409`.
- A remove that returns `404` writes nothing and stores no key.
- Disk-full write or sync failures truncate back to the previous committed size and return `507`; later writes retry the same log.
- `/since` copies only offsets under the lock and streams records from the log, so response size and memory are bounded.
- Waiters block on a broadcast channel with a timer; they hold no lock while waiting or writing.
- 150 concurrent waiters and slow clients use goroutines, not shared locks; HTTP timeouts bound slow requests.
