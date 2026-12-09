# How it stays correct

- Storage is one append-only log `feed.log`; a record is `len | crc32(payload) | payload(n, op, id, key, data)`.
- A put/remove is answered `200 {n}` only after `write_all` + `fsync` succeed; before that nothing is visible in memory.
- On write or fsync error (disk full) the tail is truncated back to the last known-good length and `507` is returned,
  so no half record can ever be read; state is unchanged and a later write retries cleanly when space returns.
- At boot the log is replayed: length, CRC and the `n` sequence are checked, and a torn tail is truncated away.
  Numbers therefore start at 1 and rise by exactly 1, with no gaps even after a crash.
- Memory holds only small indexes: `key-hash -> (n, request-hash)` for idempotency, a set of live id hashes, and a
  `(n, offset)` index every 32 records; 128-bit FNV hashes keep these tiny and collisions negligible, so memory
  stays small however big the feed grows.
- `key` idempotency is replayed from the log at boot, so it lasts forever and across restarts; same key with a
  different request hash is `409`; a remove that `404`s never stores its key.
- Reads use `read_at` on a separate handle bounded by the synced length, so readers never block on writers.
- `/since` with `wait_ms` parks on a Condvar; every committed change notifies all waiters (150+ wait at once);
  an `n` above the feed answers `410` without waiting. Thread-per-connection with socket timeouts keeps slow or
  numerous clients from holding up others.
