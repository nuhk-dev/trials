# How it stays correct

- `feed.log` is the only source of truth: records framed [len][payload][crc32]; each 200 is
  answered only after the record is fsynced, so it survives power cuts. On open, a torn/crc
  -broken tail is truncated, and a record whose n is not prev+1 is treated as corrupt tail, so
  numbers start at 1 and never have gaps, not even after failures (a failed commit is undone).
- One global write mutex serializes mutations, so key-check + id-check + n assignment + append
  are atomic; n = len(index)+1, and a commit that hits ENOSPC is truncated away, so 507 adds
  nothing and the next writer reuses the number.
- RAM stays flat: an in-RAM offset index is ~12 B per change, and the key and live-id tables are
  on-disk open-addressed hash files (fixed 1 KiB slots, pread probes), rebuilt in the background
  from the log at startup. 190 MB of data costs tens of MB of RAM, not the feed.
- Idempotency forever: each key maps on disk to {op, n, sha256(op|id|data)}; same key + same
  body re-answers the stored n and adds nothing, anything else is 409. A 404 remove writes
  nothing, so it never uses up a key.
- Disk full: appends fail with ENOSPC -> 507, reads keep working, and if tables cannot be
  rebuilt the store degrades to exact log scans, recovering to fast mode when space returns.
- Long-poll /since subscribes to a broadcast channel before scanning (no missed wakeups); every
  committed change wakes all 150+ waiters; a timer answers 200 at the deadline.
