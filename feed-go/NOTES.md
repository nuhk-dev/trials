# How it stays correct

- Storage is Pebble (CockroachDB's LSM KV, Apache-2.0): keys "c<n>" for changes (big-endian n),
  "i<id>" for live ids, "k<key>" for idempotency records, "zlast" for the feed's last number.
- Pebble reads via pread with a bounded block cache (16 MB), not mmap, so RSS stays small no
  matter how big the feed grows; on-disk data never lives in memory in full.
- Numbers: one global mutex serializes every mutation; n = last+1 is assigned, written and
  fsynced (pebble.Sync on the WAL) inside one atomic batch, so numbers start at 1, rise by 1,
  and a failed commit leaves no gap — the next writer reuses the same n.
- A 200 is sent only after the fsync, so answered changes survive power cuts; replay on restart
  is Pebble WAL recovery, fast enough for the 10 s window.
- Idempotency: each key maps on disk to {op, n, sha256(op|id|data)} forever. Same key + same
  body re-answers the stored n and adds nothing; same key + anything else is 409. A 404 remove
  stores nothing, so it never uses up a key.
- Disk full: commit fails with ENOSPC, mapped to 507, nothing is written; reads are unaffected;
  when space returns the next commit succeeds with no restart.
- Long-poll /since: readers subscribe to a broadcast channel before scanning; every committed
  change closes it, waking all 150+ waiters at once; a timer answers 200 on timeout.
- Limits enforced: id/key 1..200 chars, data <=32768 chars (413), limit 1..1000, n<=last (410),
  malformed 400, unknown path 404, wrong method 405.
