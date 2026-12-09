# How it stays correct
- Durability: each mutation is one JSON line appended to `leases.log`, flushed and
  `fsync`ed *before* answering 200, so `kill -9` can only lose bytes of operations
  that were never acknowledged; replaying the log rebuilds holder, token, absolute
  expiry, and the max token ever issued per camera, so tokens only rise.
- Replay stops at the first unparsable line: a crash can tear only the last line,
  and writes are serialized, so nothing fsynced can sit behind a torn tail.
- Expiry compares absolute wall-clock ms stored on disk; downtime therefore
  neither lengthens nor shortens a lease — an expired camera is simply free.
- One process-wide lock spans expiry-check, fsync-append and state update, so of
  any number of simultaneous acquires exactly one wins.
- Restart compaction writes snapshot.json atomically (tmp+fsync+rename+fsync dir)
  tagged with `next_seq`, then truncates the log; records below `next_seq` are
  skipped on replay, so a crash mid-compaction still replays each op exactly once.
- ThreadingHTTPServer + 15 s socket timeout: slow/silent clients never block others.
