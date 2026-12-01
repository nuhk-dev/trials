# Notes

- State (policy + holds) is one checksummed record: unique temp file, full
  fsync (macOS F_FULLFSYNC), dir fsync, atomic rename, dir + final fsync. A cut
  leaves old or new, never partial; stale temps are cleared at startup.
- The SHA-256 plus end marker detects a changed byte, truncation, or empty file;
  detection stops deletion, keeps records untouched, and answers changes 503.
- Mutations validate and persist under one lock before becoming visible; a failed
  store is 507 with no in-memory change and no effect on the delete loop.
- Scans use `scandir(follow_symlinks=False)` and strict names, so only regular
  segment files one level under a real camera directory count; deletion re-checks
  holds under the hold-commit lock, and per-file errors never abort a pass.
- Time is only `$CLOCK_FILE`; unparseable means no age/min pass; effective time
  is capped at newest end + 10 min. A 50 ms loop does age then space, oldest first;
  the listener binds and retries before loading, so a restart accepts promptly.
