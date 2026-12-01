# How it stays correct
- One snapshot file: `NUHK1`, payload, CRC32, length, `E`. Changes go to
  `state.tmp`, fsync, rename, fsync dir; 200 only after, so answered changes survive power loss.
- Missing file = no policy. Empty/truncated/changed/unterminated fails CRC or
  canonical re-serialization = damaged: nothing deleted, changes 503, never rewritten.
- Holds are re-checked under the same mutex as unlink, so an answered hold cannot
  be overtaken; age and space deletion skip held segments.
- Every 200 ms lstat-scan exact `<13 digits>-<1..60000>.mp4` regular files in real
  `[a-z0-9-]{1,40}` dirs, never following links. Delete age-expired first, then
  min-eligible oldest-first, then the rest; re-read `statvfs` before each unlink,
  stop at `free >= reserve`, skip unlink errors.
- Clock from `$CLOCK_FILE` each cycle, capped at newest end + 10 min; unreadable
  clock disables age deletion and treats all as inside `min`.
- Sorted per-camera hold intervals with prefix maxima: O(log n) overlap tests.
