# How it stays correct
- Records: one file `$STATE_DIR/retention.state` = `NUHKRET1 <len> <sha256>\n<json>`. Any changed byte, truncation or emptying fails the check -> damaged: nothing deleted, `stopped`, changes `503`, file never touched.
- Writes: temp file, fsync, fsync dir, rename, fsync dir, and only then update memory and answer. A missing state dir is created with its parent fsynced; a temp left by a cut save is removed at start (unless damaged). Any failure (e.g. full disk) removes the temp, answers `507`, changes nothing; the next change simply retries.
- Holds: the hold check and the `unlink` run under one read lock; a new hold is installed under the write lock before the `200`, so no deletion can slip past an answered hold.
- A policy change bumps a generation; a deletion pass started under the old policy aborts.
- Scanner (every ~0.7 s) builds an immutable snapshot of valid segments (strict name check, real camera dir, regular file, no links followed, `lstat` only).
- Deleter (every 100 ms): reads `$CLOCK_FILE` each time, caps "now" at newest end + 10 min; unreadable clock => no age deletes, all segments inside `min`.
- Age: ended more than `max` ago -> delete. Space: when `free < reserve`, oldest start first, first those past `min`, then the rest; stops as soon as statfs says enough or freed bytes cover the shortfall (re-measured next tick).
- Before each unlink it re-`lstat`s the camera dir and file; anything not a regular file is left. Failures are skipped, others continue.
- `free` = statfs available blocks (non-root) of `$VIDEO_DIR`. Memory: 32-byte records per segment, GC memory limit 100 MB.
