# Notes

- Only regular files named `<13 digits>-<1..60000>.mp4` in a real camera directory are segments; links, directories and other names are never followed or deleted.
- Discovery uses one-level readdir plus lstat; each delete re-checks that the camera directory and the file are not links immediately before unlink.
- An async mutex serialises delete passes with policy/hold writes, so a hold answered 200 is already in memory before any later delete can run.
- Holds are merged into disjoint per-camera intervals; every delete and the `held` count use O(log n) overlap checks.
- The clock file is read on every tick; age/min use `min(clock, newest segment end + 10 minutes)`. An unreadable clock disables age deletion and treats every segment as inside its min.
- Space deletion goes oldest-start-first across cameras: segments past their min first, then the rest, stopping the moment `bavail*bsize` reaches reserve; undeletable files are skipped.
- Policy and holds are one record: SHA-256 over the payload with an explicit end marker, written temp + fsync + rename + best-effort directory fsync.
- Missing, truncated, corrupted or unreadable records mean stopped, 503 for changes, and the record is left untouched.
- No state file means no policy: stopped, but changes are accepted. ENOSPC is 507 with no in-memory change; later writes retry without a restart.
- The index is rescanned every 250 ms and caches file sizes, keeping status under 3 s and memory bounded for 60k segments.
