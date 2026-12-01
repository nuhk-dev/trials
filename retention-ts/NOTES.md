# Notes

- Only regular files named `<13 digits>-<1..60000>.mp4` in a real camera directory are segments; links, directories and other names are never followed or deleted.
- Discovery streams each directory in bounded chunks and stats new files in batches, reusing cached entries, so a rescan of 60k segments stays small.
- Each delete re-checks that the camera directory and the file are not links immediately before unlink.
- An async mutex serialises delete passes with policy/hold writes, so a hold answered 200 is already in memory before any later delete can run.
- Holds are merged into disjoint per-camera intervals; every delete and the `held` count use O(log n) overlap checks.
- The clock file is read on every tick; age/min use `min(clock, newest segment end + 10 minutes)`. An unreadable clock disables age deletion and treats every segment as inside its min.
- Policy and hold numbers accept any whole JSON number, so a huge reserve or min is not mistaken for malformed input.
- Space deletion goes oldest-start-first across cameras: segments past their min first, then the rest, stopping when `bavail*bsize` reaches reserve; undeletable files are skipped.
- The index is rescanned every second, and every tick while the disk is short, so age and space are put right within the required time.
- Policy and holds are one SHA-256 framed record, written temp + fsync + rename + directory fsync, so a power cut leaves the old or the new record, never a torn one.
- Missing, truncated, corrupted or unreadable records mean stopped, 503 for changes, and the record is left untouched.
- No state file means no policy: stopped, but changes are accepted. ENOSPC is 507 with no in-memory change; later writes retry without a restart.
- The listener retries a briefly busy port, so a restart after a kill accepts connections promptly.
