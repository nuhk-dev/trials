# How retention stays correct
- Records (policy + holds) are `$STATE_DIR/state.json`: one SHA-256 line over one JSON line.
  Every change fsyncs a temp file, renames, fsyncs the dir, then answers 200: an answered change
  is on disk before the reply; a 200-duplicate never rewrote the file.
- Missing file = no policy yet: `stopped`, no deletes, changes allowed. Empty file, one changed
  byte, missing end, bad JSON: `stopped`, changes get 503, the file is never rewritten.
- The 250 ms engine reloads clock, scans video, reloads records, updates cached /status (≤3 s old),
  then deletes.
- A segment is a regular file (lstat, never a link) in a real camera dir named exactly
  `<13 digits>-<1..60000>.mp4`; anything else is never counted, touched, or followed.
- Time = min(clock, newest end + 10 min). Unreadable clock: no age deletes, all segments count as
  inside their min (space rule phase 2 still runs).
- Space: while free < reserve, delete non-held, oldest start first — first only segments ended
  more than min ago, then the rest — stop the moment free reaches reserve. Age: non-held segments
  ended more than max ago. Segments overlapping a hold on their camera are never deleted.
- One file's delete failure is ignored, others continue. State disk full: 507, memory unchanged.
  All state is in memory; 60k segments stay far under 160 MB.
