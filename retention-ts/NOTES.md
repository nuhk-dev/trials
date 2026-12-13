# How retention stays correct
- Built-in Node modules only (http, fs, crypto); no third-party code, so nothing external to break.
- Records = one file, `sha256\nJSON`: each change goes to a temp file, fsync, rename, fsync dir, so a power cut leaves a whole old-or-new record, never a torn one.
- Boot verifies hash+schema. Damaged (one byte changed, missing end, emptied, unreadable) => state "stopped", no deletes, changes 503, file untouched. No file => "missing", same safety, PUT /policy clears it.
- A failed write (ENOSPC/EACCES) answers 507 and changes nothing: in-memory state updates only after the record is durable; writes run through one serialized queue.
- Never the system clock: $CLOCK_FILE is read every sweep; time is capped at 10 min after the newest segment's end; an unreadable clock disables age deletes and counts every segment as inside its min (rule 4).
- Holds are merged intervals; overlapping segments are filtered from every delete path (rule 1).
- Segments = regular files (readdir + lstat, never links) named `[0-9]{13}-[1-9][0-9]*.mp4` (len<=60000) under `[a-z0-9-]{1,40}` real dirs; unlink failures are swallowed so one bad file never blocks the rest (rule 5).
- 250 ms sweep: space first (free<reserve: oldest start first, min-eligible phase then the rest, stop at reserve), then age (>max). /status recomputed when cached data is >3 s old.
- Deletions use statfs free, not sizes, so sweeps scan names only; memory is a small array per scan, far under 160 MB at 60,000 segments.
