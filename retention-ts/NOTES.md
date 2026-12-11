# How retention stays correct

- Official Node built-ins only (http, fs/statfs, crypto); nothing hand-rolled for which a library would fit.
- State = one small file: JSON line + its sha256; written tmp -> fsync -> rename -> fsync dir, so a power cut leaves a whole old or whole new file.
- Any changed byte, missing tail, emptied or unreadable file = "damaged": still starts, state "stopped", changes 503, deletes off, file untouched.
- Changes answer 200 only after the fsynced write; a failed write is 507 and changes nothing; writes are serialized.
- Wall time only from $CLOCK_FILE; unreadable clock => no age deletes and every segment counts as inside its min.
- For rules 2/3 the time is clamped to 10 min past the newest segment end.
- Segment grammar checked strictly; readdir names + lstat skip links/dirs/deeper paths, lstat re-checked per delete.
- isHeld -> lstat -> unlink run in one synchronous JS turn, so a hold answered mid-loop is never raced past.
- Space: oldest first over all cameras, min-eligible group first; only statfs stops a pass at the reserve (sizes and lagging free counters never do), one file's delete error never stops the others, a pass deleting nothing exits instead of spinning.
- Scans are low-allocation (one lstat at a time) and cached until a directory mtime says something changed; our own deletes prune the cache in place, so 60k segments never cause repeated full scans and RSS stays far under 160 MB.
- 250 ms tick fixes space first; status answers from an mtime-revalidated cache, so it is fresh and cheap.
