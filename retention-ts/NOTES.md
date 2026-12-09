# How retention stays correct

- Official Node built-ins only (http, fs/statfs, crypto); nothing hand-rolled for which a library would fit.
- State = one small file: JSON line + its sha256; written tmp -> fsync -> rename -> fsync dir, so a power cut leaves a whole old or whole new file.
- Any changed byte, missing tail, emptied or unreadable file = "damaged": still starts, state "stopped", changes 503, deletes off, file untouched.
- Changes answer 200 only after the fsynced write; a failed write is 507 and changes nothing; writes are serialized.
- Wall time only from $CLOCK_FILE; unreadable clock => no age deletes and every segment counts as inside its min.
- For rules 2/3 the time is clamped to 10 min past the newest segment end.
- Segment grammar checked strictly; readdir dirents skip links/dirs/deeper paths, lstat re-checked per delete.
- isHeld -> lstat -> unlink run in one synchronous JS turn, so a hold answered mid-loop is never raced past.
- Space: oldest start first over all cameras, min-eligible group first, stop at reserve (statfs free plus bytes freed this pass, since free counters lag unlinks by ms).
- One file's delete error never stops the others; a pass that deletes nothing exits instead of spinning.
- 500 ms tick fixes space first, scans cached ~1 s, so /status is <= 3 s old and short is fixed within ~0.5 s.
- Startup reads only the small state file then listens at once; scans and deletes are async, 60k segments fit memory easily.
