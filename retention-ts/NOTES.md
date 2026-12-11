# How retention stays correct

- Official Node built-ins only (http, fs/statfs, crypto); nothing hand-rolled for which a library would fit.
- State = one small file: JSON line + its sha256; written tmp -> fsync -> rename -> fsync dir, so a power cut leaves a whole old or whole new file.
- Any changed byte, missing tail, emptied or unreadable file = "damaged": still starts, state "stopped", changes 503, deletes off, file untouched.
- Changes answer 200 only after the fsynced write; a failed write is 507 and changes nothing; writes are serialized.
- Wall time only from $CLOCK_FILE; unreadable clock => no age deletes and every segment counts as inside its min.
- For rules 2/3 the time is clamped to 10 min past the newest segment end.
- Segment grammar checked strictly; readdir dirents skip links/dirs/deeper paths, lstat re-checked per delete.
- Segment names are derivable from (start, length), so segments live in typed arrays: no per-segment objects are promoted to the old space, 60k cost ~2 MB, RSS stays flat (rule 8).
- isHeld -> lstat -> unlink run in one synchronous JS turn, so a hold answered mid-loop is never raced past.
- Space: one 150 ms tick decides from a fresh scan and deletes in one bulk pass, oldest first, min-eligible group first; it stops at the reserve using statfs plus a lag-corrected freed-bytes estimate, since free counters lag unlinks by ms.
- One file's delete error never stops the others; a pass that deletes nothing exits instead of spinning.
- Tick runs every 150 ms and also right after a policy change, so "short" is put right well within half a second; deletes yield every 32-64 files so requests keep being served.
- Startup reads only the small state file then listens at once; scans and deletes are async.
