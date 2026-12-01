# Retention notes
- One STATE_DIR file: SHA-256 line, JSON body, final newline; any flipped byte,
  truncation, empty file or unknown field marks state damaged.
- Changes: temp -> fsync -> rename -> dir fsync before 200; ENOSPC/EDQUOT is 507
  and changes nothing; failed writes leave memory and the old file untouched.
- Damaged or no policy: delete nothing, state "stopped"; damaged state answers every
  change 503 and is never rewritten.
- 200 ms loop scans VIDEO_DIR without following links, accepts only the exact
  camera/segment grammar, and Lstat-checks again immediately before unlink.
- Holds are re-checked under the mutex serialising hold/policy changes with unlink,
  so an answered hold can never lose an overlapping segment.
- Clock read every cycle; age/min use min(clock, newest end + 10 min); unreadable
  clock disables age and treats every segment as inside min.
- Space deletes oldest-start first (past-min, then rest) and stops at free >= reserve.
- Status is computed fresh from the directory and statfs; memory is small per segment.
