# How retention-py stays correct

- One record file (`state.json`) = sha256 hex, newline, canonical JSON. Any changed byte,
  missing end, or emptied file fails verification, so the service is "stopped": no deleting,
  changes get 503, and the damaged bytes are never rewritten.
- Saving: write temp in $STATE_DIR, fsync the file, rename over the old one, fsync the dir.
  A power cut leaves the old complete record; a 200 answer is on disk before it is sent,
  because memory is updated only after the durable write succeeds. ENOSPC/EDQUOT -> 507,
  nothing changes in memory, so deleting continues; later writes work when space returns.
- Clock is read from $CLOCK_FILE every time it is needed, never the system clock. For rules
  2-3 the effective time is capped at newest-segment-end + 10 min; an unreadable clock means
  no age deleting and every segment inside its min, while space deleting still runs.
- A sweep runs every 250 ms: age deletions first, then space in oldest-start order, segments
  ended more than min ago before the rest, stopping the moment statvfs f_bavail >= reserve.
- Segments overlapping a hold on their camera ([start,end) vs [from,to)) are never deleted;
  unlink failures are swallowed per file so others proceed.
- The scanner trusts only regular files (no links) named <13 digits>-<1..60000>.mp4 inside
  real camera directories; everything else is never counted, touched, or followed.
