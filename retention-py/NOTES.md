# How retention-py stays correct

- One record file (`state.json`) = sha256 hex, newline, canonical JSON. Any changed byte,
  missing end, or emptied file fails verification: "stopped", nothing deleted, changes 503,
  the damaged bytes never rewritten. Saving: temp in $STATE_DIR, fsync, rename, fsync dir;
  memory changes only after the durable write, so a 200 is on disk before it is sent.
  ENOSPC/EDQUOT -> 507, nothing changes, deleting continues, later writes work again.
- Clock from $CLOCK_FILE every time, never the system clock. Rules 2-3 cap effective time at
  newest-segment-end + 10 min; an unreadable clock means no age deleting, all inside min.
- Rule 1 race: every unlink runs under the same lock that PUT/DELETE /hold commits holds
  under, with that file's overlap check against the live holds inside the lock; a hold
  answered 200 is seen by every later unlink, so an in-flight sweep never deletes a covered
  segment that exists when the answer goes out.
- Space: oldest start first over all cameras, past-min first, stopping when statvfs
  f_bavail >= reserve; while short, re-sweep every 50 ms, inside the half-second rule.
  Unlink failures are swallowed per file. The scanner trusts only regular files (no links)
  named <13 digits>-<1..60000>.mp4 in real camera directories; it never touches the rest.
