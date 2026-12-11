# How it stays correct

- Policy + holds are one file: sha256 over a JSON payload, written to a temp
  file, fsynced, renamed, dir fsynced — power leaves either file whole, and a
  200 goes out only after the fsync. Load verifies checksum + schema; any
  damage (flipped byte, missing end, emptied, unreadable) sets "damaged":
  starts anyway, state "stopped", nothing deletes, changes 503, file kept.
  No policy yet = stopped too. A 507 aborts before memory changes.
- A 0.25 s tick re-scans at most every 1 s: deletes segments ended more than
  `max` ago; while free < reserve deletes oldest-start-first — past `min`
  first, the rest only after — stopping at the reserve. Holds are half-open
  vs [start, end); overlap skips every delete path. Non-segments, links,
  dirs, deeper paths are never unlinked; a failed unlink drops that file.
  Time is CLOCK_FILE only, capped at newest end + 10 min; an unreadable
  clock kills age deletion; space deletion treats all as inside min.
