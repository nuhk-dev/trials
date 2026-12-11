# How it stays correct

- Policy + holds live in one file: a sha256 line over a JSON payload, temp file,
  fsync, rename, directory fsync — a power cut leaves the old or new file whole;
  a 200 goes out only after the fsync.
- Load verifies checksum and schema. Damage (flipped byte, truncated, empty,
  unreadable) means "damaged": the service starts, `state` is "stopped", nothing
  deletes, changes answer 503, the file stays as it is. A 507 aborts a write
  before memory changes; it works again once space returns.
- A tick every 0.25 s re-scans at most every 1 s: deletes segments ended more
  than `max` ago; while free < reserve deletes oldest-start-first — only ones
  ended more than `min` ago first, the rest after — stopping as soon as free is
  back over the reserve. Time is CLOCK_FILE only, capped at newest end + 10 min;
  unreadable: no age deletes, every segment counts as inside its `min`, space
  deletion still carries on. Holds are half-open and a segment overlapping one
  on its own camera is never deleted by any path.
