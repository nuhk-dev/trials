# How it stays correct

- Policy + holds live in one file: a sha256 line over a JSON payload, written to a
  temp file, fsynced, renamed, then the directory fsynced — a power cut leaves
  either the old or the new file whole. A 200 goes out only after the fsync, so any
  answered change survives the power being cut.
- Load verifies the checksum and schema. Any damage (one flipped byte, a missing
  end, an emptied file, an unreadable file) sets "damaged": the service still
  starts, `state` is "stopped", nothing is deleted, changes answer 503, and the
  damaged file is never rewritten. No policy ever stored is "stopped" too, so
  deletion can never run ahead of configuration.
- A 507 (state disk full) aborts the write before memory changes, so a rejected
  change truly changes nothing; the next request works once space returns.
- A background tick every 0.25 s re-scans at most every 1 s: it deletes anything
  that ended more than its camera's `max` ago, and while free < reserve deletes
  oldest-start-first — only segments ended more than `min` ago first, the rest
  only once those run out — stopping as soon as free is back over the reserve.
- Holds are half-open [from, to) and a segment covers [start, start+length); any
  overlap with the hold's own camera is skipped by every delete path, so held
  video is never deleted. Non-segment names, links, directories and deeper paths
  are never opened or unlinked; a failed unlink only drops that file from the
  pass. Time is CLOCK_FILE only, capped at newest segment end + 10 min; an
  unreadable clock disables deletion entirely.
