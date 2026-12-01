# Notes

- State (policy + holds) is one checksummed record in `$STATE_DIR`: temp file,
  fsync, atomic rename, directory fsync. A cut leaves old or new, never partial.
- The SHA-256 plus end marker detects a changed byte, truncation, or empty file;
  detection stops all deletion, keeps records untouched, and answers changes 503.
- Mutations validate and persist under one lock before becoming visible; a failed
  store is 507 with no in-memory change and no effect on the delete loop.
- Scans use `scandir(follow_symlinks=False)` and strict names, so only regular
  segment files one level under a real camera directory are ever considered.
- Deletion re-checks holds under the same lock as hold commit, so an acknowledged
  hold's segments cannot be unlinked; per-file errors never abort a pass.
- Time comes only from `$CLOCK_FILE`; unparseable means no age/min pass, and the
  effective time is capped at newest segment end + 10 minutes.
- A 200 ms loop enforces age then space, oldest start first, stopping at reserve.
