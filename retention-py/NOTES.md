# Retention service notes

- Standard library only: one `ThreadingHTTPServer` and one retention thread.
- State (policy + holds) is a single file: magic line, SHA-256 of the payload, compact JSON, explicit `END`. A missing file is fresh; any parse/checksum/format failure means damaged: stopped, changes `503`, file untouched.
- Every answered change is written to a temp file, fsynced, renamed, and the state directory is fsynced before `200`. A failed store answers `507` and leaves memory and disk unchanged.
- One lock guards policy, holds, and unlinks. Each unlink re-checks the generation under that lock, so a segment covered by an answered hold cannot be deleted, even by a tick that started earlier.
- Every tick reads `CLOCK_FILE`; an unreadable clock disables age and makes every segment ineligible for the `min` phase. Effective time is capped at 10 minutes past the end of the newest segment.
- Scans are non-recursive, skip symlinks and non-regular files, and match only the exact segment grammar. Deletion re-opens the camera dir with `O_NOFOLLOW`, stats the name without following links, and only unlinks regular files; failures are skipped.
- Space: candidates sorted by start, `min`-eligible first then all; stop as soon as `statvfs` free is at least the reserve.
- Status scans fresh (serialized) so it is never stale beyond 3 seconds; 60,000 segment tuples stay well under 160 MB.
