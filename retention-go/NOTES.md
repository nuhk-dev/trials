# Retention — how it stays correct

- Requests are parsed strictly: valid UTF-8, one JSON value, no duplicate or unknown keys, exact case, exact types and ranges; anything else is 400 before any state is touched.
- Policy and holds live in two checksummed records (magic, exact length, SHA-256); any changed byte, truncation or empty file marks state damaged, so nothing is deleted and changes return 503 without touching the records.
- Each change is written to a temp file, fsynced, renamed and the directory fsynced before 200; ENOSPC/EDQUOT returns 507 and leaves memory unchanged, and a later attempt retries.
- Holds are copy-on-write maps. Deletion re-checks the live hold set and file type under the same mutex that a hold PUT holds through its fsync, so a segment existing when a hold is answered 200 cannot be removed afterwards.
- The scanner keeps only regular, non-symlink files named `<13 digits>-<1..60000>.mp4` directly inside a real camera directory; everything else is ignored and never removed.
- Segments are sorted by start. Space deletion takes min-expired segments first, then the rest, oldest first, stopping as soon as live statfs free reaches reserve; failures are skipped, never fatal.
- Age deletion runs every 100 ms from a snapshot at most 250 ms old, well inside the 3 s budget.
- The effective time is the clock file capped at newest segment end + 10 minutes; an unparseable clock disables age and min-expired deletion, and space deletion then treats every segment as inside min.
- No policy, or damaged records, means state `stopped` and no deletion. Memory is one segment slice (~60k small structs) plus a few maps.
