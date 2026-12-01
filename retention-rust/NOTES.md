# Retention service notes

- Records live in one length-framed, CRC32-checked file. It is written to a temp file, fsynced, renamed over the old file, then the directory is fsynced; a torn, edited, empty or unreadable file puts the service in `stopped`.
- Policy/hold mutations and each deletion pass share one gate, so a `200` answer can never race a deletion decided with stale holds.
- Segment names are parsed strictly; only regular files one level below a valid camera directory count. Symlinks and everything else are skipped and never followed.
- Effective time is `min(clock, newest segment end + 10 min)`. An unreadable clock disables age deletion and the min-eligible space pass.
- Space deletion is two oldest-first passes (min-eligible, then the rest) and re-reads free bytes after every unlink; held segments are skipped by both passes.
- Unlink failures are ignored so one bad file cannot stop the others.
- Memory is only updated after the fsync+rename succeeds; an ENOSPC returns `507` and leaves both memory and disk unchanged.
