# Retention — correctness notes

- Policy and holds live in one file: magic, length, payload, SHA-256, trailer. Exact length plus digest catches truncation, an appended byte, an emptied file, or any edited byte.
- A change is written to a temp file, fsync'd, its directory entry fsync'd, renamed over the record, and the directory fsync'd again before the in-memory state changes and 200 is sent. A crash leaves the old or the new record, never a torn one; a temp from an unacknowledged save is ignored on start.
- A missing record means "no policy". An unreadable or invalid one sets stopped mode: no deletion, changes answer 503, and the record is never rewritten.
- On start the committed record is loaded before the socket is bound; binding is retried for up to 9 s so an immediate restart on the same port still listens.
- Video is read one camera at a time with opendir streaming, never a whole directory at once. One snapshot serves space, age and /status; segment objects and per-camera maps are reused across scans, and only new or changed names allocate.
- Symlinks, non-regular files, deeper paths and non-matching names are ignored; deletion lstat()s the camera directory and the file again, and re-checks holds synchronously just before unlink().
- Holds are indexed per camera by from with prefix maxima of to, so overlap is a binary search even with many holds.
- Space uses statfs bavail*bsize. Candidates are oldest-start first: min-eligible first, then the rest; free is re-read after each unlink and deletion stops at the reserve.
- Age uses the clock file every pass, capped at newest segment end + 10 minutes. An unreadable clock disables age deletion and makes every segment count as inside its min.
- The loop ticks every 100 ms, rescanning at most every 300 ms while short and 800 ms otherwise; /status forces a scan and a size refresh at most 1.5 s old.
