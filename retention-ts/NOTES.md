# Retention — correctness notes

- Policy and holds live in one file: magic, length, payload, SHA-256, trailer. Exact length plus digest catches truncation, an appended byte, an emptied file, or any edited byte.
- A change is written to a temp file, fsync'd, renamed, and the directory fsync'd before it is applied in memory and answered 200. A failed write answers 507 and leaves memory unchanged.
- A missing state file means "no policy". An unreadable or invalid one sets stopped mode: no deletion, changes answer 503, and the file is never rewritten.
- Video is discovered by reading one level of real camera directories. Symlinks, non-regular files, deeper paths and non-matching names are ignored; deletion lstat()s the camera directory and the file again.
- Holds are re-checked synchronously immediately before unlink(), so a hold answered 200 always beats an in-flight deletion.
- Space uses statfs bavail*bsize. Candidates are oldest-start first: min-eligible segments first, then the rest; deletion re-checks free after each unlink and stops as soon as free >= reserve.
- Age uses the clock file on every pass, capped at newest segment end + 10 minutes. An unparseable clock disables age deletion and makes every segment count as inside min.
- The enforcement loop runs every 100 ms; directory names are rescanned at most every 500 ms, and /status refreshes file sizes at most twice a second, keeping memory bounded with 60k segments.
