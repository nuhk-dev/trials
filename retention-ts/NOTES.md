# How it stays correct
- Records (policy + holds) live in one file in `$STATE_DIR`: one JSON line plus its SHA-256. Writes go to a temp file, fsync, rename, fsync the directory, and only then is `200` sent; a failed write (e.g. disk full) answers `507`, deletes the temp file and leaves memory unchanged.
- At start and before every change/scan the file is re-read and compared with the bytes last written. A bad checksum, truncation, emptiness, unreadability or any difference means "damaged": nothing is deleted, `state` is `stopped`, changes get `503`, and the file is never rewritten.
- No file at all means a fresh start: changes are accepted, but nothing is deleted until a policy exists.
- All file work is synchronous on one thread, so a hold answered `200` is already in memory before any later deletion. Every deletion re-checks holds (half-open overlap on the same camera), then `lstat`s the camera directory and the file (regular file only, never via a link) right before `unlink`.
- Only `<cam>/<13 digits>-<1..60000>.mp4` regular files in real directories matching the camera pattern count as segments; nothing else is touched.
- Every 1 s: a full rescan (feeds `/status`), then the age rule. Every 100 ms: `statfs` (bavail*bsize). When short: rescan if the index is older than 300 ms, then delete oldest-start-first, first the segments past their `min`, then the rest, checking free space before each unlink and stopping as soon as free >= reserve.
- Time comes only from `$CLOCK_FILE`, capped at newest segment end + 10 min. If it is not an integer, no age deletion happens and no segment counts as past its `min`.
- A failed unlink is skipped; the loop carries on with the next file.
