# How it stays correct

- State per camera: newest token ever issued `n`, holder (or none), end time `e` as wall-clock epoch ms.
- Every change appends one JSON line with the camera's full new state to `$DATA_DIR/leases.log`; replay is "last line wins", so it is idempotent.
- No answer (200, 409 or 404) is sent until every change made so far is written and `fdatasync`ed, so nothing answered or observed can be lost by `kill -9`.
- Group commit: lines that arrive while a sync is running go out together in the next write+sync, so a slow disk still serves many acquires a second.
- Decisions run synchronously on Node's single thread, so of simultaneous acquires exactly one sees the camera free; the rest get 409.
- Tokens are `n + 1` and `n` is never lowered (replay also skips lines with a lower `n`), so tokens only rise for the life of the folder.
- Leases store an absolute end time; downtime counts against them and a restart neither lengthens nor shortens one.
- `/write` is 200 only when the token equals `n`, the newest token ever issued.
- On start: drop any leftover temp file, replay the log (a torn last line was never acknowledged and is skipped), write a compact snapshot to a temp file, fsync, rename over the log, fsync the directory.
- The log is compacted the same way while running once it grows large, inside the single writer loop, so writes never interleave.
- A storage error exits the process rather than answering without durability.
- Slow or silent clients only hold their own socket (async I/O, header/request timeouts); bodies over 64 KiB get 413 and the connection is closed.
