# How it stays correct

- All state lives in `$DATA_DIR/leases.log`: one JSON line per change, holding the camera's full state (holder, token, absolute expiry in wall-clock ms, highest token ever issued).
- One lock serialises every decision: check, write the log line, update memory. So of simultaneous acquires exactly one sees the camera free.
- No answer is sent before the log is fsynced up to the state the request saw (group commit: one thread fsyncs for everyone waiting, so slow disks still give many ops per fsync).
- So a `200` is never based on state a `kill -9` could lose; anything not yet synced was never acknowledged.
- Startup replays the log (last line per camera wins; a torn last line is skipped), then rewrites it compactly via temp file + fsync + rename + directory fsync. The log is also compacted while running once it grows large.
- Released cameras stay in the log with their highest token, so tokens only rise for the life of the folder.
- Expiry is stored as an absolute wall-clock time, so downtime counts and a restart neither lengthens nor shortens a lease.
- `/write` answers 200 only when the token equals the highest token ever issued for the camera.
- One thread per connection with a socket timeout: slow or silent clients never block others.
- If the log cannot be written or synced, the process exits rather than risk answering on unsaved state.
