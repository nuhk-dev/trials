# How it stays correct

- All state (per camera: newest token ever issued, current lease) lives in memory behind one mutex, so of simultaneous acquires exactly one sees the camera free and wins.
- Every change (acquire, renew, release) is appended as one JSON line to `$DATA_DIR/lease.log`. A flusher thread writes and fsyncs pending lines in batches (group commit), so a slow disk still serves many acquires per fsync.
- No answer is sent until every log record appended so far is fsynced, including for reads and 409s. Nothing the client sees, and nothing answered `200`, can be lost to `kill -9`.
- Lease ends are stored as absolute wall-clock milliseconds, so time passes while the program is down and a restart neither lengthens nor shortens a lease.
- Tokens are `last + 1` per camera. `last` is kept for free and expired cameras too, and is written into every snapshot, so tokens only rise for the life of the folder.
- On start the log is replayed. A torn final line (from a crash mid-write, never acknowledged) is ignored. The state is then written as a snapshot to a temp file, fsynced, atomically renamed over the log, and the directory is fsynced.
- `/write` answers 200 only when the token equals the newest token ever issued for that camera.
- One thread per connection with read/write timeouts, so slow or silent clients never block others. Bodies over 64 KiB get 413 and the connection is closed.
- Validation: camera/holder are non-empty strings of at most 200 characters, ttl_ms is a whole number from 1 to 86400000, token is a whole number of at least 1. Anything else is 400.
