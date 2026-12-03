# How it stays correct

- All state sits in one map behind one mutex, so every decision is atomic: of simultaneous acquires, exactly one sees the camera free.
- Each camera keeps `max_token` (the newest token ever issued) and an optional lease `{holder, expiry}`. A new lease always gets `max_token + 1`, so tokens only go up.
- Expiry is absolute wall-clock time (ms since the epoch), stored on disk, so time spent down counts and a restart never lengthens or shortens a lease.
- Every change appends one JSON line (the camera's full new state) to `$DATA_DIR/leases.log` while the lock is held, so the log order matches the decision order.
- A writer thread group-commits: it writes everything pending, calls `fsync`, then marks those records durable. One fsync covers many requests, which keeps up on a slow disk.
- No reply is sent (200, 409 or 404, reads included) until every record appended before the decision is durable, so nothing a client has seen can be lost.
- On start the log is replayed with last-wins. A torn last line (never acknowledged) is dropped. The state is then rewritten as a compact snapshot (temp file, fsync, rename, directory fsync), and appends continue on it.
- Each connection has its own thread with read and write timeouts. Slow or silent clients only tie up their own thread and never hold the state lock while doing I/O.
- Bodies over 64 KiB (by Content-Length or by chunked total) get 413 and the connection is closed. Validation happens before any state is touched.
