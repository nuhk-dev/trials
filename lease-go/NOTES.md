# How it stays correct

- All state lives in memory behind one mutex: per camera, holder, expiry (wall-clock unix ms) and the newest token ever issued.
- Every change (acquire, renew, release) appends a full camera record to `$DATA_DIR/lease.log` before any reply.
- One writer goroutine group-commits: it writes all queued records, `fsync`s once, then wakes the waiters. Many acquires share one fsync, so a slow disk still gives well over 10/s.
- No request gets an answer until the log is durable up to every change it could have seen, so a `200` (or a lease shown by GET) is never lost by `kill -9`.
- Decisions happen under the mutex, so of simultaneous acquires exactly one wins; tokens are `last+1` and `last` is stored in every record, so tokens only rise.
- Expiry is an absolute wall-clock time stored on disk, so downtime counts and a restart neither lengthens nor shortens a lease.
- Startup replays complete lines, drops a torn final line, then rewrites the state to a temp file, fsyncs it, renames it over the log and fsyncs the directory.
- The port is bound before recovery, so connections queue in the backlog while the log loads.
- Each connection has its own goroutine and the body is read before any lock is taken, so slow or silent clients block nobody; header and read timeouts drop them.
- Body over 64 KiB gives 413 (by Content-Length or MaxBytesReader); bad JSON, types or ranges give 400; unknown path 404; wrong method 405.
- `/write` gives 200 only when the token equals the newest token ever issued for that camera.
