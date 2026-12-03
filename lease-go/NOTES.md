# How it stays correct

- All state lives in memory behind one mutex, so every decision (who wins an acquire, which token) is serialised: of simultaneous acquires exactly one wins.
- Each change appends a JSON line holding the camera's full new state (newest token, holder, token, expiry) to `$DATA_DIR/log`.
- One writer goroutine does group commit: it writes everything queued, fsyncs once, then wakes the waiters. Many acquires share one fsync, so a slow disk still gives well over 10/s.
- No request is answered until every change made before its answer is fsynced, so nothing answered `200` (or anything it saw) can be lost by `kill -9`. A failed write or fsync exits the process; the restart recovers from disk.
- Expiry is stored as absolute wall-clock Unix ms, so downtime counts and a restart neither lengthens nor shortens a lease.
- The newest token per camera is kept after release and in every snapshot, so tokens only rise for the life of the folder; `/write` compares against it.
- Every log line carries a CRC32 and a global sequence number. On start the log is replayed; torn, half-written or foreign bytes anywhere are skipped (replay resynchronises on the next good record, even one glued after junk), and a record older than what is already known for its camera is ignored. The state is then written to `log.tmp` (any leftover removed first), fsynced and renamed over `log` (directory fsynced). The same snapshot-and-rename compacts the log when it grows.
- net/http serves each connection in its own goroutine with read/write timeouts, and bodies are read before the lock is taken, so slow or silent clients never block others.
- Input is checked strictly: JSON object only, strings 1-200 characters, whole-number `ttl_ms` 1..86400000 and `token` >= 1, else `400`; bodies over 64 KiB get `413`.
