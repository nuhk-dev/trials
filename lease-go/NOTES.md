# How it stays correct

- All state (current lease per camera, highest token ever issued per camera) sits behind one mutex, so of simultaneous acquires exactly one wins and tokens rise by one each time.
- Every change is appended as a JSON line to `$DATA_DIR/state.log`. A single writer goroutine group-commits: one write + fsync covers every request queued meanwhile, so a slow disk still serves many acquires a second.
- No answer is sent until the log is fsynced up to the point the request saw (reads and 409s included), so nothing answered can be lost or contradicted after `kill -9`.
- Leases store an absolute wall-clock expiry (unix ms); restarts neither lengthen nor shorten them, and a lease expires while the program is down.
- On start the log is replayed; a torn last line (never acknowledged) is ignored. The state is then rewritten as a snapshot to `state.tmp`, fsynced, renamed over `state.log`, and the directory fsynced. The same compaction runs when the log passes 4 MiB.
- The highest token per camera is kept in every snapshot even after the lease ends, so tokens never repeat for the life of the folder; `/write` is 200 only for that token.
- The port is bound before replay, so connections are accepted at once. net/http serves each connection on its own goroutine with read timeouts, and no lock is held while reading a body, so slow or silent clients block nobody.
- Validation: names are 1-200 characters (runes); `ttl_ms` 1..86400000 and `token` >= 1 must be whole JSON numbers; bodies over 64 KiB get 413.
