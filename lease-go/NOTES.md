# NOTES — how the lease service stays correct

1. State lives in one append-only log file (`log`) under `$DATA_DIR`; the whole program is rebuilt from it on startup.
2. Each mutation is fsync'd to the log (frame = 8-byte length + 4-byte CRC32 + JSON payload) before the handler returns 200, so nothing answered 200 is lost by a kill -9.
3. On startup the log is replayed; a trailing torn write fails its length/CRC check and is ignored, so a crash mid-write never corrupts committed state.
4. A single mutex guards all state, so concurrent acquires are serialized and exactly one sees the camera free and wins.
5. Per-camera token counters are stored in the log, so tokens only ever rise for the life of the folder, across restarts and after a release.
6. Expiry is an absolute wall-clock time loaded from the log, so a restart neither lengthens nor shortens a lease and a lease can expire while the program is down.
7. renew/release validate the current holder, token and unexpired status before mutating, and only apply in memory after the log write succeeds.
8. release deletes the lease; the next acquire issues a strictly higher token.
9. Every request runs in its own goroutine, so slow or silent clients never block other clients.
