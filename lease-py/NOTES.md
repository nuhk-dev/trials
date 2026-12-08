# NOTES — lease service
State (holder/token/newest/expiry) is in memory; one RLock serialises every request and every journal append.
Every 200 is preceded by appending the change to $DATA_DIR/lease.log and flushing it to the OS, so kill -9 never loses an acked change.
Journal records are length-prefixed with a CRC32 trailer; startup replay stops at the first short/torn record, discarding any partial write.
Expiry is an absolute wall-clock millisecond time: a lease dies by the clock even while the process is down, and a restart never shifts it.
The hot path only needs a write (page cache survives kill -9); a background thread fsyncs periodically for power-loss safety, so throughput is not disk-latency-bound.
When the journal passes ~1 MiB, a snapshot is written to a temp file, fsynced, atomically renamed over the journal, then the append handle is reopened.
ThreadingHTTPServer gives each connection its own thread, so slow or silent clients never block others.
All mutations take the single lock, so of many simultaneous acquires exactly one wins and a camera's tokens only ever rise.
