# Lease service

Correctness notes:

1. A single mutex guards all state; every operation reads/decides/append-logs under it, so no two
   acquires interleave and of many simultaneous requests exactly one sees the camera free and wins.
2. Tokens are per-camera and monotonic: a grant sets token = maxToken + 1, so tokens only ever rise
   for the folder's life, even after release and across restarts.
3. State is a write-ahead log. Each acknowledged operation is written and fsync'd before its 200 is
   returned; startup replays the log, so nothing answered 200 can be lost across a kill -9.
4. Log records are length-prefixed with a CRC32. On startup the log is truncated at the first record
   whose length, CRC, or bytes are bad, discarding only a torn/un-acked partial tail.
5. Lease deadlines are absolute wall-clock times (now + ttl). A lease expires by the clock including
   while the process is down, and a restart neither lengthens nor shortens it.
6. Renew extends only the current, matching, unexpired lease; release frees only it (keeping maxToken);
   GET /lease reports a camera only when it is held and unexpired.
7. POST /write returns 200 only when token equals the newest token ever issued (maxToken) for the
   camera, independent of whether a lease is currently live.
8. The server runs one goroutine per request and never holds the mutex while reading the body, so
   slow or silent clients cannot block others; each acquire needs only one small append.
