# How it stays correct
- One `Mutex<Store>` serializes changes: the free-check and token assignment
  happen in one critical section, so exactly one of many acquires wins. The
  lock is held only per op, never while touching a socket, so slow or silent
  clients cannot block others (each connection is its own thread).
- HTTP/1.1 server on `127.0.0.1:$PORT` (and `::1` when available): full
  keep-alive and pipelining, chunked and Expect:100 bodies, 64 KiB cap -> 413.
- Every op answered `200` appends its JSON line to `$DATA_DIR/state.log`
  before the response is written. `write()` survives `kill -9` (the kernel
  keeps written data across a process kill); no per-op fsync keeps throughput
  above 10 acquires/s on a slow disk. One record = one `write()`, so a torn
  file only loses a trailing line, which startup drops (never answered 200).
- Expiry is absolute wall-clock time: down time counts; a restart can neither
  lengthen nor shorten a lease. A persisted per-camera `max_token` never
  resets, so tokens only rise and `/write` fences old tokens across crashes.
- Startup replays the log, then compacts via tmp + fsync + rename.
