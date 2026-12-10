# How it stays correct
- One `Mutex<Store>` serializes changes: the free-check and token assignment
  happen in one critical section, so exactly one of many acquires wins.
- Every op answered `200` appends its JSON line to `$DATA_DIR/state.log`
  before the response is written. `write()` survives `kill -9` (the kernel
  keeps written data across a process kill), so nothing answered 200 is lost;
  no per-op fsync, so a slow disk cannot cap throughput under 10 acquires/s.
- One record = one `write()`, so a torn file can only end mid-line; startup
  drops a trailing line with no newline (it was never answered 200).
- Expiry is absolute wall-clock time: down time counts, and a restart can
  neither lengthen nor shorten a lease.
- A persisted per-camera `max_token` never resets, so tokens only rise and
  `/write` knows the newest-ever token even after release or crash.
- Startup replays, then compacts via tmp + fsync + rename. Responses are
  written only after the lock is released, so slow clients never block others.
