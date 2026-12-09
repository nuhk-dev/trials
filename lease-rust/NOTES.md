# How it stays correct
- One `Mutex<Store>` serializes every change, so exactly one concurrent acquire
  wins: check and insert happen in the same critical section.
- Each operation answered `200` appends a JSON line to `$DATA_DIR/state.log`
  and fsyncs *before* the response is written, so `kill -9` loses nothing.
- Startup replays the log; a trailing line without a newline is a torn write
  that was never fsynced (never answered 200), so it is dropped.
- Expiry is stored as absolute wall-clock time: down time counts, and restart
  can never lengthen or shorten a lease.
- A per-camera `max_token` is persisted with each acquire and never reset, so
  tokens only rise and `/write` knows the newest-ever token even after release.
- Startup compacts the log via tmp + fsync + rename; a crash mid-compaction
  leaves the old complete log intact.
- One thread per connection with read timeouts keeps slow clients from
  blocking others; fsync per op easily sustains 10 acquires/s.
