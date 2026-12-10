# How it stays correct
- One `Mutex<Store>` serializes every change: check-and-insert happens in one
  critical section, so exactly one concurrent acquire wins.
- Each operation answered `200` appends a JSON line to `$DATA_DIR/state.log`
  and fsyncs *before* the response is written, so `kill -9` loses nothing.
- Startup replays the log; a trailing line without a newline is a torn write
  that was never answered 200, so it is dropped.
- Expiry is absolute wall-clock time: down time counts; restart never changes it.
- A per-camera `max_token` is persisted with every acquire and never reset, so
  tokens only rise and `/write` knows the newest-ever token even after release.
- Compaction on start is tmp + fsync + rename + dir fsync; a crash mid-way
  leaves the previous complete log intact.
- HTTP reader is forgiving (chunked bodies, LF-only lines, 100-continue) and
  slow clients only hold their own thread, never the lock or other clients.
