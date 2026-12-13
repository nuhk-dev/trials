# How it stays correct
- All mutations run under one tokio Mutex over the in-memory map, so of any number of simultaneous acquires exactly one wins.
- Each request answered 200 (acquire/renew/release) is appended as one JSON line to $DATA_DIR/lease.log and fsynced (sync_all) before the response is sent; nothing answered 200 is lost to kill -9.
- The log is append-only and replays on startup, so a camera's tokens only ever rise for the life of the folder, across restarts.
- A torn trailing line (crash after write, before fsync) is unparseable and skipped; that write was never answered 200.
- Expiry is stored as absolute wall-clock ms: a lease ends on time by the clock including while down; restart never lengthens or shortens one.
- /write answers 200 only when token equals the newest token ever issued for that camera (kept per camera in the log, never lowered).
- Body > 64 KiB gives 413 via axum DefaultBodyLimit; id/ttl/token validation gives 400; the router gives 404/405.
- axum + tokio serve each connection as its own task, so slow or silent clients never block others.
- Startup (bind + replay) is milliseconds: connections accepted well within 10 s.
