# How the lease service stays correct

- All state lives in `$DATA_DIR/leases.db` (SQLite, WAL, `synchronous=FULL`): each mutation is one `BEGIN IMMEDIATE`…`COMMIT` that fsyncs before it returns, so the 200 is only sent once the decision is on disk; `kill -9` never loses a 200.
- Expiry is stored as an absolute wall-clock nanosecond (`time.time_ns`), so leases end on time while the program is down and a restart never lengthens or shortens one.
- One process-wide lock serializes every state change: of simultaneous acquires exactly one wins; the rest see the live lease and get 409.
- Tokens per camera only rise: `max_token` persists in the folder, survives restart, release and expiry, and `/write` checks `token == max_token` (the newest token ever issued).
- `/release` clears holder/expiry but keeps `max_token`, so a released camera is free yet old tokens stay stale.
- uvicorn is async: bodies are streamed (byte-counted, >64 KiB → 413) so slow or silent clients never block others; blocking SQLite calls run in FastAPI's threadpool.
- Field validation: `camera`/`holder` are 1..200-char strings, `ttl_ms` an int 1..86400000, `token` an int ≥1 (bools and floats rejected); non-JSON, non-object, missing fields → 400; unknown path 404; wrong method 405.
