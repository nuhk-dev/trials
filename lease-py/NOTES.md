# Lease service — correctness notes

- Python 3.13 stdlib only (`http.server`, `sqlite3`); no third-party code.
- State is SQLite in `$DATA_DIR/lease.db`, WAL mode, `synchronous=FULL`.
- One writer thread runs every state operation in a batched `BEGIN IMMEDIATE`
  transaction and fsyncs on `COMMIT` before any 200 is written, so `kill -9`
  loses nothing that was acknowledged.
- Serialising all decisions means concurrent acquires for a camera have
  exactly one winner; the winner sets `max_token = max_token + 1`.
- `end_ms` is an absolute wall-clock deadline, so leases expire while the
  process is down and restart neither extends nor shortens them.
- `/write` compares the supplied token with the persisted per-camera
  `max_token`, i.e. the newest token ever issued.
- ThreadingHTTPServer gives each connection its own thread, so slow or silent
  clients block only themselves; requests are bounded by a 64 KiB body limit.
