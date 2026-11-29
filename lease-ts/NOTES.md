# How it stays correct
- State is an append-only `$DATA_DIR/lease.wal` of complete camera states; each
  line is `FNV1a32(JSON) + " " + JSON`, and a torn trailing line is cut at
  startup so only whole records replay.
- Every mutation updates memory, appends its record, fsyncs, and only then
  answers 200; `kill -9` cannot lose an acknowledged change.
- Records store absolute epoch `expiresAt`, so downtime neither lengthens nor
  shortens a lease; expiry is checked against the clock on every request.
- The per-camera token is stored with the state and only rises, including
  across releases, so `/write` rejects all but the newest token.
- Acquire's check-and-claim is one synchronous step: exactly one concurrent
  acquire wins.
- Concurrent records share one write/fsync (group commit); reads wait for the
  log to be durable first. Bodies are capped at 64 KiB while being read.
- All request handling is async; a slow or silent client blocks only itself.
