# How it stays correct
- All state lives in $DATA_DIR as three append-only files: feed.log (JSON lines, the feed),
  keys.bin (idempotency: n, key, request-fingerprint), live.bin (put/remove journal that
  rebuilds which ids exist). Writes are positional and fsync'd before a 200 is answered.
- Commit order feed -> live -> keys, keys last; keys.bin is the commit point (highest n = n of
  its last complete record). A crash between fsyncs leaves the change out of keys.bin, so
  startup truncates all files back to the last committed record: numbers rise by exactly 1,
  no gaps, and a 200 is only answered once the change is fully durable.
- Startup scans the files as bytes (190 MB in seconds), drops torn tails, rebuilds the line-offset
  index, key table and live-id set, then listens; a restart accepts connections well within 10 s.
- Disk full: any write/fsync failure truncates every file back to its pre-commit size and answers
  507, so nothing partial survives; reads and restart keep working, writes resume once space is back.
- Memory stays small: RAM holds only hashes and offsets. Key lookup uses a 12-byte-slot table and
  verifies the full key + fingerprint from disk, so 64-bit collisions cannot merge keys; the
  live-id set uses 128-bit hashes with tombstones (~2^-128 collision).
- Mutations run one at a time through a queue, so a retried key gets the first n and racing
  retries add nothing; reads answer only up to the last committed n; long polls are async.
