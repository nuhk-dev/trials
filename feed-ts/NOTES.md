# How it stays correct
- Three append-only files in $DATA_DIR. keys.bin is the commit log and the commit point: each
  record holds the whole change plus the idempotency key and a request fingerprint. feed.log
  (JSON lines, what readers get) and live.bin (which ids exist now) are caches.
- Appends go to all three files; one async fsync of keys.bin closes a group of appends and a
  200 is answered only after that round, so a 200 is durable and 100+ puts/s stay cheap.
- Startup: highest committed n = last complete keys.bin record. Records not in keys.bin are
  truncated everywhere; if the caches lost their tail, they are rebuilt from keys.bin. So
  numbers start at 1 and rise by exactly 1 with no gaps, and readers only see durable data.
- Disk full: a write/fsync failure truncates every file back to the last fsync'd sizes and
  answers 507; nothing partial survives, reads and restart keep working, writes resume by
  themselves once space is back.
- RAM holds only hashes and offsets: keys are verified by reading the record from disk (no
  64-bit hash collision can merge two keys), the live-id set uses 128-bit hashes; 190 MB of
  data stays far below 170 MB of memory, and startup scans bytes, not JSON.
- Mutations run one at a time through a queue, so a retried key gets the first n and racing
  retries add nothing; long polls (150+) are async; 404 on remove never records the key.
