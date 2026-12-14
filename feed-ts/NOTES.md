# How it stays correct
- keys.bin in $DATA_DIR is the only file: the commit log, the commit point, and the feed.
  Each record holds the whole change plus the idempotency key and request fingerprint.
  Readers get pages by reading record bytes from keys.bin; writes are append-only.
- One async fsync of keys.bin closes a group of appends; a 200 is answered only after that
  round, so a 200 is durable, and 100+ puts/s stay cheap.
- Startup: committed number = n of the last complete keys.bin record; a torn tail record is
  truncated. Numbers start at 1, rise by exactly 1, never gap; readers only see durable data.
- Disk full: write/fsync failure truncates keys.bin to the last fsync'd size, answers 507;
  nothing partial survives; reads and restart work; writes resume when space returns.
- RAM: heap capped (v8 flag) so Node GCs Buffer churn promptly; record buffer and scan
  chunks are reused; pages are streamed. Keys verified by reading the record from disk
  (64-bit hash collisions cannot merge keys); 190 MB data stays well under 170 MB.
- Mutations run one at a time through a queue: a retried key returns the first n, racing
  retries add nothing, remove-404 never records the key; long polls (150+) are async.
