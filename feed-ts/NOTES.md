# How it stays correct
- keys.bin is the commit log and commit point: each record holds the whole change plus the
  idempotency key and request fingerprint. feed.log (JSON lines, what readers get) and
  live.bin (which ids exist now) in $DATA_DIR are caches. All writes append-only.
- One async fsync of keys.bin closes a group of appends; a 200 is answered only after that
  round, so a 200 is durable, and 100+ puts/s stay cheap.
- Startup: highest committed n = last complete keys.bin record; records not in keys.bin are
  truncated everywhere; caches that lost their tail are rebuilt from keys.bin. Numbers start
  at 1, rise by exactly 1, never gap; readers only ever see durable data.
- Disk full: write/fsync failure truncates every file to the last fsync'd sizes, answers 507;
  nothing partial survives; reads and restart work; writes resume when space returns.
- RAM: only hashes and offsets. Keys verified by reading the record from disk (64-bit hash
  collisions cannot merge keys); live-ids use 128-bit hashes; 190 MB data << 170 MB memory.
- Mutations run one at a time through a queue: a retried key returns the first n, racing
  retries add nothing, remove-404 never records the key; long polls (150+) are async.
