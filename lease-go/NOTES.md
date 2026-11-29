# How it stays correct

- One append-only WAL (`leases.wal`) in `$DATA_DIR`; every mutating decision is appended and fsynced before its `200` is sent, so acknowledged state survives `kill -9`.
- Records are framed with a length and CRC32; on replay a torn or corrupt tail is truncated, then records are applied in order.
- Expiry is stored as an absolute Unix-millisecond deadline, so restart cannot lengthen or shorten a lease.
- A single actor goroutine owns all state and applies requests in arrival order, so simultaneous acquires cannot both win and tokens only rise.
- Tokens are `maxToken[camera]+1`; `maxToken` is rebuilt from every issued-token record, so it never moves backwards across restarts.
- `renew`/`release` require the exact current holder+token and an unexpired deadline; `write` compares against the newest token ever issued.
- Mutations are group-committed: queued operations share one write+fsync, sustaining 10+ acquires/s on a slow disk.
- Handlers read and bound bodies before touching state and hold no lock during network I/O, so slow or silent clients do not block others.
- Bodies over 64 KiB get 413 via `MaxBytesReader`; unknown paths 404, wrong methods 405, and invalid values 400.
