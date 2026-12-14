# How it stays correct
- keys.bin in $DATA_DIR is the only file: commit log, commit point, and feed. Each record
  holds the whole change plus the idempotency key and request fingerprint (append-only).
- Invariant: memory (key table, live set, lastN) reflects ONLY records covered by a
  completed fsync. Appends sit in a pending list; a 200 is answered only after the
  group-fsync round covering the record's bytes succeeds, which publishes it (key table,
  live set, readers) — readers never see undurable data.
- One async fsync closes a group (boundary captured at issue); appends during it open the
  next round. Fsync failure: roll back to the last durable prefix, rebuild memory from
  that prefix alone, answer 507 (adds nothing); writes resume when space returns.
  Startup: last complete record wins, torn tail truncated — numbers start at 1, rise by
  1, never gap, never reused.
- Key: durable hits answer the first n forever; concurrent same-key requests dedup onto
  the in-flight record and share its fsync gate. Mutations run one at a time (queue).
- RAM: heap capped; buffers reused; pages streamed with backpressure and a 4 MB byte cap
  ("at most limit"); keys confirmed by reading records from disk: 190 MB stays <170 MB.
