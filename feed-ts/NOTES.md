# Change feed notes

- One append-only WAL in `$DATA_DIR/wal.log`; data frames carry a length, CRC32, op, n, id, key and data (UTF-16LE), and every batch ends with a commit frame.
- A change's number and `last` advance only after the batch (data plus commit frame) is written and fsynced, so every 200 is durable and unacknowledged bytes stay invisible.
- Replay promotes a batch only when its commit frame, every CRC and the number sequence all validate; otherwise it truncates at the previous commit. A torn power-loss batch is therefore all-or-nothing and numbering stays gap-free.
- Keys live in the records, so replay rebuilds the key map and live-id set exactly: same key+request returns the stored n, anything else is 409, and a 404 writes nothing so it uses no key.
- Writes are serialised and batched behind one fsync; reads use async positioned reads and GET responses stream with backpressure, so slow or numerous clients never block the writer.
- On write/fsync failure (ENOSPC) the unacknowledged tail is truncated back and the request gets 507; later writes retry, so writing resumes when space returns without a restart.
- Memory holds only one offset and two 128-bit digests per change; record data stays on disk.
