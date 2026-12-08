# Change feed — how it stays correct

- One append-only log under $DATA_DIR; numbers come from a single locked writer, so they rise by 1 with no gaps.
- A 200 is returned only after the record is written and fsynced, so a power cut or kill can never lose or alter an answered change.
- Start-up replays the log to rebuild the index; a torn trailing record is truncated, so replay never invents a gap.
- All access is serialized under one mutex; readers hold it only to copy a bounded response, never during I/O, so slow or numerous clients never stall others.
- Waiters use a condition variable, so 150 readers can block while writers proceed.
- A full disk yields ENOSPC; the store rolls the file back and answers 507 without touching the key, so reads and restart work and writing resumes automatically.
- Idempotency keys live in the log: the same key+request reproduces the first n across restarts; any different request gets 409.
- Memory is only the small index (offsets, live ids, keys); data stays on disk, so RSS stays far below the stored size.
