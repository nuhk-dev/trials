# Change feed — how it stays correct

- Every change is one INSERT committed in its own transaction with
  `synchronous=FULL` (+WAL fsync) *before* a `200` is returned, so an answered
  change survives a power cut; nothing is written outside `$DATA_DIR`.
- `feed.rowid` is the change number. We never delete rows, so numbers start at
  1, rise by exactly 1, and never gap or repeat — even after a crash, because
  SQLite resumes at `max(rowid)+1` and only advances on commit.
- Idempotency: a keyed request checks `idempotency(key)` in the same
  transaction as the insert. Matching key+request replays the stored `n` and
  adds nothing; a differing request is `409`; a `404` records no key. This is
  durable across restarts, forever.
- Reads filter `WHERE rowid > n`, so a reader is never shown a change numbered
  `n` or below and any change it has seen is never altered or lost.
- Disk full: writes catch `ENOSPC`/`OperationalError` and answer `507` without
  adding; reads and restart still work, and writes resume when space returns.
- One thread per connection (`ThreadingHTTPServer`), so slow/numerous or 150
  waiting readers never block other clients; data stays on disk so memory
  stays small regardless of feed length.
