# Notes

- SQLite WAL + `synchronous=FULL`: a commit is fsynced before 200; the directory entry is fsynced at startup; SIGTERM uses `os._exit` so WAL/SHM survive.
- Each put/remove is one `BEGIN IMMEDIATE` transaction: key lookup, id-existence check, `n = MAX(n)+1`, change row and key row commit together; failures add nothing, so numbers never gap.
- The changes table is append-only and `n` is immutable, giving ordering and the "never re-show a number" rule directly.
- Keys persist as `key -> SHA-256(op, id, data), n`; a repeat returns the stored n, any difference is 409; a 404 remove writes no key.
- `SQLITE_FULL`/ENOSPC rolls back and answers 507; reads use separate WAL connections and keep working; later writes retry without a restart.
- Memory stays bounded: 2 MiB page cache per connection, 8 reader connections, and `/since` streams 32-row chunks instead of buffering.
- Long polls block on a condition variable without holding a DB connection; one thread per connection and socket timeouts isolate slow clients.
