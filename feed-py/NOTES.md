# Correctness notes

- One SQLite database in `$DATA_DIR`: `changes`, `current` (live ids), and `idem` (keys).
- A single writer thread assigns `n = MAX(n) + 1` inside one transaction; rollback consumes no number, so there are no gaps.
- `PRAGMA synchronous=FULL`, `fullfsync=ON`, and TRUNCATE journal; HTTP 200 is sent only after COMMIT returns, so acknowledged changes survive kill/power loss.
- Each put/remove and its key row commit together; retries read the key row and return the original n, or 409 if the request differs.
- A 404 remove writes nothing, so its key remains unused.
- The live-id table changes in the same transaction as the log, so remove existence checks match the feed.
- Disk-full errors roll back and answer 507; reads use separate connections and the writer retries after space returns.
- Readers take an in-memory high-water mark under a condition, then fetch immutable rows in bounded chunks; long-polls sleep on that condition.
- Changes are never updated or deleted, so a seen n is never renumbered or rewritten.
- A bounded queue, small SQLite caches, and chunked streaming keep memory small for a 190 MB feed.
