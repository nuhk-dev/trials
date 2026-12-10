# How this stays correct
- All state lives in PostgreSQL and is read on every request; nothing is cached, so a change committed (and answered) by one copy is in effect for every request that starts after it in every copy.
- A 2xx is written only after COMMIT, so durability is Postgres' job.
- Schema: CREATE ... IF NOT EXISTS inside one transaction behind an advisory lock, so concurrent copies cannot corrupt it; retried in a loop while the database is unreachable.
- Admin bootstrap and the last-admin / device-role rules run in SERIALIZABLE transactions that retry on SQLSTATE 40001: Postgres aborts any schedule in which two racing requests would both pass a check, the loser retries and returns 409.
- Access is decided from a fresh users+grants read per request; manage includes view; "*" covers cameras that do not exist yet; a device can never hold manage (checked inside the same transaction as the grant or role write).
- Idempotency: the (user,key) primary key arbitrates; INSERT ON CONFLICT DO NOTHING waits for the racing insert, then a SHA-256 of the canonically ordered body decides replay (201, stored event) from another body (409); keys older than 24 h are dropped.
- If-Match: the row is locked and the note updated only under the matched version; a lost race is 412; version grows with every change.
- Paging is keyset over the fixed total order (at DESC, id DESC), so pages can never repeat or skip an event that existed at the first page and still exists.
- The pool holds at most 10 connections, dials with 800 ms and a 1.7 s request budget and health-checks, so a dead database answers 503 within 2 s and recovery needs no restart; the socket is bound before any database work.
