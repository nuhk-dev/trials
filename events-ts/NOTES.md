# How it stays correct
- No state is cached in the process: every request reads the caller's role and grants from PostgreSQL, so a committed change applies to every later request in every copy.
- Schema is created lazily with `CREATE ... IF NOT EXISTS` under an advisory lock, so several copies starting at once do not race; the listener opens before the database is touched.
- All user and grant changes take one transaction-scoped advisory lock, so last-admin checks, "device with manage" checks and concurrent role changes are serialised.
- Idempotency: `INSERT ... ON CONFLICT DO NOTHING` on (user, key) inside the event-creating transaction; concurrent duplicates block on the unique index, then read the stored response (or 409 on a different canonical body). Rows older than 24 h are reused as new.
- PATCH is a single `UPDATE ... WHERE version = $v`; no row means 412 (or 404 if the event is gone).
- Listing uses keyset paging on `(at DESC, id DESC)` with ids in `COLLATE "C"`; the cursor is the last (at, id), so inserts and deletes never cause repeats or skips.
- Every 2xx is sent only after COMMIT (synchronous commit), so it survives crashes.
- Pool: max 10 connections, 1.5 s connect and query timeouts, plus a 1.9 s per-request deadline that answers 503; a client that saw an error is destroyed, so the pool reconnects on its own once the database is back.
- Error listeners on pool and clients keep a dropped database from crashing the process.
