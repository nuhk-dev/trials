# How it stays correct

- All state lives in PostgreSQL; no caches. Every request reads the caller's role and grants afresh, so user/grant changes apply to the next request in every copy.
- Schema is created with `IF NOT EXISTS` inside a transaction holding an advisory lock, so several copies can start at once. The `$ADMIN` user is inserted (`WHERE NOT EXISTS (SELECT 1 FROM users)`) at startup and whenever an unknown caller shows up.
- All user and grant changes take one advisory transaction lock, so "last admin" counts and the device/manage checks cannot race (`409`/`422`).
- `POST /events` with `Idempotency-Key`: in one transaction, an `idem` row (user, key) is inserted `ON CONFLICT DO NOTHING` along with the event. Concurrent duplicates block on the unique key until the first commits, then replay it (or `409` if the canonical body differs). Rows older than 24 h are deleted before reuse.
- `PATCH` locks the row (`FOR UPDATE`), checks `If-Match` against the current version and bumps it in the same transaction.
- Paging is keyset on `(at DESC, id DESC)`; `next` is `"<at>.<id>"` of the last row, so inserts/deletes never shift pages.
- Labels and note are stored as JSON-encoded text so any text (even NUL) round-trips.
- The pool holds at most 10 connections and connects lazily; the HTTP listener starts before any DB work.
- Each request has a 1.6 s deadline for DB work; any DB failure is `503`. Broken connections are dropped by pgx and new ones are dialled on the next request, so recovery needs no restart.
- `2xx` is only written after `COMMIT` succeeds (synchronous commit), so it survives crashes.
