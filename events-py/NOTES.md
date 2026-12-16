# How it stays correct

- FastAPI + uvicorn serve the API; asyncpg (pool, max_size=10) is the only way to PostgreSQL.
- The pool is lazy (min_size=0) and schema creation is a background retry loop, so the server
  listens within seconds even when the database is down; every request answers 503 fast.
- A middleware enforces a 1.9 s per-request deadline and maps connection/timeout/postgres
  errors to 503; recovery needs no restart because each request works afresh.
- A second middleware counts body bytes before routing and answers 413 over 64 KiB.
- Users, grants and roles are read from the database on every request, so a change that has
  been answered is visible to every later request in every running copy.
- Admin bootstrap is one statement (INSERT ... WHERE NOT EXISTS ... ON CONFLICT DO NOTHING).
- Last-admin and device-with-manage rules run under LOCK TABLE users in one transaction.
- POST /events inserts the event row first, then the idempotency row, in one transaction:
  the idempotency FK to events(id) is satisfied at insert time; concurrent same-key senders
  serialize on the key's primary key, the loser rolls its transaction back (no orphan event)
  and returns the winner's event; the body hash decides 201 vs 409; keys are per user.
- Keyset paging on a unique total order (at DESC, id DESC); PATCH checks version atomically.
- Labels are validated as up to 16 distinct strings of 1..40 chars; duplicates are 400.
