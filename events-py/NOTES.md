# How it stays correct

- FastAPI + uvicorn serve the API; asyncpg (pool, max_size=10) is the only way to PostgreSQL.
- The pool is created lazily (min_size=0) and schema creation is a background retry loop, so the
  server listens within seconds even when the database is down; every request answers 503 fast.
- A middleware enforces a 1.9 s deadline per request and maps connection/timeout/postgres errors
  to 503, so "503 within 2 seconds" and recovery (new connections, no restart) both hold.
- A second middleware counts body bytes before routing and answers 413 over 64 KiB.
- Users, grants and role checks are read from the database on every request, so a change that has
  been answered is visible to every later request in every copy.
- Admin bootstrap is one statement (INSERT ... WHERE NOT EXISTS ... ON CONFLICT DO NOTHING), so
  several copies racing on an empty database create exactly one admin.
- Last-admin and device-with-manage rules run under `LOCK TABLE users` in one transaction, so
  concurrent requests see consistent counts; exactly one of a racing pair can succeed.
- Idempotency uses INSERT ... ON CONFLICT (user_id, key) DO NOTHING: concurrent senders serialize
  on the primary key; the loser reads the stored event; the body hash decides 201 vs 409. Rows
  older than 24 hours are replaced, and the FK to events cascades so a deleted event frees its key.
- Events list with keyset paging on a unique total order (at DESC, id DESC): inserts and deletes
  during paging never repeat or skip a surviving event; cursors are opaque base64 strings.
- PATCH uses UPDATE ... WHERE version = If-Match, so the version check is atomic (412 on miss).
- Labels arrive as a list of strings, are deduplicated keeping order, and are stored as JSONB.
