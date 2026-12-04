# How it stays correct

- PostgreSQL is the only state; nothing is cached, so every request re-reads the caller's role and grants and sees every committed change from any copy.
- The listener opens before the database is touched; schema creation runs in a retry loop (and on demand) under a transaction advisory lock, so many copies can start at once.
- One pgx pool with MaxConns 10. Every request's database work runs under a 1.8 s deadline; any database failure becomes `503`. Dead connections are dropped and replaced, so service resumes without a restart.
- `2xx` is written only after `COMMIT` returns (synchronous commit), so answered changes survive a crash.
- All user and grant changes take one advisory transaction lock, then check: last admin (`409`), device with manage (`409`/`422`). Concurrent demotions/deletions are serialised.
- `$ADMIN` is inserted as admin at start-up and whenever a lookup misses while the users table is empty (same lock, `WHERE NOT EXISTS`).
- Idempotency: one row per (user, sha256(key)) inserted in the same transaction as the event with `ON CONFLICT ... DO UPDATE ... WHERE expired`. A concurrent duplicate blocks on the row until the first commits, then replays it; a different canonical body is `409`.
- PATCH locks the row (`FOR UPDATE`), checks permission then version, and bumps the version in the same transaction.
- Listing is keyset pagination on `(at DESC, id DESC)`; the cursor is the last `(at, id)` returned, so inserts and deletes never cause repeats or skips.
- Events the caller cannot view are `404`, indistinguishable from missing ones; view-only callers get `403` on changes.
- Labels and note are stored as JSON text so any text (including NUL) round-trips.
