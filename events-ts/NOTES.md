# How it stays correct
- All state lives in PostgreSQL; no caches. Every request reads the caller's role and grants afresh, so user/grant changes apply to the next request in every copy.
- Startup: listens at once; schema creation (`CREATE ... IF NOT EXISTS`) runs in a retry loop under an advisory lock so concurrent copies don't race. `$ADMIN` is inserted with `WHERE NOT EXISTS (SELECT 1 FROM users)` at startup and whenever an unknown user is seen.
- User and grant changes run in one transaction holding a single advisory lock, so "last admin", "device with manage" and role checks are serialised across copies.
- Idempotency: `INSERT ... ON CONFLICT (user, key)` in the same transaction as the event insert; concurrent duplicates block on the unique key, then replay the stored response (or 409 if the body hash differs). Entries older than 24 h are taken over.
- PATCH is a single `UPDATE ... WHERE version = $n`; no row means 412 (or 404 if gone).
- Listing is keyset-paged on `(at DESC, id DESC)`; the cursor is base64url of `at.id` and is re-encoded to validate it, so inserts and deletes never cause repeats or skips.
- Pool max 10 connections; connect timeout 1.5 s, statement timeout 1.4 s, client query timeout 1.7 s, and a 1.8 s per-request deadline that answers 503. Broken clients are destroyed, so the pool reconnects as soon as the database is back.
- A 2xx is only sent after COMMIT (or an autocommitted single statement) returns; Postgres' synchronous commit makes it durable.
