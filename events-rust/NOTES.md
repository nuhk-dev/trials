# How this service stays correct

- Schema: `users`, `grants(user,camera) PK`, `events`, `idem(user,key) PK` in Postgres.
- The pool never exceeds 10 connections: each live connection holds one semaphore permit for its whole life — checked out, idle, or mid-close — and a dropped connection's permit is freed by a background task only after its socket is fully closed, so a dying backend never coexists with a replacement (pg_stat_activity stays ≤ 10).
- Authorization re-reads the caller's role + grants from the database on every request (one query, nothing cached), so a user/grant change applies to every request that starts after it, in every running copy.
- The HTTP port is bound before the database is touched; each request's DB work runs under one ~1.6 s deadline, and on timeout the query is cancelled and its connection discarded — so a dead database yields 503 within 2 s and a recovered one is usable on the next request, no restart.
- Schema is idempotent `CREATE … IF NOT EXISTS`, run at startup and retried in the background every 2 s; the same loop runs `INSERT … SELECT $ADMIN WHERE NOT EXISTS (SELECT 1 FROM users)`, so $ADMIN becomes admin whenever the database is reachable and empty — the insert's PK conflict makes simultaneous copies collapse harmlessly.
- "Never lose the last admin": every transaction that deletes an admin or demotes one takes a transaction-scoped `pg_advisory_xact_lock` before counting admins, so concurrent attempts serialize and exactly one succeeds while the rest get 409.
- A device can never hold manage: PUT /grants refuses manage for a device (422), PUT /users refuses device for a user with a manage grant (409).
- Idempotency: the idem row and the event are written in one transaction; `ON CONFLICT (user,key) DO NOTHING` waits for a concurrent insert of the same key to finish, so a burst stores one event and everyone replays it; the stored canonical body decides replay vs 409; keys expire after 24 h.
- Paging is a keyset cursor over the total order (at DESC, id ASC) encoded as opaque base64url: whatever else is inserted or deleted, the original events are each returned once across pages.
- PATCH bumps `version` only when it matches `If-Match` (single UPDATE with the version in WHERE) → stale writers get 412, missing If-Match 428.
- Bodies over 64 KiB are refused with 413 before parsing; strict deserialization (`deny_unknown_fields`) turns any other bad body into 400; GET hides events you may not view behind the same 404 as "does not exist".
