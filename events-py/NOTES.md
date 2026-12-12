# How this stays correct
- Authorization (role, grants) is read from PostgreSQL on every request, so changes apply to every running copy from the next request on.
- One asyncpg pool (max 10 connections) reused by every request, one pool-acquire per request; connect timeout 1.2 s answers 503 fast while the database is down, and a down-classified error expires pooled connections so the next request reconnects as soon as the database is back — no restart needed.
- A non-admin's listing is filtered in SQL to the cameras it holds a grant on, so a filter for an ungranted camera is an empty 200 page, not 403; a hidden event is 404 just like a missing one.
- Schema is created once; a background loop re-runs the admin bootstrap (advisory lock + empty-table check), so racing copies agree on one $ADMIN.
- Idempotency: PRIMARY KEY (user, key) with INSERT ON CONFLICT — concurrent replays block on the index and return the winner's event; a stored body hash makes a reused key with a different body 409; rows older than 24 h are replaced.
- Last-admin rules lock all admin rows first (fixed lock order), so parallel delete/demote attempts on the last admin see each other; only 409s commit.
- PATCH uses UPDATE ... WHERE version=$3: lost updates are 412, never silent overwrites; every 2xx is a committed transaction, so an answered write survives SIGKILL.
- Keyset paging on (at DESC, id DESC) is a stable order no insert or delete disturbs, so pages never repeat or skip surviving events.
- Validation is pattern/shape based; every deviation is 400, bodies over 64 KiB 413, unknown path 404, wrong method 405, forbidden 403.
