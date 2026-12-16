# How it stays correct
- Authorization reads users/grants from the DB on every request (no cache), so changes apply to every
  later request in every copy; the listener binds before any DB work, so it accepts connections fast.
- Bootstrap runs schema+admin at once at startup, then every second; failures retry every 250 ms, a
  request finding the schema missing wakes it at once; copies agree via a pg advisory lock.
- Pool: max 10 connections, 1.9 s acquire timeout -> 503 within 2 s while the DB is down; reconnects on
  demand (max_lifetime 5 min), recovery under 5 s without a restart.
- Schema/admin bootstrap, role changes and user deletes each run in a transaction holding the advisory
  lock: last-admin races serialize, the loser sees the fresh count and answers 409. Device-with-manage
  and manage-grant->device are checked in the same transaction.
- Idempotency: INSERT ... ON CONFLICT (user_id,key) DO NOTHING is atomic; on conflict, sha256 of the
  canonical body: same -> stored event 201, nothing stored; different -> 409; rows >24 h replaced.
- Listings show only viewable cameras; a filter on a not-viewable camera is an empty 200, not 403.
  Keyset paging on ("at" DESC, id) with id COLLATE "C" and a base64url(at,id) cursor.
- Optimistic concurrency: UPDATE ... WHERE id AND version RETURNING; no row -> 412; no If-Match ->
  428. 2xx replies come only after commit. Strict serde -> 400; 64 KiB body limit -> 413.
