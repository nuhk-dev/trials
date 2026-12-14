# How it stays correct
- Authorization reads users/grants from the DB on every request (no cache), so changes apply to every
  later request in every copy; the listener binds before any DB work, so it accepts connections fast.
- Pool: max 10 connections, 1.5 s acquire timeout -> 503 within 2 s while the DB is down; the pool
  reconnects on demand, recovery under 5 s without a restart.
- Schema creation, admin bootstrap, role changes and user deletes each run in a transaction holding
  one pg advisory lock: last-admin races serialize, the loser sees the fresh count and answers 409.
  Device-with-manage and manage-grant->device are checked in the same transaction.
- Idempotency: INSERT ... ON CONFLICT (user_id,key) DO NOTHING is atomic; on conflict, sha256 of the
  canonical body: same -> rollback (stores nothing) + stored event 201; different -> 409; >24 h old
  rows are replaced.
- Keyset paging on ("at" DESC, id), id COLLATE "C" for stable ties; cursor is base64url(at,id), so
  concurrent writes never repeat/skip an event that existed at the first page and still exists.
- Optimistic concurrency: UPDATE ... WHERE id AND version RETURNING; no row -> 412; no If-Match ->
  428. 2xx replies come only after commit. Strict serde -> 400; 64 KiB body limit -> 413.
