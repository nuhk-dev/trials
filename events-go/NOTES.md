# How it stays correct
- HTTP starts before any DB work; migrate/seed/purge run in a loop, so a dead DB gives fast 503s (1.8 s request-scoped context) and recovery needs no restart; pgxpool caps at 10 connections.
- Users and grants are read from the DB on every request, so changes are seen by every running copy as soon as they commit — no cache to invalidate.
- Last-admin rules lock all admin rows in one transaction, so concurrent deletes/demotions serialize and the last admin always loses.
- Grant PK (user, camera) with upsert keeps one row per pair; user delete cascades to grants and idempotency keys; device+manage is rejected.
- Idempotency: PK (user, key); the unique index arbitrates concurrent sends — the loser reads the winner's event; body equality is SHA-256 over camera, at, kind, ordered labels; rows older than 24 h expire.
- PATCH locks the event row, compares version, then bumps it: one writer wins, the other gets 412; 2xx is written only after COMMIT.
- Paging is keyset (at DESC, id DESC) in `next`; inserts/deletes cannot repeat or skip events that existed at the first page and still exist.
- Bodies go through http.MaxBytesReader (over 64 KiB → 413) and strict DisallowUnknownFields decoding; numbers are json.Number so non-integers are 400.
- Method/path tables come from ServeMux: unregistered paths 404, registered path with the wrong method 405.
