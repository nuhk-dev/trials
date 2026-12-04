# How it stays correct

- No state is cached between requests: every request reads its caller's role and grants from PostgreSQL, so a change answered by any copy applies to the next request everywhere.
- Schema is created lazily on the first request that reaches the database, under an advisory lock, so several copies starting together do not race. The HTTP listener starts before any database contact.
- Every user/grant mutation (and the empty-table admin bootstrap) takes one transaction-scoped advisory lock, so "last admin", "device with manage" and bootstrap checks are serialized across all copies.
- PATCH locks the event row (`FOR UPDATE`) and compares `If-Match` with the stored version inside the same transaction.
- Idempotent POSTs take an advisory lock on hash(user, key); the stored response and body hash decide replay (201), conflict (409), or expiry after 24 h (by database `now()`).
- Paging is keyset on the immutable pair (at, seq) in descending order; the cursor is `at_seq`, so inserts and deletes never cause repeats or skips.
- A hand-rolled pool caps connections at 8 (semaphore). Each request's database work runs under a 1.8 s deadline; on timeout or any database error the connection is terminated (never reused) and the answer is 503. New connections are tried on every request, so service resumes as soon as the database is back.
- Transactions are explicit BEGIN/COMMIT; a 2xx is only sent after COMMIT returns (synchronous_commit default), so it is durable.
- Labels and notes are stored as ASCII-escaped JSON text, so NUL characters and odd Unicode survive PostgreSQL text.
- Bodies over 64 KiB are rejected with 413 while streaming; routing (404/405) happens before auth and database access.
