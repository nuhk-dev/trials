# How this stays correct

- State: per camera a lease (holder, token, absolute expiry) plus the highest token ever issued; both in memory and in `wal.log`, an append-only log in DATA_DIR.
- A 200 is preceded by appending the change as one JSON line to the WAL and fsyncing it; memory updates and the reply happen only after the fsync, so nothing a client was told 200 is lost to `kill -9`.
- On start the WAL replays in commit order; a torn trailing line (killed before its fsync, so never acknowledged) fails UTF-8/JSON decode and is skipped.
- Expiry is a wall-clock deadline, so downtime consumes lease time and a restart neither lengthens nor shortens a lease.
- Tokens are `last_issued[camera] + 1`; that counter only rises and survives release and expiry, so per-camera tokens rise for the folder's life and /write checks "newest ever issued" exactly.
- One lock covers check + WAL append + state mutation, so concurrent acquires serialize and exactly one wins.
- ThreadingHTTPServer gives every connection its own thread (60 s idle timeout), so slow or silent clients block only themselves; one fsync per 200 easily covers 10 acquires/s on a slow disk.
