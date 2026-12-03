# How it stays correct

- One Node thread makes every decision synchronously, so of simultaneous acquires exactly one sees the camera free and wins.
- Every change (acquire, renew, release) is applied in memory and appended as a JSON line to `wal.log`.
- No answer is sent until every change made so far is written and `fdatasync`ed (`finish` waits on a sequence number). So nothing answered, including reads that saw a change, can be lost by `kill -9`.
- Group commit: all changes that arrive during one fsync share the next one, so a slow disk still handles many acquires a second.
- Each camera keeps `max`, the newest token ever issued; it is never dropped, so tokens only rise for the life of the folder. `/write` is `200` only when `token == max`.
- Lease ends are stored as absolute wall-clock times (`Date.now() + ttl_ms`), so downtime counts and restart neither lengthens nor shortens a lease.
- On start: load `snapshot.json`, replay the WAL if its header generation matches, stop at a torn last line (never acknowledged), then write a new snapshot generation (tmp, fsync, rename, fsync dir) and a fresh WAL. This also runs every 20000 records.
- A WAL from an older generation is ignored because the newer snapshot already contains it; replay is also idempotent (acquire applies only if its token exceeds `max`).
- If the disk fails, the process exits instead of answering without durability.
- Slow or silent clients only hold their own socket; the event loop never waits on them.
