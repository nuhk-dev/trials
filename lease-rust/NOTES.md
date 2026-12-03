# How it stays correct
- All state (per camera: newest token ever issued + current lease) sits behind one mutex, so of simultaneous acquires exactly one wins.
- Lease ends are stored as absolute wall-clock ms, so downtime counts and a restart never lengthens or shortens a lease.
- Every change (acquire/renew/release) is appended as a JSON line to `$DATA_DIR/lease.log`.
- One writer thread batches pending lines, writes and `fdatasync`s them (group commit), so a slow disk still gives many acquires per second.
- No reply is sent until the log is durable up to every change that reply depends on: writers wait for their own record;
  reads and 409s wait for whatever they observed. So no 200 (or 409) is based on state that a `kill -9` could lose.
- On start the log is replayed (only complete lines; a torn tail is an unanswered write), then rewritten compactly via
  temp file + fsync + rename + dir fsync. The log is also compacted the same way when it passes 32 MiB.
- Tokens come from the per-camera `last` counter, which is kept in every snapshot, so they only rise for the life of the folder.
- `/write` answers 200 only when `token == last` (newest ever issued), regardless of expiry or release.
- If a log write or fsync fails, the process exits rather than answer without durability.
- HTTP is hand-written on std threads: one thread per connection, read timeouts, so slow or silent clients block nobody.
- Bodies over 64 KiB get 413 and the connection is closed (half-close + drain so the client sees the answer).
