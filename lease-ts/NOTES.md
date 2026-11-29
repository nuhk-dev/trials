# How it stays correct

- All state is one append-only log, `lease.log`, in `$DATA_DIR`; nothing else is needed to restart.
- Every mutation is written to the log before its `200` is sent, so a `kill -9` cannot lose an acknowledged write; fdatasync runs in the background for power-loss safety.
- On startup the log is replayed. A torn trailing record from a crash mid-write is truncated and ignored.
- Each camera keeps the highest token ever issued plus the current lease `{holder, token, absolute expiry}`.
- Expiry is an absolute wall-clock time, so downtime neither lengthens nor shortens a lease.
- Decisions mutate memory synchronously (Node is single-threaded), so of any number of simultaneous acquires exactly one wins.
- Queued records are coalesced into one write (with one background fdatasync), keeping throughput up on a slow disk.
- Reads come from memory. Request bodies are read asynchronously with a 64 KiB cap, so slow or silent clients never block others.
- Input fields are validated (type, length, range) before any state change; `seq` is ignored as allowed.
