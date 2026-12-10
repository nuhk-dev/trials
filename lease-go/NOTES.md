# Correctness notes

- All state is an append-only log (leases.jsonl) in $DATA_DIR, replayed at
  start. A 200 is sent only after its record is written and fsynced, so
  kill -9 loses nothing; the writer appends in one goroutine, so a torn
  record can only be the last line, and replay truncates it.
- Expiry is absolute wall-clock ms, so restarts neither lengthen nor shorten
  a lease; tokens are max(persisted)+1 per camera, so they only rise.
- One mutex covers validate-decide-apply, so of any number of concurrent
  acquires exactly one wins; memory is updated at decision time under it, so
  losers queued behind an in-flight fsync still see the winner and get 409.
- A writer goroutine folds everything queued during one write+fsync into
  that fsync (group commit), so a burst pays ~one fsync, on a slow disk too.
- Each connection reads its body (64 KiB cap, over it 413) in its own
  goroutine before locking, so slow or silent clients block nobody.
