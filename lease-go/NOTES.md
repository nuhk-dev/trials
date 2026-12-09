# Correctness notes

- All state is an append-only log (leases.jsonl) in $DATA_DIR; on start it is
  replayed to rebuild the in-memory maps.
- A request is answered 200 only after its record is written and fsynced, so
  kill -9 loses nothing acknowledged; a torn trailing line is truncated at
  replay because it was by definition never answered 200.
- Expiry is absolute wall-clock ms, so restarts neither lengthen nor shorten
  a lease; tokens are max(persisted)+1 per camera, so they only rise.
- One mutex covers validate-check-append-apply, so of any number of
  concurrent acquires exactly one wins, and losers see the winner's lease.
- The lock is held only for a short fsync; each connection reads its body
  (64 KiB cap, over it 413) before locking in its own goroutine, so slow or
  silent clients block nobody and >10 acquires/s are easy.
