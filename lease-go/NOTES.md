# Correctness notes

- All state is an append-only log (leases.jsonl) in $DATA_DIR, replayed on
  start to rebuild the maps; a torn trailing line is truncated at replay
  because it was by definition never answered 200.
- A request is answered 200 only after its record is fsynced, so kill -9
  loses nothing acknowledged.
- Expiry is absolute wall-clock ms, so restarts neither lengthen nor shorten
  a lease; tokens are max(persisted)+1 per camera, so they only rise.
- One mutex covers validate-check-append-apply, so of any number of
  concurrent acquires exactly one wins, and losers see the winner's lease.
- fsync runs after the mutex is released: a slow disk delays only its own
  200, while 409 losers answer instantly and other cameras never queue
  behind one flush, keeping contention rounds far inside a lease lifetime.
- Bodies are read per connection in own goroutine (64 KiB cap, over: 413).
