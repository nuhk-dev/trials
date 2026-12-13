# How it stays correct

- State is an append-only journal (`$DATA_DIR/journal.log`); every change answered
  200 is written and fsynced *before* the reply, so a kill -9 cannot lose a 200.
- On start the journal is replayed in order. A torn trailing line (crash mid-append)
  stops replay; earlier records stand. The token counter and max-per-camera token are
  recovered from the journal, so tokens only ever rise for the life of the folder.
- Expiry is stored as an absolute wall-clock ms timestamp, so downtime counts and a
  restart never lengthens or shortens a lease.
- One mutex serializes state changes: exactly one acquire wins among simultaneous
  requests; renew/release only match the current, unexpired holder+token; /write
  checks the token against the newest token ever issued for that camera.
- HTTP: net/http serves each connection on its own goroutine, so slow/silent
  clients never block others; bodies over 64 KiB get 413 via MaxBytesReader;
  Go 1.22 method-routing patterns give 404/405 for free.
- Stdlib only (no third-party deps fit an fsync WAL better than append+fsync).
