# How this stays correct

- Every state change is one JSON line appended to `$DATA_DIR/lease.log` and
  fsynced before the 200 response, so acknowledged changes survive kill -9.
- Startup replays the log in order and truncates a torn tail; a torn record
  was never acknowledged, so no acknowledged change is lost.
- One lock wraps each check-append-update, so simultaneous acquires serialize
  and exactly one gets 200.
- Tokens come from the log's per-camera high-water mark: they only rise, and
  `/write` uses the newest issued token to fence stale writers.
- Expiry is an absolute epoch-ms value, so downtime neither lengthens nor
  shortens a lease.
- One thread per connection keeps slow or silent clients from blocking others;
  bodies over 64 KiB are rejected and the connection is closed.
