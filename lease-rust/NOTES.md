# Notes

- One process-wide mutex makes each acquire check-and-issue atomic: exactly one winner.
- Every mutation is appended to `leases.log` as a length-prefixed record and fdatasync'd before the 200 is sent.
- On startup records are replayed in order; an incomplete tail record is detected by its length and truncated, so kill -9 cannot leave a half-applied record.
- Tokens are stored per camera as the last value ever issued, so they strictly rise across release, expiry and restart.
- Expiry is an absolute epoch-millisecond deadline, so downtime neither extends nor shortens a lease.
- `/write` succeeds only for the last issued token; `seq` is ignored.
- Each connection runs on its own thread with socket timeouts, so slow or silent clients do not block others.
- JSON is parsed by a small strict parser; request bodies are capped at 64 KiB and oversized ones get 413.
