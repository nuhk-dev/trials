# Notes

- One writer thread owns all state and all log writes; HTTP threads only parse and enqueue. Every decision is serialised, so simultaneous acquires have exactly one winner.
- Decisions are appended to `lease.log` as checksummed one-line records and `fdatasync`ed before any 200 is sent, so acknowledged leases survive `kill -9`.
- Startup replays the log in order; the first bad or short record (a torn tail) is discarded and the file truncated to the last good record.
- Expiry is an absolute Unix-millisecond deadline, so downtime neither extends nor shortens a lease.
- Tokens are per-camera counters recovered as the maximum token in the log, so they only rise for the life of the folder.
- `/write` compares against that maximum token ever issued (fencing), independent of the current lease.
- A thread per connection plus socket read/write timeouts keeps silent or slow clients from blocking anyone else.
- No external crates, so `cargo build --release` works offline.
