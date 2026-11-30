# Change feed - how it stays correct

- One append-only `feed.log`; each frame is `magic, len, crc64` plus a binary record holding n, op, id, data, key hash and request hash.
- A write is acknowledged 200 only after `pwrite` + `fdatasync`; n is assigned under the same mutex, so numbering has no gaps and acknowledged changes survive power loss.
- Restart replays the log, checks magic/length/checksum and n == previous+1, and truncates a torn or invalid tail before it listens.
- Only offsets and hashes stay in memory; change bytes are read with `pread`, so a 190 MB feed does not become 190 MB of RAM.
- Idempotency is a key-hash map to (first n, request hash), rebuilt from the log; same key+request returns n, anything else is 409.
- Live ids are tracked by hash so `remove` can answer 404 without writing; a 404 stores nothing, leaving the key unused.
- On a failed write (e.g. ENOSPC) the file is truncated back to the committed offset and 507 is returned; the next write retries, so recovery needs no restart.
- Readers wait on a condvar without holding the lock, 150+ at once; each connection has its own thread, so slow clients cannot block others.
- Framing, fsync-before-ack and startup truncation together give the no-gap and never-lost guarantees.
