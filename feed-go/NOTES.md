# How this stays correct
- One append-only log; each record has lengths, a CRC32 and a sentinel byte, and counts only if all match.
- `n` is assigned only as a record becomes durable, and the file is fsynced before any 200 goes out —
  an acked change survives a power cut and numbers never have gaps.
- On a write/fsync error (disk full) the file is truncated back to the last fsynced byte and the answer is
  507: nothing half-written can come back, reads and restarts keep working, writes resume when space does.
- Startup re-scans the log and truncates a torn tail, so a crash mid-append can't leave a gap or phantom.
- Readers only ever see fsynced, immutable records: seen changes are never altered and nothing at or
  below a seen `n` reappears.
- Each record stores its key and a SHA-256 hash of its request; the key map is rebuilt at startup, so a
  retry returns the original `n` forever, a different request under the same key is 409, a 404 doesn't
  consume the key, and concurrent retries batched together share one `n` (the batch claims each key up
  front, so only the first request under a key is ever written).
- RAM keeps only offsets, key entries and live ids — data is streamed from disk by offset — so memory
  stays small however big the feed. One writer goroutine serialises appends and batches fsyncs.
