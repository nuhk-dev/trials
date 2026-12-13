# How it stays correct
- Every frame is appended to a per-camera journal `.journal` (CRC-framed records) before use;
  the journal is fsynced at least every 1.5 s, so >2 s-old frames survive a power cut.
- A segment is written to a temp file, fsynced, renamed to `<start>-<length>.mp4`, and the
  directory fsynced; only then is the journal shrunk (via temp+rename, atomic). So a named
  segment is always complete and never modified afterwards.
- Killing loses only the unflushed journal tail; on restart every journal is replayed through
  the same state machine, so recovery rebuilds byte-identical segments in <10 s.
- Segment boundaries, PTS rules, keyframe gating and durations are decided solely from stream
  time (PTS) in core.rs; live and replay share it, so recovery is deterministic.
- Disk full: journal appends that fail drop the frame and truncate back to the last valid
  record, so the journal stays valid; segment writes retry every incoming frame (and inside
  connection close), resuming within 2 s of free space without touching the connection.
- One thread per connection; a per-camera mutex serializes live/recovery/replacement;
  frames are streamed from disk into mdat, so memory stays small.
