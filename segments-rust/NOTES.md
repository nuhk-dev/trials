# How it stays correct
- Every frame is appended to a per-camera journal `.journal` (CRC-framed records) and fsynced
  at least every 1.5 s, so frames >2 s old survive a power cut; a torn tail fails CRC and is
  dropped, leaving a valid log.
- A segment is written to a dot-named temp file, fsynced, renamed to `<start>-<length>.mp4`,
  and the directory fsynced; only then is the journal shrunk (temp+rename, atomic). A named
  segment is complete, never modified afterwards, and recovery replays the same journal to
  byte-identical files.
- On restart, every journal is replayed through the same core state machine, so recovery
  rebuilds segments in <10 s; dot-files are cleaned at recovery and at connection close.
- Segment cuts, PTS rules, keyframe gating and durations (last sample: pts gap to the cutting
  frame if it continues the timeline, else the previous sample's) come only from stream time.
- Disk full: failed journal writes drop the frame only (connection untouched); closed segments
  retry on each frame, so recording resumes by itself within 2 s of free space.
- fMP4 follows ISO 14496-12 (trak/mdia/mdhd/hdlr/minf, one fragment per file, sync flags);
  connections end with a drained, clean close (no RST); one thread per camera, samples streamed
  from disk into mdat, so 16 cameras stay far under 150 MB.
