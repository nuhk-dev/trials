# How it stays correct
- Every frame goes to a per-camera journal `.journal` (CRC-framed records), fsynced every 1 s:
  frames >2 s old survive a power cut; a torn tail fails CRC and leaves a valid log prefix.
- A segment is written to a dot-named temp file, fsynced, renamed to `<start>-<length>.mp4`,
  directory fsynced; only then is the journal shrunk (temp+rename, atomic). A named segment is
  complete, never modified; restart replays every journal through the same core state machine,
  so recovery rebuilds segments in <10 s and cleans dot-files.
- Cuts, PTS rules, keyframe gating and durations (last sample: pts gap to the frame that cut
  the segment if it continues the timeline, else the previous sample's) come only from stream time.
- Disk full: failed journal writes drop the frame only (connection untouched); closed segments
  retry on each frame, so recording resumes by itself within 2 s of free space.
- fMP4 follows ISO 14496-12 (trak/mdia/mdhd/hdlr/minf, one fragment per file, sync flags);
  avcC follows the avc1 `depth` word directly (fixed header 78 bytes) — the checker parses
  avc1 children there, an extra word shifts the parse and corrupts every file.
- Connections end with a drained, clean close (no RST/EPIPE); one thread per camera, samples
  streamed from disk into mdat, so 16 cameras stay far under 150 MB.
