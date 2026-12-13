How it stays correct
- One asyncio task per camera; a bad message ends only that connection.
- A segment is ftyp+moov then complete moof+mdat fragments appended in order;
  each fragment is one write+fsync, so disk bytes are always a prefix of the
  intended file, cut at a fragment edge: a kill leaves pages, a power cut
  leaves a safe prefix. Every fragment is fsynced within 1 s of its frames.
- Times come only from epoch + PTS; the monotonic clock drives flush cadence.
- Boundaries: keyframe start, keyframe >= 2 s, any frame >= 60 s, PTS
  regress/jump, config change; length uses the duration rule (previous
  frame's, 3600 ticks for an only frame).
- PTS is recoverable from the file alone (tfdt + trun durations), so a dot
  file plus its embedded epoch/first-PTS yields the exact segment name.
- Restart: cut dot files at the last complete fragment, fsync, hard-link to
  the segment name (never overwrites), fsync the dir; listening within 10 s.
- Disk full: the failing fragment is truncated away, its frames dropped;
  later flushes retry; the connection is never dropped.
- No permissive pure-Python fMP4 muxer fits (pymp4 pins a 2018 construct;
  PyAV is LGPL+ffmpeg), so the ~60-line box writer is hand-written.
