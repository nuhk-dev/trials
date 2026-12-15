How it stays correct
- One asyncio task per camera; a bad message ends only that connection.
- Segments are ftyp+moov then complete moof+mdat fragments appended in order;
  each is one write+fsync (~0.5 s): disk bytes are a prefix cut at a fragment
  edge, so a kill leaves pages and a power cut leaves a safe prefix.
- The last buffered sample stays pending: its duration is the gap to the next
  frame once it arrives; the frame whose next had not arrived may be lost.
- Times come only from epoch + PTS; the monotonic clock drives flush cadence.
- Boundaries: keyframe start, keyframe >= 2 s, frame >= 60 s, PTS regress /
  jump, config change; tail dur = next gap if within 5 s, else the previous
  sample's duration (3600 ticks for an only frame).
- PTS is recoverable from the file (tfdt + trun durations); the dot name
  embeds epoch/first PTS, so recovery cuts at the last complete fragment,
  fsyncs, hard-links to the segment name (never overwrites), fsyncs the dir.
- Disk full: the failing fragment is dropped, flushes retry, within 2 s of
  free space, without dropping the connection.
