# How it stays correct

- Live segments are written to dot files `.rec-<epoch>-<first_pts>-<pid>-<n>` in
  `$VIDEO_DIR/<camera>/`; only a complete segment is ever renamed to
  `<start>-<length>.mp4` (rename after fsync + dir fsync), so a named file is
  never edited and survives power cuts (rule 5).
- A frame's duration is only committed once its successor arrives (or the segment
  ends). A flush every 0.4 s writes all committed frames as one `moof`+`mdat` and
  fsyncs, so frames older than ~0.4 s are durable — well inside the 1 s/2 s kill
  and power-cut budgets. The last buffered frame is never flushed early.
- On restart `recover()` parses each dot file, truncates a torn trailing
  fragment, and renames it with `start`/`length` taken from the dot name and the
  sum of the sample durations; zero-frame dot files are removed.
- Segment cuts: config change or PTS non-increase/>5 s end the segment before the
  frame (last duration = previous frame's duration, or 3600); the 2 s keyframe and
  60 s cuts keep the same timeline so the last duration is the next PTS minus it.
- Disk full: a failed append leaves junk past the last good offset; the next
  write truncates back to it first, so lost frames never corrupt a fragment.
  The connection survives and recording restarts (relying on the next keyframe,
  which rule 1 requires anyway).
- No third-party library: fragmented-MP4 writers (PyAV/ffmpeg) emit extra
  `styp`/`sidx` boxes that the output spec forbids, so boxes are hand-built.
