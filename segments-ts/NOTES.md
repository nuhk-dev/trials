# How it stays correct

- One fragment per frame: moof+mdat appended at a tracked offset; the next
  frame fixes the previous sample's duration in place (fixed-size patch).
- Last sample duration: gap to the next sent frame on a frame-arrival cut
  (2 s keyframe, 60 s cap, PTS jump); duration of the frame before it on a
  PTS that does not increase, a configuration change, or connection end.
- avc1 has the exact 78-byte ISO 14496-15 fixed part, then avcC; sample
  flags set bit 16 (non-sync) only on non-keyframes.
- Killed: every frame is write()n at once; startup recovery rebuilds
  dot-named temp files (start PTS from the name, length from the last trun).
- Power cut: fsync every second, fsync file then directory before/after the
  link-based publish (never overwrites a named segment); a torn tail is
  dropped by scanning for the last complete mdat.
- Disk full: a failed/short write truncates back to the last complete
  fragment; the frame is lost, the connection stays, the next frame retries.
- Segment rules (keyframe gate, 2 s/60 s/PTS rules/config change) are
  evaluated per arriving frame before recording it.
