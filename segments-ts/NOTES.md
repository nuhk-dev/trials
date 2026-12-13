# How it stays correct

- One fragment per frame: moof+mdat appended at a tracked offset. The next
  frame fixes the previous sample's duration in place (same size, no rewrite).
- The last sample's duration is written as "duration of the frame before it"
  (3600 if alone), so a file's tail is already its final tail: publishing
  never edits data, and recovery only truncates torn bytes.
- Killed: every frame is write()n immediately, so it survives the process;
  startup recovery rebuilds dot-prefixed temp files (start PTS comes from the
  temp name, length from the last trun).
- Power cut: fsync every second, fsync before rename, fsync the directory
  after; a torn tail is dropped by scanning for the last complete mdat.
- Publishing uses link+unlink, so a named segment is never overwritten; a
  failed publish (disk full) retries from the 1 s tick.
- Disk full: a failed write truncates back to the last complete fragment, the
  frame is lost, the connection stays open, the next frame retries.
- Segment rules (keyframe gate, 2 s/60 s/PTS-jump/config ends) are checked
  in handleMessage before recording the frame.
- Checked mp4-muxer (MIT, deprecated) and mediabunny (MPL-2.0): their box
  list and millisecond-rounded timestamps can't meet the exact byte layout,
  so the fMP4 writer is small and hand-rolled.
