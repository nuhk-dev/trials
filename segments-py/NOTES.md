# How it stays correct

- Segments are dot files until complete, then renamed after fsync of file
  and directory; a named file is never edited and survives power cuts.
- One writer lock per connection: timer flush, size flush and the close tail
  each append one moof+mdat under it, so mfhd seq rises 1, 2, 3… and
  fragments never interleave or share a number.
- Sample flags (ISO/IEC 14496-12): non-sync bit 27 = 0 for keyframes, 1 for
  others, so sync samples are exactly the keyframes.
- Durations commit only when the successor arrives; a 0.4 s flush writes all
  committed frames + fsync (inside the 1 s / 2 s crash budgets); the last
  buffered frame may be lost, as the rules allow.
- On restart recover() truncates torn tails, names the durable part, and
  deletes dots with nothing durable; live close() does the same.
- Disk full: a failed append is truncated back to the last good offset before
  retry, so partial bytes never corrupt a fragment; the timer resumes within
  0.4 s of space returning, without dropping the connection.
