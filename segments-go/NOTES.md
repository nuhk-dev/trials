# How it stays correct
- One goroutine per connection; strict wire-protocol parsing — any violation
  ends only that connection, keeping what it had recorded.
- Segment rules per frame: keyframe start, cut at the first keyframe ≥2 s in,
  60 s cap, PTS not increasing or >5 s jump, config change. The last sample's
  duration is the PTS gap to the next sent frame when it follows within 5 s
  under the same configuration, else the previous sample's duration (3600 if
  it is the only one).
- File layout is standard ISO BMFF: ftyp, moov (mdhd 90000, vide handler,
  avc1 with the 78-byte VisualSampleEntry before avcC, mvex/trex), then
  96-byte moof + mdat pairs; trun flags 0x701, ISO 14496-12 sync bits.
- Durability: fragments appended continuously and fdatasync'ed every 5 frames
  (≈200 ms at 25 fps, inside the 1 s killed / 2 s power-cut deadlines); at
  close: settle the last duration, sync, rename from the dot-name, fsync the
  directory — a named file is never partly written.
- Restart: dot-names .w-<firstPTS>-<epoch>-… are scanned, truncated to the
  last complete fragment, duration settled, renamed; named files untouched.
- Disk full: write failures lose only frames; recording resumes by itself.
