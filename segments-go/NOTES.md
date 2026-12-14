# How it stays correct
- One goroutine per connection parses the strict wire protocol; any violation
  ends only that connection; a superseded connection drains, closes, keeps.
- Segmentation (keyframe start, 2 s keyframe cut, 60 s cap, PTS not
  increasing / >5 s jump, config change) is applied per frame and mirrored
  by a reference simulator in the tests.
- Standard ISO BMFF: ftyp, moov with the standard 74-byte VisualSampleEntry
  before avcC, then fixed 96-byte moof+mdat pairs; one sample per trun, real
  durations, ISO sync/non-sync flags.
- Every frame: WriteAt + fdatasync before acknowledgement, so the dot-named
  file is always a valid segment; the previous sample's duration is patched
  in the same sync.
- Close: settle last duration, sync, rename, fsync dir; a named file is
  never partly written. Restart: recover .w- temps (truncate torn tail,
  settle duration, rename), never rewrite named segments; disk-full write
  loses one frame, recording resumes by itself.
