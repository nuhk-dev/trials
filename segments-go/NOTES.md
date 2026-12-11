# How it stays correct

- Append-only whole `moof+mdat` fragments: any prefix at a fragment
  boundary is a playable file; a segment stays a hidden `.s<start>-<n>`
  temp until its rename, so named files are never modified.
- A sample's duration is the PTS gap to the next recorded frame, so the
  newest frame is held back until that frame arrives; recovery names an
  interrupted temp after rewriting its last sample's duration to the frame
  before it, since the frame after it was lost with the power cut.
- Fragments are fsynced every 500 ms (and past 512 KB); the temp name
  carries the start time, so recovery needs no clock. Disk full: a failed
  write/fsync is retried, not dropped — pending frames stay buffered in
  memory (capped) and the torn tail is cut back to the last committed
  fragment, so the file keeps its first frame (tfdt 0) and every frame
  arrives once space returns; only a close that still finds no space keeps
  the temp (recovery names it later) and only a cap overflow ends the
  segment. Boundary frames (2 s key, 60 s, PTS regress or >5 s gap, config
  change, connection end) close and name the segment at once.
