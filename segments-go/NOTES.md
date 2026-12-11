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
  write/fsync drops only pending frames and cuts the file back to the last
  committed fragment, seeking the write offset there so the retry cannot
  punch a zero hole. Boundary frames (2 s key, 60 s, PTS regress or >5 s
  gap, config change, connection end) close and name the segment at once.
