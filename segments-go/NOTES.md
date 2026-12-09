# How it stays correct

- A segment is written append-only in whole `moof+mdat` fragments, so any
  prefix ending at a fragment boundary is a playable file.
- A segment lives in a hidden temp `.s<start>-<n>` until complete; only a
  rename gives it the final `<start>-<length>.mp4` name, so a named file is
  never modified, and recovery only ever touches files starting with `.`.
- Pending frames become a fragment and are fsynced every 500 ms (and past
  512 KB), so a kill loses nothing written, and a power cut loses at most
  ~0.5 s, well under the 2 s bound; rename is followed by a dir fsync.
- Start time is carried in the temp name, so recovery needs no clock; every
  segment timestamp comes from the hello's epoch plus stream PTS only.
- Startup: bind the socket immediately, recover in the background, and
  process connections only after recovery so a reconnect cannot race a
  rename. Recovery truncates a torn trailing fragment, deletes temps with no
  complete fragment, and removes empty camera dirs.
- Disk full: a failed write/fsync drops only the pending frames, truncates
  the file back to the last committed fragment, and the next flush retries,
  so recording resumes by itself without dropping the connection.
- Boundaries (2 s keyframe, 60 s, PTS regress or gap > 5 s, config change,
  connection end) close the segment immediately and name it at once.
