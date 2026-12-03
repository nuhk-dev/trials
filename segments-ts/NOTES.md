# How it stays correct

- Each connection is parsed strictly (type, length <= 4 MiB, hello/config/frame layout); any fault ends only that connection, which then closes its segment exactly like a normal close.
- A frame is held back until the next frame arrives and fixes its duration; at a timeline break (PTS jump, config change, connection end) it gets the previous frame's duration, or 3600.
- Segment rules (keyframe start, 2 s / 60 s cuts, 5 s PTS gap) live in `Session.onFrame`; all times come from PTS and `epoch`.
- A segment is written to `.<start>-<random>.tmp` in the camera dir: ftyp+moov with the first fragment, then one moof+mdat fragment for the queued frames every 100 ms (positional writes at a tracked offset).
- Dirty temp files are fsynced every 750 ms (at most 3 fsyncs at once so writes keep threadpool threads); the camera dir is fsynced after the temp file is created.
- Closing: truncate to the last good offset, fsync, hard-link to `<start>-<length>.mp4` (never replaces an existing name), unlink the temp, fsync the dir. The name only appears on a complete, synced file.
- Startup (before listening): every dot-file in each camera dir is scanned; the longest prefix of ftyp, moov and complete fragments with consecutive mfhd numbers, matching tfdt and matching mdat sizes is kept, truncated, fsynced and named from the start in the temp name and the summed durations. Files with no complete fragment are deleted.
- Disk full: a failed write is truncated back. If the segment already has fragments it is closed with what is on disk. If it has none, its frames stay in memory from the newest keyframe (max 4 MiB) and the write is retried every 250 ms, so recording resumes without dropping the connection.
- If an fsync fails, the segment falls back to the last synced length. Names that can't be placed (ENOSPC) are retried.
- Memory: frames are only queued for about 100 ms. The socket is paused if a queue passes 4 MiB.
