# How it stays correct
- One file, `app.ts` (CommonJS, no dependencies). Each connection parses messages incrementally; any bad message ends only that connection, closing its segment as if it had hung up.
- A frame is held until the next frame gives its duration; at a timeline break (PTS not rising, jump > 5 s, new config, end of connection) it takes the previous duration, or 3600.
- Every segment is written as `.<start>-<id>.tmp` in the camera folder: ftyp+moov first (fsync file and folder), then a moof+mdat fragment every 200 ms (or 1 MB).
- Written data is fdatasync'd at least every ~600 ms, so frames are on disk well inside the 1 s (kill) and 2 s (power cut) limits.
- To finish: write the last fragment, fdatasync, rename to `<start>-<length>.mp4` (never over an existing name), fsync the folder. A named file is never opened for writing again.
- All file work for a camera runs in one ordered queue, so a replaced connection finishes its segment before the new one starts writing.
- Recovery (at startup, before or while connections arrive, and after any write failure) scans orphaned dot files: it keeps the longest prefix of complete fragments
  (box layout, sequence numbers, tfdt continuity, NAL lengths all checked), truncates the rest, fsyncs, renames; a file with no complete fragment is deleted.
- Live temp files are in an in-memory set, so recovery never touches a file still being written.
- Disk full: a failed write ends the segment (its written fragments are kept via recovery, which truncates the partial one); frames are dropped
  and a new segment is attempted at every keyframe, so recording resumes by itself once space returns; the connection stays open.
- Memory: unwritten bytes per connection are capped by pausing the socket (TCP backpressure) above 3 MB; normal use holds ~200 ms of video per camera.
- Times come only from the stream: start = epoch + floor(firstPTS/90), length = floor(sum of durations / 90); wall clock only paces flushes.
