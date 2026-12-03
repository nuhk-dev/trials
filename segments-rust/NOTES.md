# How it stays correct

- One thread per connection; a 100 ms read timeout drives a periodic tick, so syncing never waits for traffic. A new hello for a connected camera shuts the old socket down, and that connection closes normally.
- A segment is written as `<camera>/.<start>.<n>.part`. `ftyp`+`moov` are written and fsynced, then the directory is fsynced, before any frame goes in.
- Each frame is held until the next one arrives (that gives its duration), then written at once as its own one-sample fragment (`moof`+`mdat`) with pwrite. A kill loses only the frame still waiting.
- Dirty files get fdatasync at most every 400 ms, so a power cut loses well under 2 s of completed frames.
- Ending a segment: write the waiting frame (duration of the one before, or 3600), fsync, rename to `<start>-<length>.mp4` (never over an existing name), fsync the directory. A named file is never touched again.
- Rules 2/3 are checked per frame against the segment's first PTS and the previous PTS; a config change ends the segment at once, and only a keyframe starts one.
- Startup (before listening): every dot-file is scanned. ftyp/moov must be intact, then fragments are accepted while each one matches the exact layout written (sequence number, tfdt = running duration, trun sizes, mdat size, a chain of non-empty NAL lengths that fills each sample). The file is cut after the last good fragment, fsynced and renamed; if none is good it is deleted.
- Disk full: a failed write truncates back to the last whole fragment and the segment is closed with what it holds. Every later keyframe tries to start a new segment, so recording resumes by itself and the connection stays open. If fsync fails, the file is cut back to the last synced point.
- Memory: one message body plus one waiting frame per camera (and a 64 KiB read buffer). Nothing else is buffered.
