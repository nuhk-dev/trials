# How it stays correct
- One reader goroutine per connection validates messages; any error just closes the connection. A worker goroutine owns all recording state, so connections share nothing but a camera registry (a new hello for a camera closes the old connection and waits for it to finish).
- A frame becomes a sample only when the next frame fixes its duration; at a timeline break (end, PTS jump, config change) the last frame takes the previous duration, or 3600.
- Segments are written to `.<start>-<random>.tmp` in the camera folder: ftyp+moov first, then one moof+mdat of all completed samples every 250 ms (sooner past 1 MB). So a kill loses at most ~0.3 s of completed frames.
- The file is fsynced at most ~1 s after each write (the folder too, the first time), so a power cut loses at most ~1.3 s.
- Closing a segment: write the rest, truncate to the last fragment, fsync, rename to `<start>-<length>.mp4` (never over an existing name), fsync the folder. Named files are never opened again.
- On start the temp files are listed, the port opens, then each temp file is scanned fragment by fragment, checking every box field, sequence number, tfdt continuity, mdat size and NAL lengths; it is truncated after the last good fragment, fsynced and named, or deleted if no fragment survived.
- Write failure (disk full): the file is cut back to the last complete fragment and the samples stay in memory; every tick retries, so recording resumes within ~250 ms of space returning. Past 3 MB held, the part on disk is named and memory restarts from the latest keyframe. A failed fsync cuts back to the last synced point and re-queues the rest.
- Memory: about 1 s of data per camera (unsynced samples) plus small buffers; Go's memory limit is set to 110 MB.
