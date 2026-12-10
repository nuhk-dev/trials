# How it stays correct
1. Fragment bytes are appended only once a frame's duration is final (its next frame arrived), so the file is always a valid fMP4 prefix; the last, still-dangling frame is the rules' allowed exception and its duration is resolved at close.
2. Appends go to the page cache; a 200 ms sweep fsyncs dirty files, so the loss window (~0.25 s) is far below the 1 s/2 s kill/power-cut budgets.
3. `ftyp`+`moov` are written at first flush; every fragment (`moof`+`mdat`) carries its final size — no fix-ups, so a fsynced prefix never changes later.
4. A segment gets its name only after fsync + rename + directory fsync; rename is atomic, so a named segment is complete and is never reopened or altered.
5. The segment's start (epoch + first PTS) lives in the temp file's name (`.seg.<start13>.<firstpts>.part`), and the length is recomputable from the trun durations in the file, so recovery can name a file without the stream.
6. At startup (before listening) recovery walks top-level boxes, keeps only complete moof+mdat pairs, truncates any torn tail, fsyncs, and renames; a temp with no complete fragment is deleted.
7. Disk full: a failed write is truncated back to the last good byte, that fragment's frames are dropped, later writes simply append again when space returns — the connection and segment are untouched.
8. Segment rules (start on keyframe, end at 2 s keyframe / 60 s / PTS jump / config change) run per frame with 90 kHz PTS as BigInt; one pass, no buffering.
9. Memory: at most one unflushed frame plus one message body (≤4 MiB) per camera are held; frames are appended, not queued.
10. No system clock is used for timing; every time comes from the stream, except the fsync sweep.
