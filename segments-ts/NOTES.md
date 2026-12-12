# How it stays correct
1. Fragment bytes are appended only once a frame's duration is final (its next frame arrived), so the file is always a valid fMP4 prefix; the last, still-dangling frame is the rules' allowed exception and its duration is resolved at close.
2. Appends go to the page cache; a 200 ms sweep fsyncs, so the loss window (~0.25 s) is far below the 1 s/2 s kill/power-cut budgets.
3. `ftyp`+`moov` are written at first flush; every fragment (`moof`+`mdat`) carries its final size — no fix-ups, so a fsynced prefix never changes later.
4. A segment gets its name only after every byte of it is fsync-confirmed, then rename + directory fsync; rename is atomic, so a named segment is complete and is never reopened or altered.
5. The segment's start (epoch + first PTS) lives in the temp file's name (`.seg.<start13>.<firstpts>.part`), and the length is recomputable from the trun durations in the file, so recovery can name a file without the stream.
6. At startup (before listening) recovery walks top-level boxes, keeps only complete moof+mdat pairs, truncates any torn tail, fsyncs, and renames; a temp with no complete fragment is deleted.
7. Disk full (write *or* fsync fails — ext4 can lose delalloc pages at writeback): the failed bytes, and anything the last fsync did not certify, are cut back and those frames dropped; counters are recounted from the fragments that remain, so file and name always agree, and appends resume when space returns without touching the connection.
8. fsyncs run on their own promise chain per segment, so a slow or stuck fsync can never stall appends; at most one fsync per segment is in flight.
9. Segment rules (start on keyframe, end at 2 s keyframe / 60 s / PTS jump / config change) run per frame with 90 kHz PTS as BigInt; one pass, no buffering.
10. Memory: at most one unflushed frame plus one message body (≤4 MiB) per camera are held; frames are appended, not queued.
11. No system clock is used for timing; every time comes from the stream, except the fsync sweep.
