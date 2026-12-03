# How it stays correct

- Records (policy and holds) are one file, `$STATE_DIR/records`: a header with a SHA-256 and the body length, then JSON. It is written to a temp file, fsynced, renamed over the old one, and the directory is fsynced. Only then is `200` sent. A power cut leaves the old or the new file, never a mix.
- If storing fails (for example the disk is full) the answer is `507`, the temp file is removed and nothing in memory changes. The next change tries again, so no restart is needed.
- At startup and every second (and before every change) the file is compared with the exact bytes last stored. A missing, emptied, truncated or changed file sets "damaged": nothing is deleted, `state` is `stopped`, changes get `503`, and the file is never touched. With no records at all and no policy yet, the service is also `stopped`.
- The deletion decision and the unlink happen under the same mutex that hold and policy changes take while they are stored. So an answered hold always covers every later unlink. Holds, policy, age and "still short" are checked again right before each unlink.
- A scanner lists `$VIDEO_DIR` every second (sooner if asked) and builds a sorted snapshot. Only `<camera>/<13 digits>-<1..60000>.mp4` counts, with the camera a real directory and the file a regular file (checked with lstat, so links are never followed). Removal uses unlink only, never rmdir.
- Space: every 100 ms statfs gives `free` (Bavail*Bsize). If it is under `reserve`, delete oldest-start-first: first segments past their `min`, then the rest. Free space is checked again before each unlink, and deleting stops as soon as it is enough.
- Age: after each scan, segments that ended more than `max` ago are deleted.
- Time comes from `$CLOCK_FILE` on every pass and is capped at the newest segment end + 10 min. If it is not a whole number, nothing is deleted for age and pass one of the space rule is skipped.
- A failed unlink is noted and skipped, and the others carry on. Segments are about 40 bytes each in memory, and a GC memory limit of 100 MB is set.
