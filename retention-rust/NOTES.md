# How retention stays correct
- Records = `$STATE_DIR/state.json`: a SHA-256 line over one JSON line. Every change writes a
  temp file, fsyncs it, renames atomically, fsyncs the dir, and only then answers 200; any
  failure there answers 507 and leaves memory and the old file untouched, so an answered
  change is durable across a power cut, and saves serialize under the state lock.
- Missing file = no policy yet (`stopped`, changes allowed). Empty, one changed byte, missing
  end, bad JSON: `stopped`, changes answer 503, the file is never rewritten.
- The 250 ms engine reads clock, scans video, reloads records, publishes /status, then
  plans and deletes while holding the state lock. A handler commits (and answers 200) under
  that same lock, so a commit is serialized against a whole plan+delete: a segment present
  when a hold is answered can never be deleted afterwards, and files deleted before the 200
  did not exist when it was answered.
- Space: oldest start first, first only segments ended more than `min` ago, then the rest;
  free is credited ONLY for files the unlink really removed, so undeletable files (EPERM)
  never count toward the target and never stop the others; stop the moment free reaches
  reserve. Age: non-held segments ended more than `max` ago. Time = min(clock, newest end +
  10 min); unreadable clock: no age deletes, everything counts as inside its min.
- One file's delete failure is ignored. All state is in memory: 60k segments stay far under 160 MB.
