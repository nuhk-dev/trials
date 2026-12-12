# How it stays correct
- Segments are dot files until complete, then renamed after fsyncing file
  and directory; named files are never edited, so a power cut cannot lose
  or change one. Crash recovery truncates to the last intact moof/mdat
  pair, names the durable part, deletes dots with nothing durable.
- One lock per segment serializes every append (timer flush, size flush,
  finalizer): mfhd seqs rise 1, 2, 3…, and a cut or close landing while a
  flush is in flight can never duplicate a fragment or interleave bytes.
- sample_is_non_sync_sample is bit 16 of the ISO/IEC 14496-12 sample flags
  (mp4box.js (v >> 16) & 1, ffmpeg 0x01010000): only non-keyframes set it.
- Durations commit when the next frame arrives; a 0.4 s flush writes the
  committed frames and fsyncs, inside the 1 s / 2 s crash budgets.
- Disk full: a failed append truncates to the last good offset, its frames
  rejoin the queue, and recording retries within 0.4 s without dropping
  the connection.
