# How it stays correct

- asyncio reads and validates messages; each connection gets one writer thread that does all file I/O for it, so the stream logic runs in order and nothing blocks the event loop.
- Each frame becomes its own fragment (moof + mdat), written with `pwrite` as soon as it arrives. Its duration starts as the previous frame's duration (3600 for a lone frame). When the next frame arrives in the same timeline, the 4-byte duration is overwritten in place. That means the file on disk is always a valid segment ending at the newest frame.
- Open segments are fsynced every 0.5 s. A new temp file is fsynced together with its directory before any frame goes in.
- Temp files are `.<start>.<random>.part` in the camera folder. To close a segment: fsync the file, rename it to `<start>-<length>.mp4`, then fsync the directory. A name therefore only ever points at complete data that is on disk, and the file is never touched again.
- On start, leftover `.part` files are listed before listening and handed to a background thread. It checks them fragment by fragment: exact header layout, sequence numbers, sync flags, rising tfdt, and NAL lengths that fill each sample exactly. It drops any torn tail, rebuilds the durations from tfdt, then fsyncs and renames the file. A file with no whole fragment is deleted.
- The segment rules (2 s keyframe, 60 s, PTS that does not rise or rises by more than 5 s, configuration change, connection end) are applied in `Recorder._process`.
- Disk full: a failed write truncates the file back to its last whole fragment and closes the segment. The writer then keeps the latest GOP in memory (capped at 2 MiB) and retries every 0.5 s, so recording resumes as soon as space returns. The connection stays up.
- If a close fails (fsync or rename), the file goes to the same recovery thread, which retries every second.
- Memory is bounded: reading pauses while more than 2 MiB is queued for a camera's writer.
