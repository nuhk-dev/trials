# How it stays correct
- Every frame = one moof+mdat fragment, fdatasynced when accepted: a kill loses nothing, a power cut at most the last unsynced frames.
- A segment keeps a `.w-<firstPTS>-<epoch>-...` name until complete, then fsync, rename to `<start>-<length>.mp4`, dir fsync; renames never overwrite a named file.
- Startup: scan `.w-*` temps, keep complete moof/mdat pairs, truncate a torn tail, recompute start/length from the tfdt PTS values, rename.
- Zero-frame temps and stray files are removed; nothing extra is left in VIDEO_DIR.
- Length rule: last frame duration = next frame's PTS (2 s/60 s end), else the previous frame's duration, 3600 ticks if alone.
- Rules 1-3 (keyframe start, 2 s/60 s, PTS jump, config change) are a per-connection state machine; a violation ends only that connection, its segment finalized as if closed.
- A superseded connection drains its in-flight messages (50 ms) before ending, so what arrived is kept.
- Disk full: a failed write/fsync truncates to the last durable byte, only that frame is lost, the connection stays open and retries each frame.
- Stdlib only; fMP4 boxes are written byte-exact (bluenviron/mediacommon and peers checked; none gives the "exactly" layout the spec demands).
