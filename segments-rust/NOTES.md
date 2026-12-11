# How it stays correct
- One thread per camera; frames append to a dot-named temp file `.<start>-<pid>-<n>` in the camera dir, so an interrupted file can never look like a segment.
- A frame is written when its successor arrives (that is when its duration is known); this is also the "frame whose next had not arrived" exception in the durability rules.
- Segment name duration = last sample's PTS offset + its duration (end PTS minus first PTS) — frames lost to a full disk leave PTS holes that still count; recovery derives the same number from tfdt+trun.
- Boundaries (2 s keyframe, 60 s, PTS jump, config change) are applied before the triggering frame; the tail frame falls back to the previous duration or 3600.
- Power cut: fsync every 300 ms while streaming and at idle, fsync lands on fragment boundaries; recovery truncates at the last complete moof+mdat, patches durations, renames — well inside 2 s / 10 s budgets.
- Rename is preceded by a file fsync and followed by a directory fsync; an existing name is never overwritten. Recovery runs before bind.
- Disk full: a failed write is truncated back to the last whole fragment and the connection lives on; the pending frame is not lost but retried (ticks, close) until space returns, so the newest frame and any held boundary survive; frames received meanwhile are the lost ones. A boundary that cannot be honored yet is held (frames gate) and applied the moment the write lands; a segment with zero written samples is discarded, never named.
- Killed: writes go to the OS immediately and recovery renames dots; killed-then-restarted files keep their content byte-for-byte.
- Memory: one (at most two) pending frames per camera. The mp4 layout is byte-exact per the brief; JSON via serde_json (MIT).
