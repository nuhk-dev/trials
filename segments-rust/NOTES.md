# How it stays correct
- One thread per connection; a 100 ms read timeout drives a tick, so flushing does not depend on more frames arriving.
- A frame is held until the next frame of its timeline gives its duration; when a timeline ends it takes the previous frame's duration (or 3600).
- Finished frames are buffered and written as one moof+mdat fragment no later than 250 ms after they arrive (kill-safe: they are then in the page cache).
- Written data is fdatasync'd no later than about 700 ms after its oldest frame arrived, and the directory is synced once, so a power cut loses less than 2 s.
- A segment is written to `.<start>.<unique>.part` and only named after an fsync, via hard link (never replaces an existing name), unlink, then a directory fsync.
- Nothing ever writes to a file that has a segment name again.
- A janitor thread runs at startup and then every second. It takes every dot-file nobody owns, walks the boxes in its fixed layout (sequence numbers, tfdt continuity, trun/mdat sizes),
  checks the NAL length structure of the last 12 fragments, which catches a zeroed tail after power loss, truncates to the last good fragment, then syncs and names it.
- Disk errors: if nothing of the segment is on disk yet, it stays in memory (up to 3 MB) and a write is retried every 200 ms. Otherwise the file is cut back to its
  last written (or last synced, if the fsync failed) fragment and named, and recording restarts at the next buffered keyframe. The connection stays open.
- Protocol errors, a second hello, or a newer connection for the same camera end the connection just as a close would: the open segment is finished and named at once.
- Memory: about one fragment (≤250 ms) per camera, plus a read buffer no larger than one message.
