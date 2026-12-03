# How it stays correct

- One goroutine per camera runs sessions in a loop (backoff 1 s doubling to 30 s, reset after a session that passed a frame); a panic ends only that session.
- Per session: a reader goroutine parses the TCP stream (`$` packets or RTSP messages) into a channel; the session goroutine alone owns state, writes requests, matches responses by CSeq through a pending map, answers camera requests with 501, and runs keepalive (timeout/4) and the 5 s RTP watchdog from a 100 ms ticker.
- 401: Digest (MD5, qop=auth when offered) preferred over Basic; credentials then go on every request; `stale=true` resends once. Any other non-2xx or unreadable input ends the session.
- Depacketizer: RTP header fully validated (CSRC, extension, padding); other PT/SSRC ignored; duplicates/late packets ignored; a sequence gap marks the open frame and the next frame lost and sets a "lost chain" flag cleared only by an intact keyframe.
- A frame is emitted only when complete (marker or new timestamp), with no broken FU-A, no unknown NAL type, after the first SR, with non-negative PTS and a known SPS/PPS/size. SPS/PPS are stripped and kept as the current configuration (SDP sprop first).
- PTS uses one 32-bit timestamp unwrapper shared by RTP and the SR; epoch is the SR NTP time in Unix ms, floored.
- Recorder: per session a bounded queue (8 MB, counted until written) that never blocks the camera; over the limit, frames drop until a keyframe that fits. A writer goroutine sends H, C (on change), F with writev.
- New recorder connection (first, after failure retried each second, or on frame-size change) starts with H, C and a keyframe; non-keyframes before it are dropped.
- Session end: the queue is drained under a 0.9 s connection deadline, then the connection is closed.
- Memory: 8 x 8 MB queues plus buffers; GC memory limit set to 120 MB.
