# How it stays correct
- One goroutine per camera owns its TCP socket: RTSP messages and `$`-framed
  RTP/RTCP share one read loop, so interleaved bytes never race with replies;
  replies are matched to requests by CSeq while anything else streams by.
- The pipeline is pure state per frame: gap detection uses mod-2^16 sequence
  distance (>1 and <2^15 is a gap, not a reorder); a gap loses the frame in
  progress and the frame after it, and loss cascades until an unlost keyframe.
- Timestamps and SRs share one 32-bit unwrapper (half-range rule); PTS =
  unwrapped frame ts minus the first SR's, both 64-bit; negative PTS dropped.
- SR fields follow RFC 3550 §6.3.1 exactly: sender SSRC 4-8, NTP 8-16, RTP ts
  16-20; epoch = NTP seconds - 2208988800 in ms, fraction floor; a raw-byte
  test pins these offsets.
- Frames are delimited by marker or timestamp change; SPS/PPS are stripped
  into the configuration; a frame left empty is not a frame; only complete,
  unlost frames from the first keyframe on reach the recorder.
- The recorder runs on its own goroutine with a queue capped at 8 MB (drop
  until a fitting keyframe); a size change or write failure restarts that
  connection (H, C, keyframe) without disturbing the camera session.
- Keepalive interval is a third of the session timeout; camera requests get
  501 with their CSeq; sessions end on close, garbage, non-2xx or 5 s of
  silence, then reconnect with 1 s doubling to 30 s.
