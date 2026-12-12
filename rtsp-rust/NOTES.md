# How it stays correct
One task per camera; one non-blocking select loop per session (camera bytes,
timers, recorder socket), so a stalled recorder never blocks camera reads.
Responses matched by CSeq; 401 answered Digest-first (MD5, qop=auth when
offered) across all WWW-Authenticate lines; stale/new nonce replays once;
later requests carry auth. Control URLs resolved per RFC 3986 vs
Content-Base/Content-Location/described URL; `*` = base.
Frames = NALs of one RTP ts, closed by marker or new ts; a seq gap loses the
in-progress and next frame; a loss suppresses frames until a surviving
keyframe; SPS/PPS become config; C goes before a frame only when config
changed since the last C. PTS = RTP ts - first SR's ts (32-bit wrap; negative
dropped); nothing before the first SR; epoch = SR NTP floored to ms.
Recorder: H, then C, then F; first frame per connection is a keyframe; >8 MB
pending cuts to a fitting keyframe, never pops a partially written message,
and re-queues H/C only if trimming dropped the unsent prefix; a size change
swaps the recorder connection only; session end flushes 0.9 s then closes;
reconnect 1 s doubling to 30 s, reset after a passed frame.
