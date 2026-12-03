# How it stays correct

- Each camera runs in its own tokio task under a supervisor that restarts it on panic; nothing is shared between cameras.
- One task per session reads the camera socket, so RTSP responses, camera requests (answered `501`) and `$` packets are handled in any order; responses are matched to requests by `CSeq` in a pending map.
- 401: Digest (MD5, `qop=auth` when offered) is preferred over Basic; credentials go on every later request; `stale=true` retries once. Any other non-2xx, unreadable input, close, or 5 s without RTP ends the session.
- Keepalive GET_PARAMETER goes to the aggregate URL every 0.3 x session timeout (default 60 s), counted from PLAY.
- Reconnect backoff: 1 s, doubling to 30 s; back to 1 s after a session that passed on a frame.
- Depacketizer: single NAL, STAP-A, FU-A; anything else, a broken FU, or a sequence gap marks the frame lost. A lost frame sets a chain flag that drops every frame until a keyframe that is not lost.
- SPS/PPS are removed from frames and replace the configuration (SDP `sprop-parameter-sets` seeds it); frames with nothing else are ignored.
- RTP timestamps are unwrapped on one 64-bit timeline shared with the first sender report; PTS = frame - SR, negatives dropped; nothing passes before the first SR.
- Frames go to a per-session queue bounded at 8 MB; past that, frames are dropped until a keyframe that fits, so the camera is never blocked by the recorder.
- A writer task owns the recorder connection: it sends `H` on connect, `C` whenever the configuration differs from the last sent, and starts every connection with a keyframe. Write/connect failures retry every second.
- A frame-size change closes the recorder connection and opens a new one starting with `H`.
- When a session ends its queue handle is dropped: the writer drains what is queued and is cut off at 1 s at the latest.
- Memory: at most 8 MB queued per camera plus a capped (8 MB) frame in progress.
