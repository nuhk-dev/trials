# How it stays correct

- One thread per camera owns its RTSP connection; one writer thread per session owns its recorder connection. Nothing is shared between cameras, and a panic only ends that camera's session (caught, then reconnect).
- The camera thread never waits on the recorder: frames go into a mutex-guarded queue. Over 8 MB queued, frames are dropped until a keyframe that fits.
- One parser reads the stream. `$` frames, responses and camera requests may arrive in any order. Responses are matched by CSeq. Camera requests get `501`. Anything unparseable ends the session.
- 401: Digest is preferred (MD5, `qop=auth` if offered) over Basic. Credentials then go on every request. `stale=true` triggers one resend with the new nonce. Any other non-2xx ends the session.
- Depacketizer: filter by payload type and the first SSRC, then check sequence numbers. A gap marks the frame in progress and the frame after the gap as lost, and sets a "chain lost" flag. Only a keyframe that is not lost clears that flag.
- A frame ends at the marker bit or a new timestamp. A broken FU-A, a bad STAP-A or an unknown NAL type loses the frame. SPS/PPS are taken out of frames into the config (SDP sprop first, later ones replace it).
- PTS = unwrapped timestamp minus the unwrapped timestamp of the first SR (one unwrapper for both). Nothing is passed before the SR, and negative PTS is dropped.
- Writer: each connection starts with H, then C, then a keyframe. C is resent when SPS/PPS bytes change. A size change from the SPS (cropped) opens a new connection.
- A failed write or connect drops the frame. Reconnects are tried every second, starting again with H, C and a keyframe.
- Session end: the writer drains its queue and closes within 0.9 s (writes use 100 ms timeouts so a stalled recorder cannot block the close).
- Reconnect backoff: 1 s, doubling to 30 s. It resets to 1 s after a session that passed on a frame. Keepalive: GET_PARAMETER at 80% of timeout/3. No RTP for 5 s ends the session.
