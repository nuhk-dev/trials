# How it stays correct
- Each camera is an independent state machine (own sockets/timers); reconnect 1 s doubling
  to 30 s, reset after a session that passed a frame.
- One TCP connection carries RTSP text plus `$`-framed RTP/RTCP, split across chunk
  boundaries; unreadable data, close, non-2xx or 5 s without RTP ends the session.
- CSeq increases per connection; 401 answered once per request (Digest preferred, qop when
  offered, stale retried once), credentials ride on every later request.
- Control/aggregate URLs resolve per RFC 3986 off Content-Base/-Location/described URL,
  `*` = base; SETUP asks `interleaved=0-1` and uses the channels the camera names back.
- GET_PARAMETER before timeout/3; the handshake request timer is cleared once playing.
- Frames are the NALs of one RTP timestamp; a gap loses the frame in progress and the next,
  cascading to a keyframe. PTS = ts minus SR ts; nothing passes before the first SR.
- The recorder connection opens on first data, restarts H/C/keyframe on open, size change
  (state reset before reconnect) or overflow (>8 MB drops to a fitting keyframe); session
  end flushes, closes within 1 s. Runtime: Node built-ins only, nothing on disk.
