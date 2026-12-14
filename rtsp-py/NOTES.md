# How it stays correct

- One asyncio task per camera; a camera's failure touches only its own task, sink and
  backoff (1 s doubling to 30 s, reset to 1 s after a session that passed on a frame).
- The RTSP reader demultiplexes the single TCP stream into responses (matched by CSeq),
  camera requests (answered 501 with their CSeq) and `$`-interleaved RTP/RTCP, so the
  three kinds arriving in any order are handled. CSeq increments once per connection.
- 401s are answered at most once per request, Digest preferred over Basic; `stale=true`
  resends that request with the new nonce; credentials go on every later request.
- Control URLs resolve by RFC 3986 (library `rfc3986`) against Content-Base /
  Content-Location / the described URL; `*` means base; the session-level `a=control`
  is the aggregate for PLAY and GET_PARAMETER (keepalive every <timeout/3, timeout=
  from the Session header, else 60 s).
- A frame is the NALs of one RTP timestamp; complete at marker or at a new timestamp.
  Sequence gaps lose the unfinished frame in progress and the frame after the gap;
  frames are then dropped until an unlost keyframe (type 5). Unknown payload types
  lose their frame. SPS/PPS are stripped into the config (SDP `sprop-parameter-sets`
  seeds it); a config-only frame is not a frame.
- PTS = timestamp minus the first RTCP SR's RTP timestamp as a signed 32-bit delta
  (wrap-safe); negative PTS dropped; nothing is sent before the SR; epoch = floor of
  the SR's NTP time in Unix ms. SPS is parsed bit-wise (Exp-Golomb, scaling lists,
  cropping) for width/height.
- The sink is one TCP connection per session, decoupled by a queue so the camera is
  read at its own pace: H, C (on config change/difference), F in order; a new
  connection (reopened on size change or recorder failure, retried every 1 s) restarts
  with H, C and a keyframe; >8 MB queued drops frames until a keyframe that fits; at
  session end the queue is flushed and the connection closed within 1 s.
- A 5 s RTP watchdog, non-2xx responses, closed/unreadable streams end the session.
