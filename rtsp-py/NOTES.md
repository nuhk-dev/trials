# How it stays correct

- One asyncio task per camera; a failure touches only that camera. Backoff 1 s doubling
  to 30 s, reset to 1 s after a session that passed on a frame. A 5 s RTP watchdog,
  non-2xx responses, closed/unreadable streams end the session.
- One reader demultiplexes the TCP stream: responses matched by CSeq, camera requests
  answered 501 with their CSeq, and `$`-interleaved RTP/RTCP, in any order. CSeq
  increments once per request on the connection. 401 is answered at most once per
  request, Digest over Basic, `qop=auth` only when offered; `stale=true` resends that
  request with the new nonce; credentials then go on every later request.
- Controls resolve per RFC 3986 (library `rfc3986` parses; 5.2.2 merge/dots by hand)
  against Content-Base/Content-Location/described URL; `*` = base; aggregate = session
  a=control; GET_PARAMETER keepalive every <timeout/3 (timeout from Session, else 60).
- Frame = NALs of one RTP timestamp; complete at marker or at a new timestamp. A
  sequence gap loses the unfinished in-progress frame and the frame of the packet after
  it; frames are then dropped until an unlost keyframe (type 5). Unknown payload types
  lose their frame. SPS/PPS are stripped into the config (sprop seeds it; a later one
  replaces); a config-only frame is not a frame. SPS is parsed bit-wise (Exp-Golomb,
  scaling lists, crop) for width/height. PTS = ts minus the first RTCP SR's ts,
  wrap-safe signed 32-bit; negative dropped; nothing passes before the SR; epoch =
  floor(NTP -> Unix ms).
- The sink is one recorder conn per session, queue-decoupled so the camera is read at
  its own pace: H, C, F in order; C on config difference; size change, reopen and
  reconnect each restart with H, C, keyframe; >8 MB queued drops frames until a
  keyframe; recorder retried every 1 s; session end flushes, closes within 1 s.
