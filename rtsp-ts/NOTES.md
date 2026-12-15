# How it stays correct
- One CameraWorker per camera: own socket, sink connection and timers, so one
  camera's failure only ends its session; reconnect at 1 s, doubling to 30 s,
  reset to 1 s after any session that passed a frame.
- rtspFraming demultiplexes interleaved frames, responses and camera requests on
  one socket; responses matched by CSeq; camera requests get 501; anything
  unparseable ends the session.
- sdp-transform (MIT) parses SDP; control/aggregate resolved per RFC 3986;
  SPS frame size (7.3.2.1.1 walk with crop); MD5 is computed in JS (RFC 1321
  vectors) because the runtime's md5 matched no standard vector; RFC 2617
  digest built per request with uri = request URI and a rising nc; stale = one
  resend; Basic fallback; keepalive GET_PARAMETER at timeout/3.
- depacketizer builds units per RTP timestamp, closes at marker or timestamp
  change, extracts SPS/PPS, and applies loss: a gap kills the in-progress and
  next frame and drops frames until a not-lost keyframe; keyframes are type 5.
- Frames wait for the first RTCP SR; PTS = unwrapped ts - SR ts, negative
  dropped; epoch = SR NTP time, Unix ms floor; RTP-idle clock ticks on packets.
- sink queues H/C/F keyframe-first, resends C on config change; over 8 MB it
  drops queued F (keeps H/C) until a keyframe fits; reopens on size change;
  closes within 1 s of session end; camera reads never block on the sink.
