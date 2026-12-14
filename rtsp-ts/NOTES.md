# How it stays correct
- One CameraWorker per camera: own socket, sink connection and timers, so one
  camera's failure only ends its session; reconnect at 1 s, doubling to 30 s,
  reset to 1 s after any session that passed a frame.
- rtspFraming demultiplexes interleaved frames, responses and camera requests on
  one socket; responses matched by CSeq; camera requests get 501; anything
  unparseable ends the session.
- sdp-transform (MIT) parses SDP; control/aggregate resolved per RFC 3986;
  SPS frame size (7.3.2.1.1 walk with crop, after checking libraries: none fit);
  RFC 2617 digest(Basic fallback) with stale=one resend; keepalive at timeout/3.
- depacketizer builds units per RTP timestamp, closes at marker or timestamp
  change, extracts SPS/PPS, and applies loss: a gap kills the in-progress and
  next frame and drops frames until a not-lost keyframe; keyframes are type 5.
- Frames wait for the first RTCP SR; PTS = unwrapped ts - SR ts, negative
  dropped; epoch = SR NTP time, Unix ms floor.
- sink queues H/C/F keyframe-first, resends C on config change, drops frames
  beyond 8 MB queued until a keyframe fits, reopens on size change, closes
  within 1 s of session end; camera reads never block on the sink.
